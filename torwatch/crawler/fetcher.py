"""Download seguro: .onion via SOCKS5 do Tor e .i2p via proxy HTTP do i2pd.
Somente texto, tamanho limitado e sem sair da rede de origem."""
import hashlib

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from ..config import config
from .urls import normalize_dark_url, url_network

ALLOWED_TYPES = ("text/html", "text/plain", "application/xhtml+xml")
MAX_REDIRECTS = 5


class FetchError(Exception):
    def __init__(self, message, retryable=True, status=None):
        super().__init__(message)
        self.retryable = retryable
        self.status = status


class TorUnavailable(FetchError):
    pass


class I2PUnavailable(FetchError):
    pass


def proxies_for(network: str) -> dict:
    if network == "i2p":
        proxy = f"http://{config.I2P_PROXY_HOST}:{config.I2P_PROXY_PORT}"
    else:
        # socks5h = resolução DNS feita pelo Tor (obrigatório para .onion e evita vazamento de DNS)
        proxy = f"socks5h://{config.TOR_SOCKS_HOST}:{config.TOR_SOCKS_PORT}"
    return {"http": proxy, "https": proxy}


def new_session(user_agent: str) -> requests.Session:
    s = requests.Session()
    s.trust_env = False  # ignora proxies do ambiente: TODO tráfego passa pelo Tor
    # socks5h = resolução DNS feita pelo Tor (obrigatório para .onion e evita vazamento de DNS)
    proxy = f"socks5h://{config.TOR_SOCKS_HOST}:{config.TOR_SOCKS_PORT}"
    s.proxies = {"http": proxy, "https": proxy}
    s.headers.update({
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    })
    s.max_redirects = MAX_REDIRECTS
    return s


def fetch(session: requests.Session, url: str, timeout: int, max_bytes: int) -> dict:
    current = url
    network = url_network(url) or "onion"
    proxies = proxies_for(network)
    for _ in range(MAX_REDIRECTS + 1):
        try:
            # verify=False: serviços .onion/.i2p com HTTPS costumam usar certificados autoassinados;
            # a autenticidade do destino já é garantida pelo próprio endereço.
            resp = session.get(current, timeout=(timeout, timeout), stream=True,
                               allow_redirects=False, verify=False, proxies=proxies)
        except requests.exceptions.ProxyError as exc:
            if network == "i2p":
                raise I2PUnavailable(f"Proxy do I2P indisponível ({config.I2P_PROXY_HOST}:"
                                     f"{config.I2P_PROXY_PORT})") from None
            raise FetchError(f"Erro no proxy: {str(exc)[:200]}") from None
        except requests.exceptions.ConnectionError as exc:
            msg = str(exc)
            if "Connection refused" in msg and str(config.TOR_SOCKS_PORT) in msg:
                raise TorUnavailable("SOCKS do Tor indisponível (127.0.0.1:9050)") from None
            if network == "i2p" and "Connection refused" in msg:
                raise I2PUnavailable("Proxy do I2P indisponível") from None
            raise FetchError(f"Falha de conexão: {msg[:200]}") from None
        except requests.exceptions.Timeout:
            raise FetchError("Timeout") from None
        except requests.exceptions.RequestException as exc:
            raise FetchError(f"Erro HTTP: {str(exc)[:200]}") from None

        with resp:
            if resp.is_redirect or resp.is_permanent_redirect:
                nxt = normalize_dark_url(resp.headers.get("Location", ""), current)
                if not nxt or url_network(nxt) != network:
                    raise FetchError("Redirecionamento para fora da rede de origem bloqueado",
                                     retryable=False, status=resp.status_code)
                current = nxt
                continue

            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype not in ALLOWED_TYPES:
                # Aborta ANTES de ler o corpo: nada de imagens, binários, arquivos compactados...
                raise FetchError(f"Content-Type não permitido: {ctype or 'ausente'}",
                                 retryable=False, status=resp.status_code)
            declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise FetchError(f"Página excede o limite ({declared} bytes)", retryable=False,
                                 status=resp.status_code)
            if resp.status_code >= 500:
                raise FetchError(f"HTTP {resp.status_code}", status=resp.status_code)
            if resp.status_code >= 400:
                raise FetchError(f"HTTP {resp.status_code}", retryable=False, status=resp.status_code)

            chunks, total = [], 0
            try:
                for chunk in resp.iter_content(chunk_size=16384):
                    total += len(chunk)
                    if total > max_bytes:
                        raise FetchError("Página excede o limite de tamanho", retryable=False,
                                         status=resp.status_code)
                    chunks.append(chunk)
            except requests.exceptions.RequestException as exc:
                raise FetchError(f"Download interrompido: {str(exc)[:200]}") from None
            raw = b"".join(chunks)
            body = _decode(raw, resp.headers.get("Content-Type") or "")
            return {
                "url": current,
                "status": resp.status_code,
                "content_type": ctype,
                "size": total,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "body": body.replace("\x00", ""),
            }
    raise FetchError("Redirecionamentos demais", retryable=False)


def _decode(raw: bytes, content_type_header: str) -> str:
    charset = None
    for part in content_type_header.split(";")[1:]:
        k, _, v = part.strip().partition("=")
        if k.lower() == "charset" and v:
            charset = v.strip('"\' ').lower()
    if charset:
        try:
            return raw.decode(charset, errors="replace")
        except LookupError:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")
