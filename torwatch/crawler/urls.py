"""Normalização e validação de URLs das darknets suportadas: Tor (.onion v3) e I2P (.i2p)."""
import re
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit

ONION_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*([a-z2-7]{56})\.onion$")
# I2P: endereços b32 (52 caracteres + .b32.i2p) e nomes do address book (ex.: forum.i2p)
I2P_HOST_RE = re.compile(r"^(?:[a-z2-7]{52}\.b32|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
                         r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.i2p$")
ONION_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion)\b", re.I)
I2P_IN_TEXT_RE = re.compile(r"(?<![\w.-])((?:[a-z2-7]{52}\.b32|[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
                            r"(?:\.[a-z0-9][a-z0-9-]{0,61}[a-z0-9])*)\.i2p)(?![\w-]|\.\w)", re.I)
MAX_HOST = 70  # domains.host VARCHAR(70)

NETWORKS = {"onion": "Tor (.onion)", "i2p": "I2P (.i2p)"}


def network_of(host: str):
    """'onion', 'i2p' ou None."""
    host = (host or "").lower()
    if len(host) > MAX_HOST:
        return None
    if ONION_HOST_RE.match(host):
        return "onion"
    if I2P_HOST_RE.match(host):
        return "i2p"
    return None


def dark_host(url: str):
    """Host .onion/.i2p da URL, ou None."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return None
    return host if network_of(host) else None


def url_network(url: str):
    return network_of(dark_host(url) or "")


def normalize_dark_url(url: str, base: str = None):
    """URL canônica (http/https, host .onion v3 ou .i2p, sem fragmento) ou None."""
    url = (url or "").strip()
    if not url or len(url) > 2000:
        return None
    if base:
        url = urljoin(base, url)
    url, _ = urldefrag(url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    host = (parts.hostname or "").lower()
    if not network_of(host):
        return None
    if parts.username or parts.password:
        return None
    netloc = host
    default_port = 80 if parts.scheme == "http" else 443
    if port and port != default_port:
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))


# Nomes antigos (mantidos por compatibilidade): agora aceitam .onion e .i2p
onion_host = dark_host
normalize_onion_url = normalize_dark_url
