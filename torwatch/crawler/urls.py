"""Normalização e validação de URLs .onion (somente v3)."""
import re
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit

ONION_HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)*([a-z2-7]{56})\.onion$")
ONION_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion)\b", re.I)


def onion_host(url: str):
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return None
    return host if ONION_HOST_RE.match(host) else None


def normalize_onion_url(url: str, base: str = None):
    """Retorna a URL canônica (http/https, host .onion v3, sem fragmento) ou None."""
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
    if not ONION_HOST_RE.match(host):
        return None
    if parts.username or parts.password:
        return None
    netloc = host
    default_port = 80 if parts.scheme == "http" else 443
    if port and port != default_port:
        netloc = f"{host}:{port}"
    path = parts.path or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))
