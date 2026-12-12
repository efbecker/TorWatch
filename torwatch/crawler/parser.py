"""Limpeza de HTML e extração de indicadores (IPs, e-mails, hashes, CVEs, links .onion)."""
import ipaddress
import re

from bs4 import BeautifulSoup

from .urls import I2P_IN_TEXT_RE, ONION_IN_TEXT_RE, normalize_dark_url

STRIP_TAGS = ("script", "style", "noscript", "iframe", "svg", "canvas", "template", "object",
              "embed", "head", "form", "button", "select", "input", "textarea")
LAYOUT_TAGS = ("nav", "header", "footer", "aside", "menu")
LAYOUT_ROLES = ["navigation", "banner", "contentinfo", "menubar", "menu"]

IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
                     r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)")
IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
MD5_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
SHA1_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SHA256_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
CVE_RE = re.compile(r"\bCVE-(?:19|20)\d{2}-\d{4,7}\b", re.I)

MAX_ITEMS = 2000


def _looks_like_hash(value: str) -> bool:
    # Evita falsos positivos como "000000..." ou "aaaaaa...".
    return len(set(value.lower())) > 4 and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def html_to_text(html: str, is_html: bool = True):
    """Retorna (titulo, texto_limpo, hrefs)."""
    if not is_html:
        return "", _clean_ws(html), []
    soup = BeautifulSoup(html, "html.parser")
    title = ""
    if soup.title and soup.title.string:
        title = soup.title.string.strip()[:500]
    hrefs = [a.get("href") for a in soup.find_all("a", href=True)][:MAX_ITEMS * 2]
    for tag in soup(STRIP_TAGS):
        tag.decompose()
    full_text = _clean_ws(soup.get_text(separator="\n"))
    # Remove a "moldura" do site (menu, cabeçalho, rodapé, barra lateral)
    for tag in soup(LAYOUT_TAGS):
        tag.decompose()
    for tag in soup.find_all(attrs={"role": LAYOUT_ROLES}):
        tag.decompose()
    text = _clean_ws(soup.get_text(separator="\n"))
    # Se a página era quase toda "moldura", mantém o texto completo
    if len(text) < 200 and len(full_text) > len(text) * 2:
        text = full_text
    return title, text, hrefs


def _clean_ws(text: str) -> str:
    lines = []
    for line in text.splitlines():
        line = re.sub(r"[ \t\r\f\v ]+", " ", line).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


def extract_ips(text: str) -> set:
    """Somente IPs públicos (globais) IPv4/IPv6."""
    found = set()
    for m in IPV4_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if ip.is_global:
            found.add(str(ip))
        if len(found) >= MAX_ITEMS:
            return found
    for m in IPV6_CANDIDATE_RE.finditer(text):
        cand = m.group(0)
        if cand.count(":") < 2:
            continue
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if ip.version == 6 and ip.is_global:
            found.add(str(ip))
        if len(found) >= MAX_ITEMS:
            break
    return found


def extract_indicators(text: str) -> set:
    """Retorna set de (kind, value) para e-mails, hashes e CVEs."""
    out = set()
    for m in EMAIL_RE.finditer(text):
        out.add(("email", m.group(0).lower()))
    for kind, rx in (("sha256", SHA256_RE), ("sha1", SHA1_RE), ("md5", MD5_RE)):
        for m in rx.finditer(text):
            if _looks_like_hash(m.group(0)):
                out.add((kind, m.group(0).lower()))
    for m in CVE_RE.finditer(text):
        out.add(("cve", m.group(0).upper()))
    if len(out) > MAX_ITEMS:
        out = set(list(out)[:MAX_ITEMS])
    return out


def extract_onion_links(base_url: str, hrefs: list, text: str) -> set:
    links = set()
    for href in hrefs:
        url = normalize_dark_url(href, base_url)
        if url:
            links.add(url)
    # Endereços .onion citados em texto puro (comum em pastes e diretórios)
    for rx in (ONION_IN_TEXT_RE, I2P_IN_TEXT_RE):
        for m in rx.finditer(text):
            url = normalize_dark_url("http://" + m.group(1).lower() + "/")
            if url:
                links.add(url)
            if len(links) >= MAX_ITEMS:
                return links
    return links


def parse(base_url: str, body: str, content_type: str) -> dict:
    is_html = "html" in content_type
    title, text, hrefs = html_to_text(body, is_html)
    return {
        "title": title,
        "text": text,
        "ips": extract_ips(text),
        "indicators": extract_indicators(text),
        "links": extract_onion_links(base_url, hrefs, text),
    }
