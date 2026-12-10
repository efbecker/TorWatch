"""Texto repetido entre páginas do mesmo domínio (menus, avisos, rodapés).

O conteúdo completo continua indexado; o boilerplate só é retirado dos trechos
exibidos na pesquisa, para que cada resultado mostre o que a página tem de próprio.
"""
from collections import Counter

SAMPLE_PAGES = 30
MIN_PAGES = 3
THRESHOLD = 0.5      # linha presente em >= 50% das páginas amostradas
MAX_LINE_LEN = 300   # linhas longas raramente são menu


def compute(contents: list) -> list:
    if len(contents) < MIN_PAGES:
        return []
    counter = Counter()
    for content in contents:
        lines = {ln.strip() for ln in (content or "").splitlines() if 0 < len(ln.strip()) <= MAX_LINE_LEN}
        counter.update(lines)
    limit = max(2, THRESHOLD * len(contents))
    return sorted(line for line, n in counter.items() if n >= limit)[:500]


def update_domain(conn, domain_id: int) -> None:
    rows = conn.execute(
        """SELECT left(content, 20000) AS content FROM pages WHERE domain_id = %s
           ORDER BY last_crawled_at DESC LIMIT %s""",
        (domain_id, SAMPLE_PAGES),
    ).fetchall()
    conn.execute("UPDATE domains SET boilerplate = %s, boilerplate_at = now() WHERE id = %s",
                 (compute([r["content"] for r in rows]), domain_id))


def strip(content: str, boilerplate) -> str:
    if not boilerplate:
        return content or ""
    common = set(boilerplate)
    kept = [ln for ln in (content or "").splitlines() if ln.strip() not in common]
    return "\n".join(kept)


def snippet(content: str, boilerplate, length: int = 320, focus=None) -> str:
    """Trecho sem boilerplate; com focus (ex.: IPs encontrados), centraliza no termo."""
    text = " ".join(strip(content, boilerplate).split())
    if not text:
        text = " ".join((content or "").split())
    start = 0
    for term in focus or []:
        idx = text.find(str(term))
        if idx >= 0:
            start = max(0, idx - length // 3)
            break
    out = text[start:start + length]
    return ("…" if start > 0 else "") + out + ("…" if start + length < len(text) else "")
