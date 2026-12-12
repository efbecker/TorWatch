"""Busca full-text (tsvector) e por IP/CIDR (inet <<=)."""
import ipaddress
import re

from . import boilerplate, db

PAGE_SIZE = 20


def classify(q: str):
    """Retorna ('cidr', network) se a consulta for IP ou bloco; senão ('text', q)."""
    q = (q or "").strip()
    if not q:
        return "empty", None
    try:
        net = ipaddress.ip_network(q, strict=False)
        return "cidr", net
    except ValueError:
        return "text", q


SIMPLE_QUERY_RE = re.compile(r"^[\w\s.@-]+$")


def text_query(q: str):
    """(função SQL, termo). Consulta simples (só palavras) vira busca por prefixo:
    "armazem" encontra "armazém", "armazemdc", "armazem.cloud". Com aspas, OR ou "-",
    usa a sintaxe de websearch (frase exata, exclusão)."""
    if SIMPLE_QUERY_RE.match(q) and q.strip().lower() != "or":
        words = [w for w in re.split(r"[\s]+", q.strip()) if w.strip(".-@")]
        if words and not any(w.startswith("-") for w in words):
            return "to_tsquery", " & ".join(
                "'" + w.replace("'", "") + "'" + (":*" if len(w) >= 3 else "") for w in words)
    return "websearch_to_tsquery", q


def _substring_search(q: str, extra: str, params: list):
    """Plano B quando o índice não acha nada: procura o trecho literal (sem acento) dentro
    das palavras, ex.: parte de uma URL ou de um nome colado. Limitado e com timeout."""
    needle = q.strip().strip('"').strip()
    if len(needle) < 3:
        return []
    like = "%" + needle.replace("\\", "").replace("%", "").replace("_", "\\_") + "%"
    with db.connection() as conn:
        conn.execute("SET LOCAL statement_timeout = '15s'")
        try:
            return conn.execute(f"""
                SELECT p.id, p.url, p.title, d.host, p.origin, p.last_crawled_at,
                       NULL::text AS snippet, NULL::inet[] AS matched_ips,
                       left(p.content, 8000) AS body, d.boilerplate,
                       count(*) OVER () AS total
                FROM pages p JOIN domains d ON d.id = p.domain_id
                WHERE (unaccent(p.title) ILIKE unaccent(%s) OR p.url ILIKE %s
                       OR unaccent(left(p.content, 200000)) ILIKE unaccent(%s)) {extra}
                ORDER BY p.last_crawled_at DESC
                LIMIT %s""", (like, like, like, *params, PAGE_SIZE)).fetchall()
        except Exception:  # timeout: melhor sem resultado do que erro na tela
            conn.rollback()
            return []


def search(q: str, page: int = 1, domain: str = "", date_from=None, date_to=None, network: str = ""):
    kind, value = classify(q)
    fallback = False
    offset = (max(page, 1) - 1) * PAGE_SIZE
    filters, params = [], []
    if domain:
        filters.append("d.host ILIKE %s")
        params.append(f"%{domain.strip().lower()}%")
    if network in ("tor", "i2p"):
        filters.append("p.origin = %s")
        params.append(network)
    elif network == "api":
        filters.append("p.origin NOT IN ('tor', 'i2p')")
    if date_from:
        filters.append("p.last_crawled_at >= %s")
        params.append(date_from)
    if date_to:
        filters.append("p.last_crawled_at < (%s::date + 1)")
        params.append(date_to)
    extra = (" AND " + " AND ".join(filters)) if filters else ""

    if kind == "empty":
        sql = f"""
            SELECT p.id, p.url, p.title, d.host, p.origin, p.last_crawled_at,
                   left(p.content, 8000) AS body, d.boilerplate, NULL::inet[] AS matched_ips,
                   count(*) OVER () AS total
            FROM pages p JOIN domains d ON d.id = p.domain_id
            WHERE TRUE {extra}
            ORDER BY p.last_crawled_at DESC
            LIMIT %s OFFSET %s"""
        rows = db.query(sql, (*params, PAGE_SIZE, offset))
    elif kind == "cidr":
        sql = f"""
            SELECT p.id, p.url, p.title, d.host, p.origin, p.last_crawled_at,
                   left(p.content, 8000) AS body, d.boilerplate, m.ips AS matched_ips,
                   count(*) OVER () AS total
            FROM (
                SELECT page_id, array_agg(ip ORDER BY ip) AS ips
                FROM page_ips WHERE ip <<= %s::inet GROUP BY page_id
            ) m
            JOIN pages p ON p.id = m.page_id
            JOIN domains d ON d.id = p.domain_id
            WHERE TRUE {extra}
            ORDER BY p.last_crawled_at DESC
            LIMIT %s OFFSET %s"""
        rows = db.query(sql, (str(value), *params, PAGE_SIZE, offset))
    else:
        tsfunc, term = text_query(value)
        sql = f"""
            WITH q AS (SELECT {tsfunc}('torwatch', %s) AS tsq)
            SELECT p.id, p.url, p.title, d.host, p.origin, p.last_crawled_at,
                   ts_headline('torwatch', left(p.content, 200000), q.tsq,
                       'StartSel=' || chr(1) || ', StopSel=' || chr(2) ||
                       ', MaxFragments=3, MaxWords=35, MinWords=12, FragmentDelimiter=" … "')
                       AS snippet,
                   NULL::inet[] AS matched_ips,
                   left(p.content, 8000) AS body, d.boilerplate,
                   ts_rank_cd(p.content_tsv, q.tsq) AS rank,
                   count(*) OVER () AS total
            FROM pages p JOIN domains d ON d.id = p.domain_id, q
            WHERE p.content_tsv @@ q.tsq {extra}
            ORDER BY rank DESC, p.last_crawled_at DESC
            LIMIT %s OFFSET %s"""
        rows = db.query(sql, (term, *params, PAGE_SIZE, offset))
        if not rows and page == 1:
            rows = _substring_search(value, extra, params)
            fallback = bool(rows)

    for r in rows:
        body, bp = r.pop("body", ""), r.pop("boilerplate", [])
        if kind == "text" and "\x01" in (r.get("snippet") or ""):
            continue  # ts_headline já trouxe o trecho em volta dos termos, com destaque
        r["snippet"] = boilerplate.snippet(body, bp, focus=[str(ip) for ip in (r.get("matched_ips") or [])])
    total = rows[0]["total"] if rows else 0
    return {
        "kind": kind,
        "query": q,
        "network": str(value) if kind == "cidr" else None,
        "fallback": fallback,
        "results": rows,
        "total": total,
        "page": page,
        "pages": max(1, -(-total // PAGE_SIZE)),
    }
