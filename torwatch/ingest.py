"""Gravação de documentos no índice (páginas .onion do crawler e itens de conectores de API)."""
import hashlib

from . import boilerplate
from . import watchlist as wl
from .crawler import parser


def store_page(conn, *, host, url, title, text, ips=None, indicators=None, links=None,
               source_id=None, depth=0, http_status=200, content_type="text/plain", size=None,
               sha256=None, origin="tor", connector_id=None, domain_kind="onion", published_at=None):
    """Insere/atualiza a página e seus indicadores e cruza com a watchlist.

    Retorna (page_id, domain_id, alertas_novos).
    """
    if ips is None:
        ips = parser.extract_ips(f"{title}\n{text}")
    if indicators is None:
        indicators = parser.extract_indicators(f"{title}\n{text}")
    links = links or set()
    raw = text.encode("utf-8", "replace")
    domain_id = conn.execute(
        """INSERT INTO domains (host, last_ok_at, kind) VALUES (%s, now(), %s)
           ON CONFLICT (host) DO UPDATE SET last_seen_at = now(), last_ok_at = now()
           RETURNING id""",
        (host[:70], domain_kind),
    ).fetchone()["id"]

    page_id = conn.execute(
        """INSERT INTO pages (url, domain_id, source_id, depth, http_status, content_type,
                              size_bytes, content_sha256, title, content, origin, connector_id,
                              published_at)
           VALUES (%(url)s, %(domain_id)s, %(source_id)s, %(depth)s, %(status)s, %(ctype)s,
                   %(size)s, %(sha)s, %(title)s, %(content)s, %(origin)s, %(connector_id)s,
                   %(published_at)s)
           ON CONFLICT (url) DO UPDATE SET
               http_status = EXCLUDED.http_status, content_type = EXCLUDED.content_type,
               size_bytes = EXCLUDED.size_bytes, title = EXCLUDED.title,
               content = EXCLUDED.content, last_crawled_at = now(),
               source_id = COALESCE(EXCLUDED.source_id, pages.source_id),
               depth = LEAST(EXCLUDED.depth, pages.depth),
               published_at = COALESCE(EXCLUDED.published_at, pages.published_at),
               last_changed_at = CASE WHEN pages.content_sha256 <> EXCLUDED.content_sha256
                                      THEN now() ELSE pages.last_changed_at END,
               content_sha256 = EXCLUDED.content_sha256
           RETURNING id""",
        {"url": url, "domain_id": domain_id, "source_id": source_id, "depth": depth,
         "status": http_status, "ctype": content_type, "size": size if size is not None else len(raw),
         "sha": sha256 or hashlib.sha256(raw).hexdigest(), "title": (title or "")[:500],
         "content": text, "origin": origin, "connector_id": connector_id,
         "published_at": published_at},
    ).fetchone()["id"]

    conn.execute("DELETE FROM page_ips WHERE page_id = %s", (page_id,))
    conn.execute("DELETE FROM page_indicators WHERE page_id = %s", (page_id,))
    conn.execute("DELETE FROM page_links WHERE page_id = %s", (page_id,))
    with conn.cursor() as cur:
        if ips:
            cur.executemany("INSERT INTO page_ips (page_id, ip) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                            [(page_id, ip) for ip in ips])
        if indicators:
            cur.executemany("INSERT INTO page_indicators (page_id, kind, value) VALUES (%s, %s, %s) "
                            "ON CONFLICT DO NOTHING", [(page_id, k, v) for k, v in indicators])
        if links:
            cur.executemany("INSERT INTO page_links (page_id, target_url) VALUES (%s, %s) "
                            "ON CONFLICT DO NOTHING", [(page_id, link) for link in links])

    if domain_kind in ("onion", "i2p"):
        boilerplate.update_domain(conn, domain_id)
    return page_id, domain_id, wl.match_page(conn, page_id, title or "", text)
