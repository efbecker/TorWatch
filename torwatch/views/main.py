"""Dashboard, pesquisa e visualização de snapshots."""
from datetime import date

from flask import Blueprint, abort, g, render_template, request

from .. import audit, client_ip, db
from .. import search as search_mod

bp = Blueprint("main", __name__)


def dashboard_stats():
    return db.query_one(
        """SELECT
             (SELECT count(*) FROM pages)                                   AS pages,
             (SELECT count(*) FROM domains WHERE kind IN ('onion', 'i2p'))   AS domains,
             (SELECT count(*) FROM domains WHERE kind = 'i2p')               AS domains_i2p,
             (SELECT count(*) FROM domains WHERE kind IN ('onion', 'i2p') AND last_ok_at IS NOT NULL) AS domains_online,
             (SELECT count(*) FROM pages WHERE origin NOT IN ('tor', 'i2p')) AS api_items,
             (SELECT count(*) FROM page_ips)                                AS ips,
             (SELECT count(*) FROM crawl_queue WHERE status = 'pending')    AS queue_pending,
             (SELECT count(*) FROM crawl_queue WHERE status = 'error')      AS queue_error,
             (SELECT count(*) FROM pages WHERE last_crawled_at > now() - interval '24 hours') AS pages_24h,
             (SELECT count(*) FROM alerts WHERE status = 'new')             AS alerts_new,
             (SELECT count(*) FROM sources WHERE enabled)                   AS sources"""
    )


def crawler_status():
    return db.query(
        """SELECT worker_id, state, current_url, pages_ok, pages_failed, started_at, updated_at,
                  (updated_at > now() - interval '3 minutes') AS alive
           FROM crawler_heartbeat ORDER BY started_at, worker_id LIMIT 12"""
    )


@bp.route("/")
def dashboard():
    alerts = db.query(
        """SELECT a.id, a.matched_value, a.severity, a.status, a.created_at,
                  r.kind, r.value AS rule_value, p.url
           FROM alerts a JOIN watchlist_rules r ON r.id = a.rule_id
           JOIN pages p ON p.id = a.page_id
           ORDER BY a.created_at DESC LIMIT 10"""
    )
    recent = db.query(
        """SELECT p.id, p.url, p.title, p.last_crawled_at, p.origin FROM pages p
           ORDER BY p.last_crawled_at DESC LIMIT 8"""
    )
    failures = db.query(
        """SELECT url, status, attempts, last_error, next_run_at FROM crawl_queue
           WHERE last_error <> '' ORDER BY coalesce(finished_at, next_run_at) DESC LIMIT 5"""
    )
    from datetime import timedelta
    return render_template("dashboard.html", stats=dashboard_stats(), alerts=alerts,
                           recent=recent, workers=crawler_status(), failures=failures,
                           yesterday=(date.today() - timedelta(days=1)).isoformat())


def _parse_date(value):
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


@bp.route("/pesquisa")
def search():
    q = (request.args.get("q") or "").strip()[:500]
    domain = (request.args.get("domain") or "").strip()[:70]
    net = request.args.get("rede", "")
    net = net if net in ("tor", "i2p", "api") else ""
    date_from = _parse_date(request.args.get("from"))
    date_to = _parse_date(request.args.get("to"))
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    result = None
    if q or domain or date_from or date_to or net or "q" in request.args:
        result = search_mod.search(q, page, domain, date_from, date_to, network=net)
        if q and page == 1:
            audit.log("search", user=g.user, ip=client_ip(), query=q, kind=result["kind"],
                      domain=domain, results=result["total"])
    return render_template("search.html", q=q, domain=domain, date_from=date_from,
                           date_to=date_to, net=net, result=result)


@bp.route("/pagina/<int:page_id>")
def page_view(page_id):
    page = db.query_one(
        """SELECT p.*, d.host, s.name AS source_name, s.url AS source_url
           FROM pages p JOIN domains d ON d.id = p.domain_id
           LEFT JOIN sources s ON s.id = p.source_id WHERE p.id = %s""",
        (page_id,),
    )
    if not page:
        abort(404)
    ips = db.query("SELECT ip FROM page_ips WHERE page_id = %s ORDER BY ip", (page_id,))
    indicators = db.query(
        "SELECT kind, value FROM page_indicators WHERE page_id = %s ORDER BY kind, value", (page_id,))
    links = db.query(
        "SELECT target_url FROM page_links WHERE page_id = %s ORDER BY target_url LIMIT 500", (page_id,))
    alerts = db.query(
        """SELECT a.id, a.matched_value, a.severity, a.status, r.kind, r.value AS rule_value
           FROM alerts a JOIN watchlist_rules r ON r.id = a.rule_id WHERE a.page_id = %s
           ORDER BY a.created_at DESC""",
        (page_id,),
    )
    audit.log("page_view", user=g.user, ip=client_ip(), page_id=page_id, url=page["url"])
    return render_template("page.html", page=page, ips=ips, indicators=indicators,
                           links=links, alerts=alerts)


@bp.route("/dominios")
def domains():
    q = (request.args.get("q") or "").strip().lower()[:70]
    collected = request.args.get("coletados") == "1"
    net = request.args.get("rede", "")
    kinds = [net] if net in ("onion", "i2p") else ["onion", "i2p"]
    rows = db.query(
        """SELECT d.*, (SELECT count(*) FROM pages p WHERE p.domain_id = d.id) AS pages
           FROM domains d WHERE d.kind = ANY(%s) AND (%s = '' OR d.host LIKE %s)
             AND (NOT %s OR d.last_ok_at IS NOT NULL)
           ORDER BY d.last_seen_at DESC LIMIT 300""",
        (kinds, q, f"%{q}%", collected),
    )
    counts = {r["kind"]: r["n"] for r in db.query(
        "SELECT kind, count(*) AS n FROM domains WHERE kind IN ('onion', 'i2p') GROUP BY kind")}
    return render_template("domains.html", domains=rows, q=q, collected=collected, net=net, counts=counts)


@bp.route("/ips")
def ips():
    q = (request.args.get("q") or "").strip()[:60]
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    per_page = 100
    params = []
    where = ""
    if q:
        kind, net = search_mod.classify(q)
        if kind == "cidr":
            where = "WHERE i.ip <<= %s::inet"
            params.append(str(net))
    rows = db.query(
        f"""SELECT i.ip, family(i.ip) AS family, count(DISTINCT i.page_id) AS pages,
                   count(DISTINCT p.domain_id) AS domains, max(p.last_crawled_at) AS last_seen,
                   count(*) OVER () AS total
            FROM page_ips i JOIN pages p ON p.id = i.page_id {where}
            GROUP BY i.ip ORDER BY max(p.last_crawled_at) DESC, i.ip
            LIMIT %s OFFSET %s""",
        (*params, per_page, (page - 1) * per_page),
    )
    total = rows[0]["total"] if rows else 0
    return render_template("ips.html", rows=rows, q=q, page=page, total=total,
                           pages=max(1, -(-total // per_page)))
