"""Testes de integração (requer PostgreSQL de teste).

  TORWATCH_DATABASE_URL=postgresql:///torwatch_test TORWATCH_COOKIE_SECURE=false \
      python -m pytest -q tests
"""
import os
import re

import pytest

os.environ.setdefault("TORWATCH_COOKIE_SECURE", "false")
os.environ.setdefault("TORWATCH_SECRET_KEY", "test")
os.environ.setdefault("TORWATCH_TRUSTED_PROXIES", "0")

from pathlib import Path  # noqa: E402

from torwatch import create_app, db, security, settings, tor_control  # noqa: E402

tor_control.socks_open = lambda: True  # testes não dependem de um Tor real
from torwatch.crawler import fetcher, parser, worker  # noqa: E402
from torwatch.crawler.urls import normalize_onion_url  # noqa: E402

ONION = "a" * 50 + "bcdefg"  # 56 chars base32
ONION2 = "b" * 50 + "cdefgh"
SEED = f"http://{ONION}.onion/"
PASSWORD = "Sup3r$enhaForte!"


@pytest.fixture(autouse=True)
def clean_db():
    sql = (Path(__file__).resolve().parent.parent / "schema.sql").read_text()
    with db.connection() as conn:
        conn.execute(sql)
        conn.execute("""TRUNCATE users, sessions, login_attempts, audit_log, sources, domains,
                        crawl_queue, pages, watchlist_rules, alerts, crawler_heartbeat, connectors,
                        runtime_cache, event_log
                        RESTART IDENTITY CASCADE""")
    db.execute("INSERT INTO users (username, password_hash, role) VALUES ('admin', %s, 'admin')",
               (security.hash_password(PASSWORD),))
    db.execute("INSERT INTO users (username, password_hash, role) VALUES ('ana', %s, 'analyst')",
               (security.hash_password(PASSWORD),))
    yield


@pytest.fixture
def app():
    return create_app(testing=True)


def _login(client, username="admin", password=PASSWORD):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text).group(1)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token})


def _csrf(client):
    html = client.get("/").text
    return re.search(r'name="csrf-token" content="([0-9a-f]+)"', html).group(1)


# ---------------------------------------------------------------------------
def test_requires_login(app):
    c = app.test_client()
    assert c.get("/").status_code == 302
    assert c.get("/api/tor/status").status_code == 401


def test_login_logout_and_headers(app):
    c = app.test_client()
    r = _login(c)
    assert r.status_code == 302 and r.headers["Location"].endswith("/")
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    r = c.get("/")
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"
    token = _csrf(c)
    assert c.post("/logout", data={"csrf_token": token}).status_code == 302
    assert c.get("/").status_code == 302


def test_login_csrf_required(app):
    c = app.test_client()
    c.get("/login")
    r = c.post("/login", data={"username": "admin", "password": PASSWORD, "csrf_token": "x"})
    assert r.status_code == 400


def test_post_without_csrf_rejected(app):
    c = app.test_client()
    _login(c)
    r = c.post("/watchlist/nova", data={"kind": "keyword", "value": "acme"})
    assert r.status_code == 400


def test_bruteforce_lockout(app):
    c = app.test_client()
    for _ in range(5):
        _login(c, password="errada")
    # Senha correta agora deve falhar (conta e IP bloqueados)
    r = _login(c)
    assert r.headers["Location"].endswith("/login")
    locked = db.scalar("SELECT locked_until IS NOT NULL FROM users WHERE username='admin'")
    assert locked
    assert db.scalar("SELECT count(*) FROM audit_log WHERE action='login_failed'") >= 5


def test_analyst_cannot_admin(app):
    c = app.test_client()
    _login(c, "ana")
    assert c.get("/admin/usuarios").status_code == 403
    token = _csrf(c)
    r = c.post("/api/tor/newnym", headers={"X-CSRF-Token": token})
    assert r.status_code == 403


def test_admin_creates_user_and_forced_password_change(app):
    c = app.test_client()
    _login(c)
    token = _csrf(c)
    r = c.post("/admin/usuarios/novo", data={"csrf_token": token, "username": "joao",
                                             "password": "fraca", "role": "analyst"})
    assert db.scalar("SELECT count(*) FROM users WHERE username='joao'") == 0
    r = c.post("/admin/usuarios/novo", data={"csrf_token": token, "username": "joao",
                                             "password": "Analista#Seg2026!", "role": "analyst"})
    assert r.status_code == 302
    c2 = app.test_client()
    _login(c2, "joao", "Analista#Seg2026!")
    r = c2.get("/")
    assert r.status_code == 302 and "/conta/senha" in r.headers["Location"]


def test_watchlist_cidr_and_search(app):
    c = app.test_client()
    _login(c)
    token = _csrf(c)
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "cidr", "value": "200.10.20.0/22",
                                    "severity": "critical"})
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "keyword", "value": "Acme Datacenter",
                                    "severity": "high"})
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "asn", "value": "as 64512"})
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "domain", "value": "acme.com.br"})
    assert db.scalar("SELECT count(*) FROM watchlist_rules") == 4

    c.post("/fontes/nova", data={"csrf_token": token, "url": SEED, "max_depth": "2",
                                 "same_domain_only": "0", "recrawl_hours": "24"})
    assert db.scalar("SELECT count(*) FROM sources") == 1

    html = f"""<html><head><title>Leak dump</title><script>alert(1)</script></head><body>
      <p>Vendendo acesso RDP da ACME datacenter, servidores 200.10.21.47 e 8.8.8.8, 10.0.0.1.</p>
      <p>Contato: vendedor@acme.com.br — ASN 64512 — CVE-2024-3400</p>
      <p>hash 5d41402abc4b2a76b9719d911017c592</p>
      <a href="/page2">next</a> <a href="http://{ONION2}.onion/x#frag">other</a>
      <a href="https://example.com/">clear</a></body></html>"""

    def fake_fetch(_session, url, _timeout, _max):
        return {"url": url, "status": 200, "content_type": "text/html", "size": len(html),
                "sha256": "0" * 64, "body": html}

    fetcher.fetch = fake_fetch
    w = worker.Worker()
    w.schedule_sources()
    item = w.claim()
    assert item["url"] == SEED
    w.process(item)

    page = db.query_one("SELECT * FROM pages")
    assert page["title"] == "Leak dump"
    assert "alert(1)" not in page["content"]
    ips = {str(r["ip"]) for r in db.query("SELECT ip FROM page_ips")}
    assert ips == {"200.10.21.47", "8.8.8.8"}
    kinds = {r["kind"] for r in db.query("SELECT kind FROM page_indicators")}
    assert {"email", "cve", "md5"} <= kinds
    queued = {r["url"]: r["depth"] for r in db.query("SELECT url, depth FROM crawl_queue")}
    assert queued[f"http://{ONION}.onion/page2"] == 1
    assert queued[f"http://{ONION2}.onion/x"] == 1
    assert not any("example.com" in u for u in queued)

    alerts = db.query("""SELECT r.kind, a.matched_value FROM alerts a
                         JOIN watchlist_rules r ON r.id = a.rule_id""")
    kinds = {a["kind"] for a in alerts}
    assert kinds == {"cidr", "keyword", "asn", "domain"}, alerts

    r = c.get("/pesquisa", query_string={"q": "200.10.20.0/22"})
    assert "Leak dump" in r.text and "200.10.21.47" in r.text
    r = c.get("/pesquisa", query_string={"q": '"rdp da acme"'})
    assert "Leak dump" in r.text and "<mark>" in r.text
    r = c.get("/pesquisa", query_string={"q": "inexistente"})
    assert "Nenhum resultado" in r.text
    assert db.scalar("SELECT count(*) FROM audit_log WHERE action='search'") == 3

    r = c.get(f"/pagina/{page['id']}")
    assert r.status_code == 200 and "<script>" not in r.text.split("<main")[1].split("</main>")[0]

    # Triagem
    alert_id = db.scalar("SELECT id FROM alerts LIMIT 1")
    c.post(f"/alertas/{alert_id}/status", data={"csrf_token": token, "status": "resolved"})
    assert db.scalar("SELECT status FROM alerts WHERE id=%s", (alert_id,)) == "resolved"

    # Páginas que renderizam
    for path in ("/", "/alertas", "/watchlist", "/fontes", "/fila", "/dominios",
                 "/admin/usuarios", "/admin/configuracoes", "/admin/auditoria"):
        assert c.get(path).status_code == 200, path


def test_depth_and_same_domain(app):
    db.execute("""INSERT INTO sources (url, max_depth, same_domain_only) VALUES (%s, 1, TRUE)""", (SEED,))
    html = f'<a href="/a">a</a><a href="http://{ONION2}.onion/">b</a>'
    fetcher.fetch = lambda s, url, t, m: {"url": url, "status": 200, "content_type": "text/html",
                                          "size": 1, "sha256": "1" * 64, "body": html}
    w = worker.Worker()
    w.schedule_sources()
    w.process(w.claim())
    q = {r["url"]: r for r in db.query("SELECT url, source_id, depth FROM crawl_queue")}
    assert f"http://{ONION}.onion/a" in q
    # descoberta automática: o domínio externo entra só pela página inicial, sem fonte
    ext = q[f"http://{ONION2}.onion/"]
    assert ext["source_id"] is None and ext["depth"] == 1
    items = {i["url"]: i for i in (w.claim(), w.claim())}
    # profundidade 1 da fonte alcançada: a página /a não enfileira mais nada
    item = items[f"http://{ONION}.onion/a"]
    assert item["depth"] == 1
    fetcher.fetch = lambda s, url, t, m: {"url": url, "status": 200, "content_type": "text/html",
                                          "size": 1, "sha256": "2" * 64, "body": '<a href="/b">b</a>'}
    w.process(item)
    assert db.scalar("SELECT count(*) FROM crawl_queue WHERE url LIKE '%%/b'") == 0
    # domínio externo foi registrado como descoberto
    assert db.scalar("SELECT count(*) FROM domains WHERE host = %s", (f"{ONION2}.onion",)) == 1
    # o domínio descoberto é coletado e os links internos dele seguem (profundidade global)
    item = items[f"http://{ONION2}.onion/"]
    fetcher.fetch = lambda s, url, t, m: {"url": url, "status": 200, "content_type": "text/html",
                                          "size": 1, "sha256": "3" * 64, "body": '<a href="/c">c</a>'}
    w.process(item)
    assert db.scalar("SELECT depth FROM crawl_queue WHERE url = %s", (f"http://{ONION2}.onion/c",)) == 2


def test_discovery_can_be_disabled_and_backfills(app):
    settings.set_many({"discover_new_domains": False})
    db.execute("INSERT INTO sources (url, max_depth, same_domain_only) VALUES (%s, 1, TRUE)", (SEED,))
    fetcher.fetch = lambda s, url, t, m: {"url": url, "status": 200, "content_type": "text/html",
                                          "size": 1, "sha256": "4" * 64,
                                          "body": f'<a href="http://{ONION2}.onion/x">b</a>'}
    w = worker.Worker()
    w.schedule_sources()
    w.process(w.claim())
    assert db.scalar("SELECT count(*) FROM crawl_queue WHERE host = %s", (f"{ONION2}.onion",)) == 0
    # ao religar, os domínios já descobertos e nunca coletados entram na fila
    settings.set_many({"discover_new_domains": True})
    w.reload_settings()
    w.queue_discovered()
    assert db.scalar("SELECT url FROM crawl_queue WHERE host = %s", (f"{ONION2}.onion",)) == \
        f"http://{ONION2}.onion/"


def test_url_normalization_and_parser():
    assert normalize_onion_url(SEED + "#x") == SEED
    assert normalize_onion_url("http://example.com/") is None
    assert normalize_onion_url("ftp://" + ONION + ".onion/") is None
    assert normalize_onion_url("http://short.onion/") is None
    ips = parser.extract_ips("a 1.2.3.4. b 192.168.0.1 c 2001:4860:4860::8888 d 12:30:45 e 999.1.1.1")
    assert ips == {"1.2.3.4", "2001:4860:4860::8888"}


def test_password_policy():
    assert security.password_problems("curta")
    assert not security.password_problems("Uma$enhaBoa2026")
    assert security.password_problems("admin$Senha2026", "admin")
    assert not security.password_problems(security.generate_password())


def test_tor_status_offline_and_details(app):
    c = app.test_client()
    _login(c)
    d = c.get("/api/tor/status").get_json()
    assert d["state"] in ("offline", "stopped", "bootstrapping") and "bootstrap_phase" in d
    # sem cache: dispara a consulta em segundo plano e responde na hora
    calls = []
    orig = tor_control._job
    tor_control._job = lambda e, s: calls.append((e, s))
    try:
        d = c.get("/api/tor/details").get_json()
        assert d["pending"] is True and d["exit"] == {}
        d = c.get("/api/tor/details").get_json()  # trava entre workers: não dispara de novo
        assert d["pending"] is True
    finally:
        tor_control._job = orig
    assert calls == [(True, True)]
    db.execute("DELETE FROM runtime_cache")
    tor_control._save("tor_exit", {"ip": "185.220.101.1", "is_tor": True, "country": "DE"})
    tor_control._save("server_info", {"ip": "200.1.2.3", "country": "BR"})
    d = c.get("/api/tor/details").get_json()
    assert d["exit"]["ip"] == "185.220.101.1" and d["server"]["country"] == "BR"
    assert d["pending"] is False


def test_boilerplate_removed_from_snippets(app):
    from torwatch import search
    db.execute("INSERT INTO sources (url, max_depth, same_domain_only) VALUES (%s, 0, TRUE)", (SEED,))
    menu = "Unfortunately no JS version\nAbout\nAdd Service\nPrivacy Policy\n"
    w = worker.Worker()
    for i, body in enumerate(["Página inicial do diretório", "Termos de uso do serviço",
                              "Sobre a equipe do projeto", "Lista negra de serviços"]):
        html = (f"<html><title>P{i}</title><body><nav>Home | Login</nav><div>"
                + menu.replace("\n", "<br>") + f"</div><p>{body}</p><footer>© 2026</footer></body></html>")
        fetcher.fetch = lambda s, url, t, m, h=html: {"url": url, "status": 200, "content_type": "text/html",
                                                       "size": 1, "sha256": "3" * 64, "body": h}
        url = f"{SEED}p{i}"
        db.execute("INSERT INTO crawl_queue (url, host, source_id, depth) VALUES (%s, %s, 1, 0)",
                   (url, f"{ONION}.onion"))
        w.process(w.claim())
    content = db.scalar("SELECT content FROM pages WHERE url = %s", (f"{SEED}p0",))
    assert "Home | Login" not in content and "© 2026" not in content  # nav/footer descartados
    res = search.search("", 1, domain=ONION)
    assert res["total"] == 4
    for r in res["results"]:
        assert "Unfortunately" not in r["snippet"] and r["snippet"]


def test_dashboard_cards_are_links(app):
    c = app.test_client()
    _login(c)
    html = c.get("/").text
    hrefs = re.findall(r'<a href="([^"]+)" class="stat[" ]', html)
    assert len(hrefs) == 8
    for h in hrefs:
        assert c.get(h.replace("&amp;", "&")).status_code == 200, h
    assert "/pesquisa?q=" in html and "/ips" in html and "status=new" in html


def test_connectors_ingest_and_alert(app):
    from torwatch import connectors
    from torwatch.connectors import builtin  # noqa: F401
    c = app.test_client()
    _login(c)
    token = _csrf(c)
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "keyword", "value": "Acme Hosting",
                                    "severity": "high"})
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "cidr", "value": "200.10.20.0/22",
                                    "severity": "critical"})
    assert c.get("/admin/conectores").status_code == 200
    r = c.post("/admin/conectores/novo", data={"csrf_token": token, "kind": "ransomware_live",
                                               "name": "RL", "interval_minutes": "60", "countries": "BR",
                                               "import_leak_sites": "1"})
    assert r.status_code == 302
    r = c.post("/admin/conectores/novo", data={"csrf_token": token, "kind": "otx", "name": "OTX",
                                               "interval_minutes": "60", "api_key": "k123"})
    assert db.scalar("SELECT count(*) FROM connectors") == 2
    # sem chave: rejeitado
    c.post("/admin/conectores/novo", data={"csrf_token": token, "kind": "hibp", "domains": "x.com"})
    assert db.scalar("SELECT count(*) FROM connectors") == 2

    def fake_get_json(self, session, url, **kw):
        if url.endswith("/groups"):
            return [{"name": "lockbit3", "locations": [
                {"fqdn": f"{ONION2}.onion", "slug": f"http://{ONION2}.onion/leaks", "type": "DLS",
                 "available": True, "enabled": True},
                {"fqdn": f"{ONION}.onion", "slug": f"http://{ONION}.onion", "available": False}]}]
        if "recentvictims" in url:
            return [{"victim": "Acme Hosting Ltda", "group": "lockbit3", "country": "BR",
                     "attackdate": "2026-12-01 10:00:00", "website": "acme.com.br",
                     "description": "Dados de clientes publicados"},
                    {"victim": "Outra", "group": "akira", "country": "US"}]
        if "pulses/subscribed" in url:
            assert session.headers["X-OTX-API-KEY"] == "k123"
            return {"results": [{"id": "abc", "name": "Botnet C2", "modified": "2026-12-10T00:00:00",
                                 "indicators": [{"type": "IPv4", "indicator": "200.10.21.99"}]}],
                    "next": None}
        raise AssertionError(url)

    connectors.Connector.get_json = fake_get_json
    connectors.run_due()
    rows = {r["kind"]: r for r in db.query("SELECT * FROM connectors")}
    assert rows["ransomware_live"]["last_status"] == "ok", rows["ransomware_live"]["last_message"]
    assert rows["otx"]["last_status"] == "ok", rows["otx"]["last_message"]
    assert rows["otx"]["state"]["modified_since"].startswith("2026-12-10")
    # sites de vazamento online viraram fontes do crawler (o offline não)
    assert [r["url"] for r in db.query("SELECT url FROM sources")] == [f"http://{ONION2}.onion/leaks"]
    assert db.scalar("SELECT count(*) FROM pages WHERE origin = 'ransomware_live'") == 1  # filtro BR
    kinds = {r["kind"] for r in db.query(
        "SELECT r.kind FROM alerts a JOIN watchlist_rules r ON r.id = a.rule_id")}
    assert kinds == {"keyword", "cidr"}
    # domínios virtuais não contam como .onion
    html = c.get("/").text
    assert re.search(r'data-stat="domains">0<', html)
    r = c.get("/pesquisa", query_string={"q": "lockbit3"})
    assert "Acme Hosting" in r.text and "origin-badge" in r.text


def test_parallel_workers_do_not_share_host(app):
    for i, host in enumerate((ONION, ONION, ONION2)):
        db.execute("INSERT INTO crawl_queue (url, host, depth) VALUES (%s, %s, 0)",
                   (f"http://{host}.onion/{i}", f"{host}.onion"))
    w1, w2 = worker.Worker(0), worker.Worker(1)
    a, b = w1.claim(), w2.claim()
    assert {a["host"], b["host"]} == {f"{ONION}.onion", f"{ONION2}.onion"}
    assert worker.Worker(2).claim() is None  # o restante é do mesmo host em andamento
    settings.set_many({"crawler_workers": 50})
    assert worker.desired_workers() == 8
    settings.set_many({"crawler_workers": 3})
    assert worker.desired_workers() == 3


def test_accent_insensitive_search_and_watchlist(app):
    from torwatch import ingest, search
    c = app.test_client()
    _login(c)
    token = _csrf(c)
    c.post("/watchlist/nova", data={"csrf_token": token, "kind": "keyword", "value": "armazem",
                                    "severity": "high"})
    with db.connection() as conn:
        _pid, _did, alerts = ingest.store_page(
            conn, host=f"{ONION}.onion", url=SEED + "x", title="Lista de alvos",
            text="Acesso vendido ao ARMAZÉM Datacenter e ao painel armazemdc.com.br")
    assert [a["matched"] for a in alerts] == ["ARMAZÉM"]
    for q in ("armazem", "Armazém", "armazemdc", "armazem datacenter", '"armazém datacenter"'):
        assert search.search(q)["total"] == 1, q
    assert search.search("-armazem lista")["total"] == 0


def test_rescan_job_progress_and_substring_fallback(app):
    from torwatch import ingest, rescan, search
    with db.connection() as conn:
        for i in range(3):
            ingest.store_page(conn, host=f"{ONION}.onion", url=f"{SEED}h{i}", title=f"p{i}",
                              text="Contrate um HACKER hoje" if i else "nada aqui xyzhackerabc")
    db.execute("INSERT INTO watchlist_rules (kind, value, severity) VALUES ('keyword', 'hacker', 'low')")
    c = app.test_client()
    _login(c)
    assert c.get("/api/watchlist/rescan").get_json() == {"running": False}
    state = {"running": True, "total": 3, "done": 0, "alerts": 0, "error": None}
    rescan._save(state)
    assert rescan.start() is False  # já tem um rodando
    rescan.run(state)
    d = c.get("/api/watchlist/rescan").get_json()
    assert d["running"] is False and d["done"] == 3 and d["alerts"] == 2
    assert search.search("hacker")["total"] == 2
    r = search.search("zhacker")  # só existe dentro de outra palavra
    assert r["total"] == 1 and r["fallback"] is True


def test_logs_page_events_and_system(app, tmp_path, monkeypatch):
    import logging
    from torwatch import syslogs
    logging.getLogger("torwatch.crawler").warning("Falha ao coletar http://x.onion/: Timeout",
                                                  extra={"details": {"url": "http://x.onion/"}})
    logging.getLogger("torwatch.tor").info("Novo circuito solicitado (NEWNYM)")
    c = app.test_client()
    _login(c, "ana")
    assert c.get("/logs").status_code == 403
    assert c.get("/api/logs/events").status_code == 403
    c = app.test_client()
    _login(c)
    assert c.get("/logs").status_code == 200
    d = c.get("/api/logs/events?summary=1").get_json()
    msgs = [r["message"] for r in d["rows"]]
    assert "Novo circuito solicitado (NEWNYM)" in msgs and d["summary"]["warnings_1h"] >= 1
    assert d["summary"]["top"][0]["source"] == "crawler"
    only = c.get("/api/logs/events?source=crawler&level=warning").get_json()["rows"]
    assert only and all(r["source"] == "crawler" and r["level"] == "warning" for r in only)
    assert only[0]["details"]["url"] == "http://x.onion/"
    newest = max(r["id"] for r in d["rows"])
    assert c.get(f"/api/logs/events?after={newest}").get_json()["rows"] == []
    assert c.get("/api/logs/events?q=NEWNYM").get_json()["rows"][0]["source"] == "tor"
    # logs do Apache (arquivo) com filtro de nível
    (tmp_path / "torwatch_access.log").write_text(
        '1.1.1.1 - - [x] "GET / HTTP/1.1" 200 10\n2.2.2.2 - - [x] "GET /x HTTP/1.1" 502 10\n')
    monkeypatch.setattr(syslogs, "APACHE_DIR", str(tmp_path))
    r = c.get("/api/logs/system?source=apache_access&level=error").get_json()
    assert [x["text"][:7] for x in r["rows"]] == ["2.2.2.2"]
    r = c.get("/api/logs/system?source=apache_error").get_json()
    assert r["ok"] is False and "não existe" in r["error"]
    assert c.get("/api/logs/system?source=../../etc").get_json()["error"] == "Fonte inválida."
    # retenção
    db.execute("UPDATE event_log SET ts = now() - interval '10 days' WHERE source = 'tor'")
    from torwatch import eventlog
    assert eventlog.prune(7) >= 1


I2P_B32 = "c" * 52 + ".b32.i2p"


def test_i2p_urls_crawl_and_filters(app, monkeypatch):
    from torwatch import i2p_control, search
    from torwatch.crawler.urls import network_of, normalize_dark_url
    assert network_of("reg.i2p") == "i2p" and network_of(I2P_B32) == "i2p"
    assert network_of(f"{ONION}.onion") == "onion" and network_of("example.com") is None
    assert normalize_dark_url("/x#y", "http://reg.i2p/") == "http://reg.i2p/x"
    links = parser.extract_onion_links("http://reg.i2p/", ["http://forum.i2p/a"], f"veja {I2P_B32} e zzz.i2p.")
    assert links == {"http://forum.i2p/a", f"http://{I2P_B32}/", "http://zzz.i2p/"}

    # seed .onion que aponta para um .i2p: o .i2p é descoberto e vai para a fila
    db.execute("INSERT INTO sources (url, max_depth, same_domain_only) VALUES (%s, 1, TRUE)", (SEED,))
    seen = []

    def fake_fetch(s, url, t, m):
        seen.append((url, fetcher.proxies_for("i2p" if ".i2p" in url else "onion")["http"], t))
        body = '<a href="http://forum.i2p/">i2p</a>' if ".onion" in url else "<title>Forum I2P</title>hacker forum"
        return {"url": url, "status": 200, "content_type": "text/html", "size": 1, "sha256": "5" * 64, "body": body}

    monkeypatch.setattr(fetcher, "fetch", fake_fetch)
    w = worker.Worker()
    w.schedule_sources()
    w.process(w.claim())
    assert db.scalar("SELECT kind FROM domains WHERE host = 'forum.i2p'") == "i2p"
    item = w.claim()
    assert item["url"] == "http://forum.i2p/"
    # proxy do I2P fechado: volta para a fila em 5 min, sem penalizar
    monkeypatch.setattr(i2p_control, "proxy_open", lambda: False)
    w.process(item)
    row = db.query_one("SELECT status, attempts, next_run_at > now() + interval '4 minutes' AS later "
                       "FROM crawl_queue WHERE url = 'http://forum.i2p/'")
    assert row["status"] == "pending" and row["later"] and row["attempts"] == 0
    # proxy aberto: coleta pelo proxy HTTP do i2pd com timeout maior
    monkeypatch.setattr(i2p_control, "proxy_open", lambda: True)
    db.execute("UPDATE crawl_queue SET next_run_at = now() WHERE url = 'http://forum.i2p/'")
    w.process(w.claim())
    assert seen[-1] == ("http://forum.i2p/", "http://127.0.0.1:4444", 90)
    assert db.scalar("SELECT origin FROM pages WHERE url = 'http://forum.i2p/'") == "i2p"
    assert search.search("hacker", network="i2p")["total"] == 1
    assert search.search("hacker", network="tor")["total"] == 0

    c = app.test_client()
    _login(c)
    html = c.get("/dominios?rede=i2p").text
    assert "forum.i2p" in html and ONION not in html
    assert "1 .i2p" in c.get("/").text
    r = c.get("/pesquisa", query_string={"q": "hacker", "rede": "i2p"})
    assert "Forum I2P" in r.text

    # desligado nas Configurações: item .i2p é pulado
    settings.set_many({"i2p_enabled": False})
    w.reload_settings()
    db.execute("INSERT INTO crawl_queue (url, host, depth) VALUES ('http://other.i2p/', 'other.i2p', 0)")
    w.process(w.claim())
    assert db.scalar("SELECT status FROM crawl_queue WHERE url = 'http://other.i2p/'") == "skipped"


def test_i2p_status_and_suggested_sources(app, monkeypatch):
    from torwatch import i2p_control
    console = ("<b>Uptime:</b> 1 hours, 2 minutes<br><b>Network status:</b> OK<br>"
               "<b>Tunnel creation success rate:</b> 41%<br><b>Received:</b> 12.5 MiB (3 KiB/s)<br>"
               "<b>Routers:</b> 2345 <b>Floodfills:</b> 300<br><b>Client Tunnels:</b> 8 <b>Transit Tunnels:</b> 21")

    class R:
        text = console
        def raise_for_status(self):
            pass

    monkeypatch.setattr(i2p_control.requests.Session, "get", lambda self, url, timeout: R())
    monkeypatch.setattr(i2p_control, "proxy_open", lambda: True)
    monkeypatch.setattr(i2p_control, "service_state", lambda: "active")
    i2p_control._cache["value"] = None
    c = app.test_client()
    _login(c)
    d = c.get("/api/i2p/status").get_json()
    assert d["state"] == "connected" and d["routers"] == 2345 and d["client_tunnels"] == 8
    assert d["tunnel_success"] == 41 and d["network_status"] == "OK"
    # 1 roteador e tráfego zero não é "Conectado"
    bad = console.replace("2345", "1").replace("12.5 MiB", "0.00 KiB")
    R.text = bad
    i2p_control._cache["value"] = None
    assert c.get("/api/i2p/status").get_json()["state"] == "no_peers"  # uptime 1h > 10 min
    R.text = bad.replace("1 hours, 2 minutes", "3 minutes")
    i2p_control._cache["value"] = None
    assert c.get("/api/i2p/status").get_json()["state"] == "bootstrapping"
    assert i2p_control.uptime_seconds("1 days, 2 hours, 3 minutes, 4 seconds") == 93784
    R.text = console
    token = _csrf(c)
    c.post("/fontes/i2p-sugeridas", data={"csrf_token": token})
    c.post("/fontes/i2p-sugeridas", data={"csrf_token": token})
    assert db.scalar("SELECT count(*) FROM sources WHERE url LIKE '%%.i2p/'") == 3
    r = c.post("/fontes/nova", data={"csrf_token": token, "url": "http://forum.i2p/", "max_depth": "1"})
    assert db.scalar("SELECT count(*) FROM sources WHERE url = 'http://forum.i2p/'") == 1


class FakeSMTP:
    sent = []

    def __init__(self, host, port, timeout=None, **kw):
        self.host, self.port = host, port
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def ehlo(self):
        pass

    def starttls(self, context=None):
        self.calls.append("starttls")

    def login(self, user, pwd):
        if pwd != "s3nha-app":
            import smtplib
            raise smtplib.SMTPAuthenticationError(535, b"bad")
        self.calls.append("login")

    def send_message(self, msg):
        FakeSMTP.sent.append((self.host, self.port, self.calls[:], msg))


def test_email_alerts_smtp(app, monkeypatch):
    import smtplib
    from torwatch import ingest
    from torwatch import watchlist as wlm
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent = []
    c = app.test_client()
    _login(c)
    token = _csrf(c)
    form = {k: str(v) for k, v in settings.get_all().items() if not isinstance(v, bool)}
    form.update({"csrf_token": token, "smtp_enabled": "1", "smtp_host": "smtp.exemplo.com", "smtp_port": "587",
                 "smtp_security": "starttls", "smtp_user": "alertas@exemplo.com", "smtp_password": "s3nha-app",
                 "smtp_from": "torwatch@exemplo.com", "smtp_to": "soc@exemplo.com, noc@exemplo.com",
                 "smtp_min_severity": "medium", "smtp_max_per_hour": "2", "smtp_verify_tls": "1",
                 "public_url": "https://cti.exemplo.com", "crawler_enabled": "1"})
    r = c.post("/admin/configuracoes", data=form)
    assert r.status_code == 302 and settings.get("smtp_password") == "s3nha-app"
    page = c.get("/admin/configuracoes").text
    assert "s3nha-app" not in page and "Salvar e enviar e-mail de teste" in page
    # erro de validação não perde o que foi digitado
    bad = dict(form, smtp_to="soc@exemplo.com, nao-e-email", smtp_host="smtp.novo.com")
    r = c.post("/admin/configuracoes", data=bad)
    assert r.status_code == 400 and "Destinatário(s) inválido(s): nao-e-email" in r.text
    assert 'value="smtp.novo.com"' in r.text and settings.get("smtp_host") == "smtp.exemplo.com"
    # "Salvar e enviar e-mail de teste" salva e envia na mesma ação
    FakeSMTP.sent = []
    r = c.post("/admin/configuracoes", data=dict(form, smtp_host="smtp2.exemplo.com", action="test_email"),
               follow_redirects=True)
    assert settings.get("smtp_host") == "smtp2.exemplo.com" and FakeSMTP.sent[-1][0] == "smtp2.exemplo.com"
    assert "e-mail de teste enviado" in r.text
    # salvar de novo com a máscara mantém a senha
    form["smtp_password"] = "••••••••"
    c.post("/admin/configuracoes", data=form)
    assert settings.get("smtp_password") == "s3nha-app"
    # e-mail de teste
    r = c.post("/admin/configuracoes/email-teste", data={"csrf_token": token})
    host, port, calls, msg = FakeSMTP.sent[-1]
    assert (host, port, calls) == ("smtp.exemplo.com", 587, ["starttls", "login"])
    assert msg["Subject"].startswith("[TESTE] [TorWatch] Crítica") and msg["To"] == "soc@exemplo.com, noc@exemplo.com"

    # alerta real gerado pelo crawler/ingestão
    db.execute("INSERT INTO watchlist_rules (kind, value, severity) VALUES ('keyword', 'Acme', 'high')")
    db.execute("INSERT INTO watchlist_rules (kind, value, severity) VALUES ('keyword', 'baixo', 'low')")
    with db.connection() as conn:
        pid, _d, alerts = ingest.store_page(conn, host=f"{ONION}.onion", url=SEED + "x", title="Leak <b>",
                                            text="vendendo dump da ACME <script> e baixo risco")
    FakeSMTP.sent = []
    wlm.notify(alerts, {"id": pid, "url": SEED + "x", "title": "Leak <b>", "origin": "tor"})
    assert len(FakeSMTP.sent) == 1
    msg = FakeSMTP.sent[0][3]
    html_part = msg.get_body(("html",)).get_content()
    text_part = msg.get_body(("plain",)).get_content()
    assert f"https://cti.exemplo.com/pagina/{pid}" in html_part
    assert "&lt;script&gt;" in html_part and "<script>" not in html_part  # conteúdo escapado
    assert "ACME</span>" in html_part and "Leak &lt;b&gt;" in html_part
    assert "baixo" not in msg["Subject"]  # abaixo da severidade mínima
    assert "Acme" in text_part
    assert db.scalar("SELECT count(*) FROM alerts WHERE email_sent") == 1
    # limite por hora (2): o teste não conta, este é o 2º, o próximo é bloqueado
    wlm.notify(alerts, {"id": pid, "url": SEED + "x", "title": "x", "origin": "tor"})
    wlm.notify(alerts, {"id": pid, "url": SEED + "x", "title": "x", "origin": "tor"})
    assert len(FakeSMTP.sent) == 2
    # senha errada: erro aparece no painel, sem exceção
    settings.set_many({"smtp_password": "errada"})
    r = c.post("/admin/configuracoes/email-teste", data={"csrf_token": token}, follow_redirects=True)
    assert "Autenticação recusada" in r.text
