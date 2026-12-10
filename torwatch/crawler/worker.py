"""Worker do crawler (torwatch-crawler.service).

Loop:
  1. agenda as fontes (seeds) vencidas na fila;
  2. reserva um item com SELECT ... FOR UPDATE SKIP LOCKED;
  3. baixa via Tor (somente texto), extrai indicadores e links .onion;
  4. grava página/indicadores, enfileira links respeitando profundidade;
  5. cruza com a watchlist, gera alertas e dispara webhook.
"""
import logging
import os
import random
import signal
import socket
import time

from .. import boilerplate, db, settings, tor_control
from .. import watchlist as wl
from . import fetcher, parser
from .urls import onion_host

log = logging.getLogger("torwatch.crawler")

STALE_LOCK_MINUTES = 15
_running = True


def _stop(signum, _frame):
    global _running
    log.info("Sinal %s recebido, encerrando após o item atual...", signum)
    _running = False


class Worker:
    def __init__(self):
        self.worker_id = f"{socket.gethostname()}:{os.getpid()}"
        self.pages_ok = 0
        self.pages_failed = 0
        self.cfg = settings.get_all()
        self.session = fetcher.new_session(self.cfg["user_agent"])
        db.execute(
            """INSERT INTO crawler_heartbeat (worker_id, state) VALUES (%s, 'starting')
               ON CONFLICT (worker_id) DO UPDATE SET state = 'starting', started_at = now(),
               updated_at = now(), pages_ok = 0, pages_failed = 0""",
            (self.worker_id,),
        )
        # Remove registros de workers antigos (reinícios/reinstalações)
        db.execute("DELETE FROM crawler_heartbeat WHERE worker_id <> %s "
                   "AND updated_at < now() - interval '3 minutes'", (self.worker_id,))

    # ------------------------------------------------------------------
    def heartbeat(self, state: str, url: str = ""):
        db.execute(
            """UPDATE crawler_heartbeat SET state = %s, current_url = %s, pages_ok = %s,
                      pages_failed = %s, updated_at = now() WHERE worker_id = %s""",
            (state, url[:500], self.pages_ok, self.pages_failed, self.worker_id),
        )

    def reload_settings(self):
        new = settings.get_all()
        if new["user_agent"] != self.cfg["user_agent"]:
            self.session = fetcher.new_session(new["user_agent"])
        self.cfg = new

    # ------------------------------------------------------------------
    def schedule_sources(self):
        """Coloca na fila as seeds cujo intervalo de recoleta venceu."""
        with db.connection() as conn:
            due = conn.execute(
                """SELECT id, url, recrawl_hours FROM sources
                   WHERE enabled AND (last_scheduled_at IS NULL
                         OR last_scheduled_at < now() - make_interval(hours => recrawl_hours))
                   FOR UPDATE SKIP LOCKED"""
            ).fetchall()
            for src in due:
                host = onion_host(src["url"])
                if not host:
                    continue
                conn.execute(
                    """INSERT INTO crawl_queue (url, host, source_id, depth)
                       VALUES (%s, %s, %s, 0)
                       ON CONFLICT (url) DO UPDATE
                       SET status = 'pending', depth = 0, source_id = EXCLUDED.source_id,
                           attempts = 0, next_run_at = now()
                       WHERE crawl_queue.status <> 'in_progress'""",
                    (src["url"], host, src["id"]),
                )
                conn.execute("UPDATE sources SET last_scheduled_at = now() WHERE id = %s", (src["id"],))
                log.info("Fonte agendada: %s", src["url"])

    def release_stale(self):
        db.execute(
            """UPDATE crawl_queue SET status = 'pending', locked_at = NULL
               WHERE status = 'in_progress' AND locked_at < now() - make_interval(mins => %s)""",
            (STALE_LOCK_MINUTES,),
        )

    def backfill_boilerplate(self):
        """Calcula o boilerplate de domínios coletados antes desta versão."""
        with db.connection() as conn:
            for row in conn.execute(
                """SELECT d.id FROM domains d WHERE d.boilerplate_at IS NULL
                   AND EXISTS (SELECT 1 FROM pages p WHERE p.domain_id = d.id) LIMIT 20"""
            ).fetchall():
                boilerplate.update_domain(conn, row["id"])

    def claim(self):
        return db.query_one(
            """UPDATE crawl_queue q SET status = 'in_progress', locked_at = now(),
                      attempts = q.attempts + 1
               WHERE q.id = (
                   SELECT id FROM crawl_queue
                   WHERE status = 'pending' AND next_run_at <= now()
                   ORDER BY depth, next_run_at, id
                   FOR UPDATE SKIP LOCKED LIMIT 1)
               RETURNING q.id, q.url, q.host, q.depth, q.source_id, q.attempts"""
        )

    # ------------------------------------------------------------------
    def process(self, item):
        cfg = self.cfg
        url = item["url"]
        self.heartbeat("crawling", url)

        src = None
        if item["source_id"]:
            src = db.query_one(
                "SELECT id, url, max_depth, same_domain_only, recrawl_hours FROM sources WHERE id = %s",
                (item["source_id"],))

        # Limite de páginas por domínio
        count = db.scalar(
            """SELECT count(*) FROM pages p JOIN domains d ON d.id = p.domain_id
               WHERE d.host = %s AND p.url <> %s""", (item["host"], url))
        if count >= int(cfg["max_pages_per_domain"]):
            self._finish(item, "skipped", "Limite de páginas por domínio atingido")
            return

        try:
            if not tor_control.socks_open():
                raise fetcher.TorUnavailable("SOCKS do Tor indisponível (Tor parado ou iniciando)")
            res = fetcher.fetch(self.session, url, int(cfg["request_timeout"]), int(cfg["max_page_bytes"]))
        except fetcher.TorUnavailable as exc:
            # Não penaliza o item: devolve à fila e aguarda o Tor
            db.execute(
                """UPDATE crawl_queue SET status = 'pending', attempts = attempts - 1, locked_at = NULL,
                          last_error = %s, next_run_at = now() + interval '30 seconds' WHERE id = %s""",
                (str(exc), item["id"]),
            )
            self.heartbeat("waiting_tor")
            time.sleep(30)
            return
        except fetcher.FetchError as exc:
            self.pages_failed += 1
            max_retries = int(cfg["max_retries"])
            if exc.retryable and item["attempts"] <= max_retries:
                backoff = min(3600, 60 * (2 ** item["attempts"]))
                db.execute(
                    """UPDATE crawl_queue SET status = 'pending', locked_at = NULL, last_error = %s,
                              next_run_at = now() + make_interval(secs => %s) WHERE id = %s""",
                    (str(exc)[:500], backoff, item["id"]),
                )
            else:
                self._finish(item, "error" if exc.retryable else "skipped", str(exc))
            log.info("Falha %s: %s", url, exc)
            return

        data = parser.parse(res["url"], res["body"], res["content_type"])
        new_alerts = self._store(item, src, res, data)
        self.pages_ok += 1
        self._finish(item, "done", "")
        log.info("OK %s (%d bytes, %d links, %d IPs, %d alertas)", url, res["size"],
                 len(data["links"]), len(data["ips"]), len(new_alerts))
        if new_alerts:
            wl.notify_webhook(new_alerts, url)

    def _finish(self, item, status, error):
        db.execute(
            """UPDATE crawl_queue SET status = %s, last_error = %s, locked_at = NULL,
                      finished_at = now() WHERE id = %s""",
            (status, (error or "")[:500], item["id"]),
        )

    def _store(self, item, src, res, data):
        host = item["host"]
        with db.connection() as conn:
            domain_id = conn.execute(
                """INSERT INTO domains (host, last_ok_at) VALUES (%s, now())
                   ON CONFLICT (host) DO UPDATE SET last_seen_at = now(), last_ok_at = now()
                   RETURNING id""",
                (host,),
            ).fetchone()["id"]

            page = conn.execute(
                """INSERT INTO pages (url, domain_id, source_id, depth, http_status, content_type,
                                      size_bytes, content_sha256, title, content)
                   VALUES (%(url)s, %(domain_id)s, %(source_id)s, %(depth)s, %(status)s, %(ctype)s,
                           %(size)s, %(sha)s, %(title)s, %(content)s)
                   ON CONFLICT (url) DO UPDATE SET
                       http_status = EXCLUDED.http_status, content_type = EXCLUDED.content_type,
                       size_bytes = EXCLUDED.size_bytes, title = EXCLUDED.title,
                       content = EXCLUDED.content, last_crawled_at = now(),
                       source_id = COALESCE(EXCLUDED.source_id, pages.source_id),
                       depth = LEAST(EXCLUDED.depth, pages.depth),
                       last_changed_at = CASE WHEN pages.content_sha256 <> EXCLUDED.content_sha256
                                              THEN now() ELSE pages.last_changed_at END,
                       content_sha256 = EXCLUDED.content_sha256
                   RETURNING id""",
                {"url": item["url"], "domain_id": domain_id, "source_id": item["source_id"],
                 "depth": item["depth"], "status": res["status"], "ctype": res["content_type"],
                 "size": res["size"], "sha": res["sha256"], "title": data["title"],
                 "content": data["text"]},
            ).fetchone()
            page_id = page["id"]

            conn.execute("DELETE FROM page_ips WHERE page_id = %s", (page_id,))
            conn.execute("DELETE FROM page_indicators WHERE page_id = %s", (page_id,))
            conn.execute("DELETE FROM page_links WHERE page_id = %s", (page_id,))
            with conn.cursor() as cur:
                if data["ips"]:
                    cur.executemany("INSERT INTO page_ips (page_id, ip) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                                    [(page_id, ip) for ip in data["ips"]])
                if data["indicators"]:
                    cur.executemany(
                        "INSERT INTO page_indicators (page_id, kind, value) VALUES (%s, %s, %s) "
                        "ON CONFLICT DO NOTHING",
                        [(page_id, k, v) for k, v in data["indicators"]])
                if data["links"]:
                    cur.executemany("INSERT INTO page_links (page_id, target_url) VALUES (%s, %s) "
                                    "ON CONFLICT DO NOTHING",
                                    [(page_id, link) for link in data["links"]])

            self._enqueue_links(conn, item, src, data["links"])
            boilerplate.update_domain(conn, domain_id)
            return wl.match_page(conn, page_id, data["title"], data["text"])

    def _enqueue_links(self, conn, item, src, links):
        if not links:
            return
        global_max = int(self.cfg["max_depth_global"])
        max_depth = min(src["max_depth"], global_max) if src else 0
        next_depth = item["depth"] + 1
        same_only = src["same_domain_only"] if src else True
        seed_host = onion_host(src["url"]) if src else item["host"]
        recrawl_hours = src["recrawl_hours"] if src else 24

        rows = []
        for link in links:
            host = onion_host(link)
            if not host:
                continue
            # Domínio novo descoberto: registra mesmo que não vá ser coletado
            conn.execute(
                "INSERT INTO domains (host) VALUES (%s) ON CONFLICT (host) DO UPDATE SET last_seen_at = now()",
                (host,))
            if next_depth > max_depth:
                continue
            if same_only and host != seed_host:
                continue
            rows.append((link, host, item["source_id"], next_depth, recrawl_hours))
        if rows:
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO crawl_queue (url, host, source_id, depth)
                       VALUES (%s, %s, %s, %s)
                       ON CONFLICT (url) DO UPDATE
                       SET status = 'pending', attempts = 0, next_run_at = now(),
                           depth = LEAST(crawl_queue.depth, EXCLUDED.depth)
                       WHERE crawl_queue.status IN ('done', 'error')
                         AND crawl_queue.finished_at < now() - make_interval(hours => %s)""",
                    rows,
                )

    # ------------------------------------------------------------------
    def run(self):
        log.info("Crawler iniciado (%s)", self.worker_id)
        last_maintenance = 0.0
        while _running:
            try:
                if time.monotonic() - last_maintenance > 60:
                    self.reload_settings()
                    self.release_stale()
                    self.backfill_boilerplate()
                    if self.cfg["crawler_enabled"]:
                        self.schedule_sources()
                    last_maintenance = time.monotonic()

                if not self.cfg["crawler_enabled"]:
                    self.heartbeat("paused")
                    self._sleep(15)
                    last_maintenance = 0
                    continue

                item = self.claim()
                if not item:
                    self.heartbeat("idle")
                    self._sleep(10)
                    continue

                self.process(item)
                self.heartbeat("sleeping")
                lo, hi = float(self.cfg["request_delay_min"]), float(self.cfg["request_delay_max"])
                self._sleep(random.uniform(lo, max(lo, hi)))
            except Exception:  # nunca derruba o daemon por um item
                log.exception("Erro inesperado no loop do crawler")
                self._sleep(10)
        # Encerramento limpo: some do painel (o próximo processo registra o seu)
        db.execute("DELETE FROM crawler_heartbeat WHERE worker_id = %s", (self.worker_id,))
        log.info("Crawler encerrado")

    @staticmethod
    def _sleep(seconds: float):
        end = time.monotonic() + seconds
        while _running and time.monotonic() < end:
            time.sleep(min(1.0, end - time.monotonic()))


def main():
    logging.basicConfig(level=os.environ.get("TORWATCH_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    Worker().run()


if __name__ == "__main__":
    main()
