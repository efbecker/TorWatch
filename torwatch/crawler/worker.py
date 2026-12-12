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

from .. import boilerplate, db, eventlog, i2p_control, ingest, settings, tor_control
from .. import connectors
from .. import watchlist as wl
from . import fetcher, parser
from .urls import network_of, onion_host, url_network

log = logging.getLogger("torwatch.crawler")

STALE_LOCK_MINUTES = 15
_running = True


def _stop(signum, _frame):
    global _running
    log.info("Sinal %s recebido, encerrando após o item atual...", signum)
    _running = False


class Worker:
    def __init__(self, index: int = 0):
        # Só o worker 0 faz a manutenção (agendar seeds, conectores, limpeza)
        self.index = index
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
                """SELECT d.id FROM domains d WHERE d.boilerplate_at IS NULL AND d.kind IN ('onion', 'i2p')
                   AND EXISTS (SELECT 1 FROM pages p WHERE p.domain_id = d.id) LIMIT 20"""
            ).fetchall():
                boilerplate.update_domain(conn, row["id"])

    def prune_logs(self):
        """Apaga logs mais antigos que a retenção (no máximo uma vez por hora)."""
        if time.monotonic() - getattr(self, "_last_prune", -1e9) < 3600:
            return
        self._last_prune = time.monotonic()
        removed = eventlog.prune(int(self.cfg.get("log_retention_days", 7)))
        if removed:
            log.info("Retenção de logs: %d evento(s) antigos removidos", removed)

    def queue_discovered(self):
        """Coloca na fila a página inicial de .onion já descobertos que nunca foram coletados
        (ex.: descobertos antes da descoberta automática existir)."""
        if not self.cfg.get("discover_new_domains", True):
            return
        db.execute(
            """INSERT INTO crawl_queue (url, host, source_id, depth)
               SELECT 'http://' || d.host || '/', d.host, NULL, 1 FROM domains d
               WHERE (d.kind = 'onion' OR (d.kind = 'i2p' AND %s)) AND NOT d.blocked
                 AND NOT EXISTS (SELECT 1 FROM pages p WHERE p.domain_id = d.id)
                 AND NOT EXISTS (SELECT 1 FROM crawl_queue q WHERE q.host = d.host)
               ORDER BY d.last_seen_at DESC LIMIT 50
               ON CONFLICT (url) DO NOTHING""", (bool(self.cfg.get("i2p_enabled", True)),))

    def claim(self):
        return db.query_one(
            """UPDATE crawl_queue q SET status = 'in_progress', locked_at = now(),
                      attempts = q.attempts + 1
               WHERE q.id = (
                   SELECT id FROM crawl_queue c
                   WHERE c.status = 'pending' AND c.next_run_at <= now()
                     -- com vários workers, um mesmo .onion não recebe requisições simultâneas
                     AND NOT EXISTS (SELECT 1 FROM crawl_queue o
                                     WHERE o.host = c.host AND o.status = 'in_progress')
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

        network = url_network(url) or "onion"
        timeout = int(cfg["request_timeout"])
        if network == "i2p":
            if not cfg.get("i2p_enabled", True):
                self._finish(item, "skipped", "Coleta I2P desativada nas Configurações")
                return
            timeout = max(timeout, 90)  # I2P é bem mais lento que o Tor
        try:
            if network == "i2p":
                if not i2p_control.proxy_open():
                    raise fetcher.I2PUnavailable("Proxy do I2P indisponível (i2pd parado ou iniciando)")
            elif not tor_control.socks_open():
                raise fetcher.TorUnavailable("SOCKS do Tor indisponível (Tor parado ou iniciando)")
            res = fetcher.fetch(self.session, url, timeout, int(cfg["max_page_bytes"]))
        except fetcher.I2PUnavailable as exc:
            # Não penaliza nem segura o worker: tenta de novo em 5 min e segue com o Tor
            db.execute(
                """UPDATE crawl_queue SET status = 'pending', attempts = attempts - 1, locked_at = NULL,
                          last_error = %s, next_run_at = now() + interval '5 minutes' WHERE id = %s""",
                (str(exc), item["id"]),
            )
            if time.monotonic() - getattr(self, "_i2p_warned", -1e9) > 300:
                self._i2p_warned = time.monotonic()
                logging.getLogger("torwatch.i2p").warning("Aguardando o I2P: %s", exc)
            return
        except fetcher.TorUnavailable as exc:
            # Não penaliza o item: devolve à fila e aguarda o Tor
            db.execute(
                """UPDATE crawl_queue SET status = 'pending', attempts = attempts - 1, locked_at = NULL,
                          last_error = %s, next_run_at = now() + interval '30 seconds' WHERE id = %s""",
                (str(exc), item["id"]),
            )
            self.heartbeat("waiting_tor")
            log.warning("Aguardando o Tor: %s", exc)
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
            log.warning("Falha ao coletar %s: %s", url, exc,
                        extra={"details": {"url": url, "attempt": item["attempts"],
                                           "retry": bool(exc.retryable and item["attempts"] <= max_retries)}})
            return

        data = parser.parse(res["url"], res["body"], res["content_type"])
        page_id, new_alerts = self._store(item, src, res, data)
        self.pages_ok += 1
        self._finish(item, "done", "")
        log.info("OK %s (%d bytes, %d links, %d IPs, %d alertas)", url, res["size"],
                 len(data["links"]), len(data["ips"]), len(new_alerts))
        if new_alerts:
            logging.getLogger("torwatch.watchlist").warning(
                "%d alerta(s) da watchlist em %s", len(new_alerts), url,
                extra={"details": {"rules": sorted({a["rule"] for a in new_alerts})[:20]}})
            wl.notify(new_alerts, {"id": page_id, "url": url, "title": data["title"],
                                   "origin": "i2p" if network == "i2p" else "tor"})

    def _finish(self, item, status, error):
        db.execute(
            """UPDATE crawl_queue SET status = %s, last_error = %s, locked_at = NULL,
                      finished_at = now() WHERE id = %s""",
            (status, (error or "")[:500], item["id"]),
        )

    def _store(self, item, src, res, data):
        with db.connection() as conn:
            page_id, _domain_id, alerts = ingest.store_page(
                conn, host=item["host"], url=item["url"], title=data["title"], text=data["text"],
                ips=data["ips"], indicators=data["indicators"], links=data["links"],
                source_id=item["source_id"], depth=item["depth"], http_status=res["status"],
                content_type=res["content_type"], size=res["size"], sha256=res["sha256"],
                origin="i2p" if network_of(item["host"]) == "i2p" else "tor",
                domain_kind=network_of(item["host"]) or "onion")
            self._enqueue_links(conn, item, src, data["links"])
            return page_id, alerts

    def _enqueue_links(self, conn, item, src, links):
        """Enfileira os links encontrados.

        - Links do mesmo domínio (ou do domínio da seed) seguem a profundidade da fonte.
        - Links para outros domínios: se a fonte permite sair do domínio, seguem normalmente;
          senão, com a "descoberta automática" ligada, entra só a página inicial do domínio
          novo (sem fonte), limitada pela profundidade global. É isso que torna a coleta
          recursiva: cada .onion descoberto passa a ser coletado e revela outros.
        """
        if not links:
            return
        global_max = int(self.cfg["max_depth_global"])
        max_depth = min(src["max_depth"], global_max) if src else global_max
        next_depth = item["depth"] + 1
        same_only = src["same_domain_only"] if src else True
        seed_host = onion_host(src["url"]) if src else item["host"]
        recrawl_hours = src["recrawl_hours"] if src else 24
        discover = bool(self.cfg.get("discover_new_domains", True))
        i2p_on = bool(self.cfg.get("i2p_enabled", True))

        rows, roots = [], set()
        for link in links:
            host = onion_host(link)
            if not host:
                continue
            # Domínio novo descoberto: registra mesmo que não vá ser coletado
            net = network_of(host)
            new = conn.execute(
                """INSERT INTO domains (host, kind) VALUES (%s, %s)
                   ON CONFLICT (host) DO UPDATE SET last_seen_at = now()
                   RETURNING (xmax = 0) AS inserted""", (host, net)).fetchone()
            if new and new["inserted"]:
                log.info("Novo .%s descoberto: %s", "i2p" if net == "i2p" else "onion", host,
                         extra={"details": {"via": item["url"], "network": net}})
            if net == "i2p" and not i2p_on:
                continue
            internal = host in (item["host"], seed_host)
            if internal or not same_only:
                if next_depth <= max_depth:
                    rows.append((link, host, item["source_id"], next_depth, recrawl_hours))
            elif discover and next_depth <= global_max and host not in roots:
                roots.add(host)
                rows.append((f"http://{host}/", host, None, next_depth, 24))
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
                if self.index == 0 and time.monotonic() - last_maintenance > 60:
                    self.reload_settings()
                    self.release_stale()
                    self.backfill_boilerplate()
                    self.prune_logs()
                    self.heartbeat("connectors")
                    connectors.run_due()
                    if self.cfg["crawler_enabled"]:
                        self.schedule_sources()
                        self.queue_discovered()
                    last_maintenance = time.monotonic()

                if not self.cfg["crawler_enabled"]:
                    self.heartbeat("paused")
                    self._sleep(15)
                    last_maintenance = 0
                    if self.index != 0:
                        self.reload_settings()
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


def _child_main(index: int):
    """Processo de um worker (iniciado pelo supervisor)."""
    logging.basicConfig(level=os.environ.get("TORWATCH_LOG_LEVEL", "INFO"),
                        format=f"%(asctime)s %(levelname)s %(name)s[w{index}]: %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    w = Worker(index)
    eventlog.install(f"crawler-{index} ({w.worker_id})")
    w.run()


def desired_workers() -> int:
    lo, hi = settings.INT_BOUNDS["crawler_workers"]
    try:
        return max(lo, min(hi, int(settings.get("crawler_workers"))))
    except Exception:  # banco fora do ar: mantém 1
        return 1


def main():
    """Supervisor: mantém N processos worker (Administração › Configurações › Workers).

    A cada 15 s relê a configuração; sobe workers que faltam ou morreram e encerra
    (SIGTERM, terminando o item atual) os que sobram."""
    import multiprocessing as mp
    logging.basicConfig(level=os.environ.get("TORWATCH_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s[sup]: %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    eventlog.install(f"supervisor ({socket.gethostname()}:{os.getpid()})")
    log.info("Supervisor do crawler iniciado")
    ctx = mp.get_context("spawn")
    procs = {}
    while _running:
        want = desired_workers()
        for i in range(want):
            p = procs.get(i)
            if p is None or not p.is_alive():
                if p is not None:
                    log.warning("Worker %d saiu (código %s); reiniciando", i, p.exitcode)
                p = ctx.Process(target=_child_main, args=(i,), name=f"torwatch-crawler-{i}", daemon=False)
                p.start()
                procs[i] = p
                log.info("Worker %d iniciado (pid %s)", i, p.pid)
        for i in [k for k in procs if k >= want]:
            p = procs[i]
            if p.is_alive():
                if not getattr(p, "_tw_stopping", False):
                    log.info("Encerrando worker %d (pid %s)", i, p.pid)
                    p.terminate()
                    p._tw_stopping = True
            else:
                del procs[i]
        end = time.monotonic() + 15
        while _running and time.monotonic() < end:
            time.sleep(0.5)
    for p in procs.values():
        if p.is_alive():
            p.terminate()
    for p in procs.values():
        p.join(timeout=80)
    log.info("Supervisor encerrado")


if __name__ == "__main__":
    main()
