"""Log de eventos do TorWatch gravado no PostgreSQL (tela Logs).

Um logging.Handler anexado ao logger "torwatch" grava mensagens INFO+ na tabela
event_log. A origem (crawler, tor, connector, watchlist, web, system) vem do nome do
logger; detalhes estruturados podem ir em extra={"details": {...}}."""
import logging
import os
import re
import socket
import threading

from psycopg.types.json import Jsonb

from . import db

SOURCES = {
    "crawler": "Crawler",
    "tor": "Tor",
    "i2p": "I2P",
    "connector": "Conectores",
    "watchlist": "Watchlist",
    "web": "Painel web",
    "system": "Sistema",
}
LEVELS = ("info", "warning", "error")
_PREFIX = (
    ("torwatch.crawler", "crawler"),
    ("torwatch.tor", "tor"),
    ("torwatch.i2p", "i2p"),
    ("torwatch.mail", "watchlist"),
    ("torwatch.connectors", "connector"),
    ("torwatch.watchlist", "watchlist"),
    ("torwatch.rescan", "watchlist"),
    ("torwatch.web", "web"),
)
_local = threading.local()


def source_for(logger_name: str) -> str:
    for prefix, src in _PREFIX:
        if logger_name.startswith(prefix):
            return src
    return "system"


def _level(levelno: int) -> str:
    if levelno >= logging.ERROR:
        return "error"
    if levelno >= logging.WARNING:
        return "warning"
    return "info"


class DBHandler(logging.Handler):
    def __init__(self, worker: str = ""):
        super().__init__(level=logging.INFO)
        self.worker = worker or f"{socket.gethostname()}:{os.getpid()}"

    def emit(self, record):
        if getattr(_local, "busy", False):  # evita recursão (erro do próprio banco)
            return
        _local.busy = True
        try:
            msg = record.getMessage()
            details = getattr(record, "details", None)
            if record.exc_info:
                details = dict(details or {})
                details["traceback"] = self.formatter.formatException(record.exc_info)[-4000:] \
                    if self.formatter else logging.Formatter().formatException(record.exc_info)[-4000:]
            db.execute(
                """INSERT INTO event_log (level, source, worker, message, details)
                   VALUES (%s, %s, %s, %s, %s)""",
                (_level(record.levelno), getattr(record, "source", None) or source_for(record.name),
                 self.worker[:80], msg[:4000], Jsonb(details) if details else None))
        except Exception:  # log nunca derruba a aplicação
            pass
        finally:
            _local.busy = False


def install(worker: str = ""):
    """Anexa o handler ao logger 'torwatch' (uma vez por processo)."""
    root = logging.getLogger("torwatch")
    if any(isinstance(h, DBHandler) for h in root.handlers):
        return
    root.addHandler(DBHandler(worker))
    if root.level == logging.NOTSET or root.level > logging.INFO:
        root.setLevel(logging.INFO)


def prune(days: int) -> int:
    return db.execute(
        "DELETE FROM event_log WHERE ts < now() - make_interval(days => %s)", (int(days),))


# ---------------------------------------------------------------------------
# Consultas para a tela
# ---------------------------------------------------------------------------
def query(source="", level="", worker="", q="", after_id=None, before_id=None, limit=200):
    where, params = [], []
    if source in SOURCES:
        where.append("source = %s")
        params.append(source)
    if level == "warning":
        where.append("level IN ('warning', 'error')")
    elif level == "error":
        where.append("level = 'error'")
    if worker:
        where.append("worker = %s")
        params.append(worker[:80])
    if q:
        where.append("(message ILIKE %s OR details::text ILIKE %s)")
        like = "%" + q.replace("%", "").replace("_", "\\_")[:200] + "%"
        params += [like, like]
    if after_id:
        where.append("id > %s")
        params.append(int(after_id))
    if before_id:
        where.append("id < %s")
        params.append(int(before_id))
    sql = ("SELECT id, ts, level, source, worker, message, details FROM event_log"
           + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY id DESC LIMIT %s")
    params.append(max(1, min(int(limit), 500)))
    return db.query(sql, params)


_NORM = re.compile(r"(https?://\S+|\b[a-z2-7]{56}\.onion\S*|\d+)")


def summary():
    """Números do topo: erros/avisos na última hora, eventos 24h e falhas mais comuns."""
    counts = db.query_one(
        """SELECT count(*) FILTER (WHERE level = 'error' AND ts > now() - interval '1 hour') AS errors_1h,
                  count(*) FILTER (WHERE level = 'warning' AND ts > now() - interval '1 hour') AS warnings_1h,
                  count(*) FILTER (WHERE ts > now() - interval '24 hours') AS events_24h,
                  count(*) FILTER (WHERE source = 'crawler' AND message LIKE 'Novo .%% descoberto%%'
                                   AND ts > now() - interval '24 hours') AS discovered_24h
           FROM event_log WHERE ts > now() - interval '24 hours'""")
    top = {}
    for r in db.query(
            """SELECT message, source FROM event_log
               WHERE level IN ('warning', 'error') AND ts > now() - interval '24 hours'
               ORDER BY id DESC LIMIT 2000"""):
        key = (r["source"], _NORM.sub("…", r["message"])[:140])
        top[key] = top.get(key, 0) + 1
    common = sorted(top.items(), key=lambda kv: -kv[1])[:5]
    return {**counts, "top": [{"source": s, "message": m, "count": n} for (s, m), n in common]}


def workers():
    return [r["worker"] for r in db.query(
        """SELECT worker FROM event_log WHERE ts > now() - interval '24 hours' AND worker <> ''
           GROUP BY worker ORDER BY max(id) DESC LIMIT 30""")]
