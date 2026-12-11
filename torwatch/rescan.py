"""Reaplicar a watchlist no acervo em segundo plano, com progresso consultável.

O estado fica em runtime_cache (chave 'rescan_job'), compartilhado entre os workers do
Gunicorn; o painel consulta /api/watchlist/rescan para desenhar a barra de progresso."""
import logging
import threading
import time

from psycopg.types.json import Jsonb

from . import audit, db
from . import watchlist as wl

log = logging.getLogger("torwatch.rescan")
KEY = "rescan_job"
BATCH = 100
STALE_SECONDS = 120  # sem progresso por 2 min = job morto (ex.: reinício do serviço)


def status() -> dict:
    row = db.query_one(
        """SELECT value, extract(epoch FROM now() - updated_at)::float AS age
           FROM runtime_cache WHERE key = %s""", (KEY,))
    if not row:
        return {"running": False}
    v = dict(row["value"])
    if v.get("running") and row["age"] > STALE_SECONDS:
        v["running"] = False
        v["error"] = "Interrompido (serviço reiniciado?). Clique em Reaplicar de novo."
    return v


def _save(value: dict):
    db.execute("""INSERT INTO runtime_cache (key, value, updated_at) VALUES (%s, %s, now())
                  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()""",
               (KEY, Jsonb(value)))


def start(user=None, ip=None) -> bool:
    """Inicia o job se nenhum estiver rodando. Retorna False se já havia um em andamento."""
    total = db.scalar("SELECT count(*) FROM pages")
    state = {"running": True, "total": total, "done": 0, "alerts": 0,
             "started_at": int(time.time()), "finished_at": None, "error": None,
             "by": user["username"] if user else ""}
    claimed = db.scalar(
        """INSERT INTO runtime_cache (key, value, updated_at) VALUES (%s, %s, now())
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
           WHERE NOT coalesce((runtime_cache.value->>'running')::boolean, FALSE)
              OR runtime_cache.updated_at < now() - make_interval(secs => %s)
           RETURNING 1""", (KEY, Jsonb(state), STALE_SECONDS))
    if not claimed:
        return False
    threading.Thread(target=run, args=(state, user, ip), daemon=True, name="torwatch-rescan").start()
    return True


def run(state: dict, user=None, ip=None) -> dict:
    last_id = 0
    log.info("Reaplicando a watchlist em %d página(s)", state["total"])
    try:
        while True:
            with db.connection() as conn:
                pages = conn.execute(
                    "SELECT id, title, content FROM pages WHERE id > %s ORDER BY id LIMIT %s",
                    (last_id, BATCH)).fetchall()
                if not pages:
                    break
                for p in pages:
                    state["alerts"] += len(wl.match_page(conn, p["id"], p["title"], p["content"]))
                last_id = pages[-1]["id"]
            state["done"] += len(pages)
            state["total"] = max(state["total"], state["done"])
            _save(state)
    except Exception as exc:
        log.exception("Falha ao reaplicar a watchlist")
        state["error"] = f"Falha: {type(exc).__name__}"
    state["running"] = False
    state["finished_at"] = int(time.time())
    _save(state)
    log.info("Watchlist reaplicada: %d página(s), %d alerta(s) novo(s)", state["done"], state["alerts"])
    try:
        audit.log("watchlist_rescan", user=user, ip=ip, pages=state["done"], new_alerts=state["alerts"],
                  error=state["error"])
    except Exception:
        pass
    return state
