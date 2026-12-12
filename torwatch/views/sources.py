"""Fontes (.onion seeds) e fila de coleta."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from psycopg import errors

from .. import admin_required, audit, client_ip, db
from ..crawler.urls import normalize_onion_url

bp = Blueprint("sources", __name__)


def _int(name, default, lo, hi):
    try:
        return min(hi, max(lo, int(request.form.get(name, default))))
    except (TypeError, ValueError):
        return default


@bp.route("/fontes")
def index():
    rows = db.query(
        """SELECT s.*, u.username AS created_by_name,
                  (SELECT count(*) FROM crawl_queue q WHERE q.source_id = s.id AND q.status = 'pending') AS pending,
                  (SELECT count(*) FROM crawl_queue q WHERE q.source_id = s.id AND q.status = 'done') AS done,
                  (SELECT count(*) FROM crawl_queue q WHERE q.source_id = s.id AND q.status = 'error') AS errors
           FROM sources s LEFT JOIN users u ON u.id = s.created_by
           ORDER BY s.created_at DESC"""
    )
    return render_template("sources.html", sources=rows)


@bp.route("/fontes/nova", methods=["POST"])
def create():
    url = normalize_onion_url(request.form.get("url", ""))
    if not url:
        flash("URL inválida: informe um endereço .onion v3 (56 caracteres) ou .i2p, com http:// ou https://.", "error")
        return redirect(url_for("sources.index"))
    name = (request.form.get("name") or "").strip()[:160]
    depth = _int("max_depth", 1, 0, 5)
    recrawl = _int("recrawl_hours", 24, 1, 24 * 90)
    same = request.form.get("same_domain_only") == "1"
    notes = (request.form.get("notes") or "").strip()[:1000]
    try:
        db.execute(
            """INSERT INTO sources (name, url, max_depth, same_domain_only, recrawl_hours, notes, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (name, url, depth, same, recrawl, notes, g.user["id"]),
        )
    except errors.UniqueViolation:
        flash("Essa fonte já está cadastrada.", "error")
        return redirect(url_for("sources.index"))
    audit.log("source_create", user=g.user, ip=client_ip(), url=url, max_depth=depth,
              same_domain_only=same)
    flash("Fonte cadastrada. O crawler vai agendá-la no próximo ciclo.", "success")
    return redirect(url_for("sources.index"))


I2P_DIRECTORIES = (
    ("reg.i2p (registro de endereços I2P)", "http://reg.i2p/"),
    ("notbob.i2p (diretório de sites I2P)", "http://notbob.i2p/"),
    ("identiguy.i2p (status de sites I2P)", "http://identiguy.i2p/"),
)


@bp.route("/fontes/i2p-sugeridas", methods=["POST"])
def add_i2p_directories():
    """Cadastra diretórios públicos do I2P como seeds (seguem links para outros .i2p)."""
    added = 0
    for name, url in I2P_DIRECTORIES:
        added += db.execute(
            """INSERT INTO sources (name, url, max_depth, same_domain_only, recrawl_hours, notes, created_by)
               VALUES (%s, %s, 1, FALSE, 24, 'Diretório I2P sugerido pelo TorWatch', %s)
               ON CONFLICT (url) DO NOTHING""", (name, url, g.user["id"])) or 0
    audit.log("source_create_i2p_directories", user=g.user, ip=client_ip(), added=added)
    flash(f"{added} diretório(s) I2P adicionados como fontes." if added else
          "Os diretórios I2P sugeridos já estavam cadastrados.", "success")
    return redirect(url_for("sources.index"))


@bp.route("/fontes/<int:source_id>/editar", methods=["POST"])
def update(source_id):
    depth = _int("max_depth", 1, 0, 5)
    recrawl = _int("recrawl_hours", 24, 1, 24 * 90)
    same = request.form.get("same_domain_only") == "1"
    enabled = request.form.get("enabled") == "1"
    name = (request.form.get("name") or "").strip()[:160]
    row = db.query_one(
        """UPDATE sources SET name = %s, max_depth = %s, same_domain_only = %s, recrawl_hours = %s,
                  enabled = %s, updated_at = now() WHERE id = %s RETURNING url""",
        (name, depth, same, recrawl, enabled, source_id),
    )
    if not row:
        abort(404)
    audit.log("source_update", user=g.user, ip=client_ip(), source_id=source_id, url=row["url"],
              max_depth=depth, same_domain_only=same, enabled=enabled)
    flash("Fonte atualizada.", "success")
    return redirect(url_for("sources.index"))


@bp.route("/fontes/<int:source_id>/coletar", methods=["POST"])
def crawl_now(source_id):
    row = db.query_one(
        "UPDATE sources SET last_scheduled_at = NULL WHERE id = %s RETURNING url", (source_id,))
    if not row:
        abort(404)
    audit.log("source_crawl_now", user=g.user, ip=client_ip(), source_id=source_id, url=row["url"])
    flash("Coleta agendada para o próximo ciclo do crawler.", "success")
    return redirect(url_for("sources.index"))


@bp.route("/fontes/<int:source_id>/excluir", methods=["POST"])
@admin_required
def delete(source_id):
    row = db.query_one("DELETE FROM sources WHERE id = %s RETURNING url", (source_id,))
    if not row:
        abort(404)
    audit.log("source_delete", user=g.user, ip=client_ip(), source_id=source_id, url=row["url"])
    flash("Fonte removida (a fila associada foi limpa; páginas já indexadas permanecem).", "success")
    return redirect(url_for("sources.index"))


@bp.route("/fila")
def queue():
    status = request.args.get("status", "")
    params = []
    where = ""
    if status in ("pending", "in_progress", "done", "error", "skipped"):
        where = "WHERE q.status = %s"
        params.append(status)
    rows = db.query(
        f"""SELECT q.*, s.name AS source_name FROM crawl_queue q
            LEFT JOIN sources s ON s.id = q.source_id {where}
            ORDER BY CASE q.status WHEN 'in_progress' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,
                     q.next_run_at DESC LIMIT 300""",
        params,
    )
    counts = {r["status"]: r["n"] for r in db.query(
        "SELECT status, count(*) AS n FROM crawl_queue GROUP BY status")}
    return render_template("queue.html", items=rows, status=status, counts=counts)


@bp.route("/fila/reprocessar-erros", methods=["POST"])
@admin_required
def retry_errors():
    n = db.execute(
        "UPDATE crawl_queue SET status = 'pending', attempts = 0, next_run_at = now() WHERE status = 'error'")
    audit.log("queue_retry_errors", user=g.user, ip=client_ip(), count=n)
    flash(f"{n} item(ns) com erro voltaram para a fila.", "success")
    return redirect(url_for("sources.queue"))
