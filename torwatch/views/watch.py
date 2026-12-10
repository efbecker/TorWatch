"""Watchlist (regras monitoradas) e triagem de alertas."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from psycopg import errors

from .. import audit, client_ip, db, settings
from .. import watchlist as wl

bp = Blueprint("watch", __name__)


@bp.route("/watchlist")
def rules():
    rows = db.query(
        """SELECT r.*, u.username AS created_by_name,
                  (SELECT count(*) FROM alerts a WHERE a.rule_id = r.id) AS alerts
           FROM watchlist_rules r LEFT JOIN users u ON u.id = r.created_by
           ORDER BY r.kind, lower(r.value)"""
    )
    return render_template("watchlist.html", rules=rows, kinds=wl.KINDS,
                           severities=settings.SEVERITIES)


@bp.route("/watchlist/nova", methods=["POST"])
def rule_create():
    kind = request.form.get("kind", "")
    severity = request.form.get("severity", "medium")
    notes = (request.form.get("notes") or "").strip()[:500]
    if severity not in settings.SEVERITIES:
        abort(400)
    try:
        value, cidr = wl.normalize(kind, request.form.get("value", ""))
        db.execute(
            """INSERT INTO watchlist_rules (kind, value, cidr_value, severity, notes, created_by)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (kind, value, cidr, severity, notes, g.user["id"]),
        )
    except wl.RuleError as exc:
        flash(str(exc), "error")
        return redirect(url_for("watch.rules"))
    except errors.UniqueViolation:
        flash("Essa regra já existe.", "error")
        return redirect(url_for("watch.rules"))
    audit.log("watchlist_create", user=g.user, ip=client_ip(), kind=kind, value=value,
              severity=severity)
    flash("Regra adicionada. Ela será aplicada às próximas páginas coletadas; use "
          "\"Reaplicar\" para varrer o acervo existente.", "success")
    return redirect(url_for("watch.rules"))


@bp.route("/watchlist/<int:rule_id>/alternar", methods=["POST"])
def rule_toggle(rule_id):
    row = db.query_one(
        "UPDATE watchlist_rules SET enabled = NOT enabled, updated_at = now() WHERE id = %s "
        "RETURNING kind, value, enabled", (rule_id,))
    if not row:
        abort(404)
    audit.log("watchlist_toggle", user=g.user, ip=client_ip(), rule_id=rule_id,
              value=row["value"], enabled=row["enabled"])
    return redirect(url_for("watch.rules"))


@bp.route("/watchlist/<int:rule_id>/excluir", methods=["POST"])
def rule_delete(rule_id):
    row = db.query_one("DELETE FROM watchlist_rules WHERE id = %s RETURNING kind, value", (rule_id,))
    if not row:
        abort(404)
    audit.log("watchlist_delete", user=g.user, ip=client_ip(), rule_id=rule_id,
              kind=row["kind"], value=row["value"])
    flash("Regra removida (e seus alertas).", "success")
    return redirect(url_for("watch.rules"))


@bp.route("/watchlist/reaplicar", methods=["POST"])
def rule_rescan():
    """Varre todas as páginas já indexadas contra a watchlist atual."""
    pages = db.query("SELECT id, title, content FROM pages ORDER BY id")
    total = 0
    with db.connection() as conn:
        for p in pages:
            total += len(wl.match_page(conn, p["id"], p["title"], p["content"]))
    audit.log("watchlist_rescan", user=g.user, ip=client_ip(), pages=len(pages), new_alerts=total)
    flash(f"Acervo reprocessado: {len(pages)} páginas, {total} alerta(s) novo(s).", "success")
    return redirect(url_for("watch.rules"))


@bp.route("/alertas")
def alerts():
    status = request.args.get("status", "open")
    severity = request.args.get("severity", "")
    where, params = [], []
    if status == "open":
        where.append("a.status <> 'resolved'")
    elif status in ("new", "in_review", "resolved"):
        where.append("a.status = %s")
        params.append(status)
    if severity in settings.SEVERITIES:
        where.append("a.severity = %s")
        params.append(severity)
    sql = f"""SELECT a.*, r.kind, r.value AS rule_value, p.url, p.title, u.username AS updated_by_name
              FROM alerts a JOIN watchlist_rules r ON r.id = a.rule_id
              JOIN pages p ON p.id = a.page_id
              LEFT JOIN users u ON u.id = a.updated_by
              {"WHERE " + " AND ".join(where) if where else ""}
              ORDER BY CASE a.status WHEN 'new' THEN 0 WHEN 'in_review' THEN 1 ELSE 2 END,
                       CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                       WHEN 'medium' THEN 2 ELSE 3 END,
                       a.created_at DESC
              LIMIT 300"""
    return render_template("alerts.html", alerts=db.query(sql, params), status=status,
                           severity=severity, severities=settings.SEVERITIES)


@bp.route("/alertas/<int:alert_id>/status", methods=["POST"])
def alert_status(alert_id):
    status = request.form.get("status")
    if status not in ("new", "in_review", "resolved"):
        abort(400)
    notes = (request.form.get("notes") or "").strip()[:2000]
    row = db.query_one(
        """UPDATE alerts SET status = %s, notes = CASE WHEN %s <> '' THEN %s ELSE notes END,
                  updated_at = now(), updated_by = %s
           WHERE id = %s RETURNING id""",
        (status, notes, notes, g.user["id"], alert_id),
    )
    if not row:
        abort(404)
    audit.log("alert_status", user=g.user, ip=client_ip(), alert_id=alert_id, status=status)
    return redirect(request.form.get("next") if (request.form.get("next") or "").startswith("/")
                    and not (request.form.get("next") or "").startswith("//")
                    else url_for("watch.alerts"))
