"""Tela Logs: eventos do TorWatch (banco) e logs brutos do sistema (journal/Apache)."""
from flask import Blueprint, jsonify, render_template, request

from .. import admin_required, eventlog, syslogs

bp = Blueprint("logs", __name__)


@bp.route("/logs")
@admin_required
def index():
    return render_template("logs.html", sources=eventlog.SOURCES, sys_sources=syslogs.SOURCES,
                           line_choices=syslogs.LINE_CHOICES)


def _int(name):
    try:
        v = int(request.args.get(name, ""))
        return v if v > 0 else None
    except ValueError:
        return None


@bp.route("/api/logs/events")
@admin_required
def events():
    rows = eventlog.query(
        source=request.args.get("source", ""), level=request.args.get("level", ""),
        worker=request.args.get("worker", ""), q=(request.args.get("q") or "").strip()[:200],
        after_id=_int("after"), before_id=_int("before"), limit=_int("limit") or 200)
    for r in rows:
        r["ts"] = r["ts"].isoformat()
    out = {"rows": rows}
    if request.args.get("summary") == "1":
        out["summary"] = eventlog.summary()
        out["workers"] = eventlog.workers()
    return jsonify(out)


@bp.route("/api/logs/system")
@admin_required
def system():
    return jsonify(syslogs.read(request.args.get("source", "tor"), _int("lines") or 200,
                                (request.args.get("q") or "").strip()[:200],
                                request.args.get("level", "")))
