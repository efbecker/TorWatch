"""Endpoints JSON consumidos pelo frontend (status do Tor, ações e estatísticas)."""
from flask import Blueprint, g, jsonify, request

from .. import audit, client_ip, i2p_control, tor_control
from .main import crawler_status, dashboard_stats

bp = Blueprint("api", __name__, url_prefix="/api")


def _admin_only():
    if g.user["role"] != "admin":
        return jsonify(ok=False, message="Somente administradores."), 403
    return None


@bp.route("/tor/status")
def tor_status():
    return jsonify(tor_control.status())


@bp.route("/tor/details")
def tor_details():
    return jsonify(tor_control.details(refresh=request.args.get("refresh") == "1"))


@bp.route("/tor/newnym", methods=["POST"])
def tor_newnym():
    denied = _admin_only()
    if denied:
        return denied
    try:
        result = tor_control.new_identity()
    except Exception as exc:  # falha de conexão com o ControlPort
        result = {"ok": False, "message": f"Falha no ControlPort: {exc}"[:300]}
    audit.log("tor_newnym", user=g.user, ip=client_ip(), ok=result["ok"])
    return jsonify(result), (200 if result["ok"] else 409)


@bp.route("/tor/service/<action>", methods=["POST"])
def tor_service(action):
    denied = _admin_only()
    if denied:
        return denied
    if action not in tor_control.ALLOWED_SERVICE_ACTIONS:
        return jsonify(ok=False, message="Ação inválida."), 400
    result = tor_control.service_action(action)
    audit.log("tor_service", user=g.user, ip=client_ip(), action=action, ok=result["ok"],
              message=result["message"])
    return jsonify(result), (200 if result["ok"] else 500)


@bp.route("/stats")
def stats():
    workers = crawler_status()
    return jsonify(
        stats=dashboard_stats(),
        workers=[{"worker_id": w["worker_id"], "state": w["state"], "alive": w["alive"],
                  "current_url": w["current_url"], "pages_ok": w["pages_ok"],
                  "pages_failed": w["pages_failed"],
                  "updated_at": w["updated_at"].isoformat()} for w in workers],
    )


@bp.route("/watchlist/rescan")
def watchlist_rescan_status():
    from .. import rescan
    return jsonify(rescan.status())


@bp.route("/i2p/status")
def i2p_status():
    return jsonify(i2p_control.status())


@bp.route("/i2p/service/<action>", methods=["POST"])
def i2p_service(action):
    denied = _admin_only()
    if denied:
        return denied
    if action not in i2p_control.ALLOWED_SERVICE_ACTIONS:
        return jsonify(ok=False, message="Ação inválida."), 400
    result = i2p_control.service_action(action)
    audit.log("i2p_service", user=g.user, ip=client_ip(), action=action, ok=result["ok"],
              message=result["message"])
    return jsonify(result), (200 if result["ok"] else 409)


@bp.route("/i2p/reseed", methods=["POST"])
def i2p_reseed():
    denied = _admin_only()
    if denied:
        return denied
    result = i2p_control.reseed()
    audit.log("i2p_reseed", user=g.user, ip=client_ip(), ok=result["ok"])
    return jsonify(result), (200 if result["ok"] else 409)
