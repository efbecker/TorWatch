"""Integração com o daemon Tor via stem (ControlPort + cookie) e systemd."""
import socket
import subprocess

from .config import config

ALLOWED_SERVICE_ACTIONS = ("start", "restart", "stop")


def service_state() -> str:
    """Estado da unidade systemd (active, inactive, failed, activating...)."""
    try:
        out = subprocess.run(
            ["systemctl", "is-active", config.TOR_SERVICE],
            capture_output=True, text=True, timeout=5, check=False,
        )
        state = (out.stdout or "").strip().splitlines()
        return state[0][:30] if state else "indisponível"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def socks_open() -> bool:
    try:
        with socket.create_connection((config.TOR_SOCKS_HOST, config.TOR_SOCKS_PORT), timeout=2):
            return True
    except OSError:
        return False


def _controller():
    from stem.control import Controller
    ctl = Controller.from_port(address=config.TOR_CONTROL_HOST, port=config.TOR_CONTROL_PORT)
    ctl.authenticate()  # CookieAuthentication (usuário no grupo debian-tor)
    return ctl


def _parse_bootstrap(raw: str):
    # Ex.: NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"
    progress, summary = 0, ""
    for part in raw.split(" "):
        if part.startswith("PROGRESS="):
            try:
                progress = int(part.split("=", 1)[1])
            except ValueError:
                pass
    if 'SUMMARY="' in raw:
        summary = raw.split('SUMMARY="', 1)[1].split('"', 1)[0]
    return progress, summary


def status() -> dict:
    data = {
        "service": service_state(),
        "socks_port": config.TOR_SOCKS_PORT,
        "socks_open": socks_open(),
        "control": False,
        "version": None,
        "bootstrap": 0,
        "bootstrap_summary": "",
        "circuit_established": False,
        "circuits": [],
        "newnym_available": False,
        "newnym_wait": 0,
        "error": None,
    }
    try:
        with _controller() as ctl:
            data["control"] = True
            data["version"] = str(ctl.get_version()).split(" ")[0]
            progress, summary = _parse_bootstrap(ctl.get_info("status/bootstrap-phase", ""))
            data["bootstrap"] = progress
            data["bootstrap_summary"] = summary
            data["circuit_established"] = ctl.get_info("status/circuit-established", "0") == "1"
            data["newnym_available"] = ctl.is_newnym_available()
            data["newnym_wait"] = round(ctl.get_newnym_wait(), 1)
            circuits = []
            for circ in ctl.get_circuits():
                if circ.status != "BUILT":
                    continue
                hops = []
                for fp, nick in circ.path:
                    hops.append(nick or fp[:8])
                circuits.append({
                    "id": circ.id,
                    "purpose": circ.purpose,
                    "path": hops,
                    "created": circ.created.isoformat() if circ.created else None,
                })
            data["circuits"] = circuits[:15]
            data["circuit_count"] = len(circuits)
    except Exception as exc:  # stem levanta vários tipos (SocketError, AuthenticationFailure...)
        data["error"] = f"{type(exc).__name__}: {exc}"[:300]

    if data["control"] and data["bootstrap"] >= 100 and data["circuit_established"]:
        data["state"] = "connected"
    elif data["control"]:
        data["state"] = "bootstrapping"
    else:
        data["state"] = "offline"
    return data


def new_identity() -> dict:
    from stem import Signal
    with _controller() as ctl:
        if not ctl.is_newnym_available():
            return {"ok": False, "message": f"Aguarde {ctl.get_newnym_wait():.0f}s para nova rotação."}
        ctl.signal(Signal.NEWNYM)
    return {"ok": True, "message": "Novo circuito solicitado (SIGNAL NEWNYM)."}


def service_action(action: str) -> dict:
    """Executa start/restart/stop via sudo, limitado pela regra em /etc/sudoers.d/torwatch."""
    if action not in ALLOWED_SERVICE_ACTIONS:
        raise ValueError("ação inválida")
    try:
        out = subprocess.run(
            ["sudo", "-n", "/usr/bin/systemctl", action, config.TOR_SERVICE],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "message": str(exc)}
    if out.returncode != 0:
        return {"ok": False, "message": (out.stderr or out.stdout).strip()[:300] or "falha"}
    return {"ok": True, "message": f"systemctl {action} {config.TOR_SERVICE}: OK"}
