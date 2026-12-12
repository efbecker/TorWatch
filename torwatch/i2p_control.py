"""Status e controle do i2pd (I2P): serviço systemd, proxy HTTP e console web local."""
import html
import logging
import re
import socket
import subprocess
import time

import requests

from .config import config

log = logging.getLogger("torwatch.i2p")
ALLOWED_SERVICE_ACTIONS = ("start", "restart", "stop")
_FIELD_RE = re.compile(r"<b>\s*([^<:]{2,40}):\s*</b>\s*([^<]{0,200})", re.I)
_cache = {"at": 0.0, "value": None}


def service_state() -> str:
    try:
        out = subprocess.run(["systemctl", "is-active", config.I2P_SERVICE],
                             capture_output=True, text=True, timeout=5, check=False)
        state = (out.stdout or "").strip().splitlines()
        return state[0][:30] if state else "indisponível"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def proxy_open() -> bool:
    try:
        with socket.create_connection((config.I2P_PROXY_HOST, config.I2P_PROXY_PORT), timeout=2):
            return True
    except OSError:
        return False


def _console() -> dict:
    """Lê os números da página principal do console do i2pd (127.0.0.1:7070)."""
    s = requests.Session()
    s.trust_env = False
    r = s.get(config.I2P_CONSOLE_URL, timeout=4)
    r.raise_for_status()
    fields = {}
    for key, val in _FIELD_RE.findall(r.text):
        k = html.unescape(key).strip().lower()
        v = html.unescape(val).strip().rstrip(",;")
        if k and v and k not in fields:
            fields[k] = v
    return fields


def _int(value):
    m = re.search(r"\d+", value or "")
    return int(m.group(0)) if m else None


def status() -> dict:
    """Estado consolidado (cache de 5 s para não martelar o console)."""
    now = time.monotonic()
    if _cache["value"] and now - _cache["at"] < 5:
        return _cache["value"]
    data = {"service": service_state(), "proxy_open": proxy_open(), "console": False,
            "proxy": f"{config.I2P_PROXY_HOST}:{config.I2P_PROXY_PORT}",
            "network_status": None, "uptime": None, "tunnel_success": None, "routers": None,
            "client_tunnels": None, "transit_tunnels": None, "received": None, "sent": None,
            "version": None, "error": None}
    try:
        f = _console()
        data["console"] = True
        data["network_status"] = f.get("network status") or f.get("network status v4")
        data["uptime"] = f.get("uptime")
        data["tunnel_success"] = _int(f.get("tunnel creation success rate"))
        data["routers"] = _int(f.get("routers"))
        data["client_tunnels"] = _int(f.get("client tunnels"))
        data["transit_tunnels"] = _int(f.get("transit tunnels"))
        data["received"] = f.get("received")
        data["sent"] = f.get("sent")
        data["version"] = f.get("version")
    except (requests.RequestException, ValueError) as exc:
        data["error"] = f"Console do i2pd indisponível: {type(exc).__name__}"
    # Estado para a interface
    if data["proxy_open"] and data["console"] and (data["client_tunnels"] or 0) > 0:
        data["state"] = "connected"
    elif data["proxy_open"] or data["service"] in ("active", "activating", "reloading"):
        # Recém-iniciado: o I2P leva alguns minutos para montar túneis
        data["state"] = "bootstrapping"
    elif data["service"] in ("inactive", "failed", "deactivating"):
        data["state"] = "stopped"
    else:
        data["state"] = "offline"
    _cache.update(at=now, value=data)
    return data


def service_action(action: str) -> dict:
    if action not in ALLOWED_SERVICE_ACTIONS:
        raise ValueError("ação inválida")
    try:
        out = subprocess.run(["sudo", "-n", "/usr/bin/systemctl", "--no-block", action, config.I2P_SERVICE],
                             capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "message": str(exc)[:300]}
    if out.returncode != 0:
        msg = (out.stderr or out.stdout).strip()[:300] or "falha"
        log.error("systemctl %s %s falhou: %s", action, config.I2P_SERVICE, msg)
        return {"ok": False, "message": msg}
    _cache["value"] = None
    log.info("Serviço do I2P: %s solicitado pelo painel", action)
    labels = {"start": "Iniciando", "restart": "Reiniciando", "stop": "Parando"}
    return {"ok": True, "message": f"{labels[action]} o I2P… a integração à rede leva alguns minutos."}
