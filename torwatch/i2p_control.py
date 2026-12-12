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


MIN_ROUTERS = 25           # abaixo disso o i2pd ainda não consegue montar túneis de verdade
NO_PEERS_AFTER = 600       # s de uptime sem pares => reseed provavelmente falhou
RESEED_HELPER = "/usr/local/sbin/torwatch-i2p-reseed"
RESEED_LOG = "/var/log/torwatch/i2p-reseed.log"
_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}


def uptime_seconds(text) -> int:
    """'1 hours, 2 minutes' / '26 minutes, 55 seconds' -> segundos."""
    total = 0
    for n, unit in re.findall(r"(\d+)\s*(second|minute|hour|day)", text or "", re.I):
        total += int(n) * _UNITS[unit.lower()]
    return total


def _bytes(text):
    """'12.5 MiB (3 KiB/s)' -> bytes aproximados (0 se não der para ler)."""
    m = re.match(r"\s*([\d.]+)\s*([KMGT]?i?B)", text or "")
    if not m:
        return 0
    mult = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4,
            "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3}.get(m.group(2), 1)
    return int(float(m.group(1)) * mult)


def reseed_log(lines: int = 8) -> list:
    try:
        with open(RESEED_LOG, encoding="utf-8", errors="replace") as fh:
            return [ln.rstrip() for ln in fh.readlines()[-lines:]]
    except OSError:
        return []


def reseed() -> dict:
    """Dispara o reseed manual (script root via sudo, roda em segundo plano)."""
    try:
        out = subprocess.run(["sudo", "-n", RESEED_HELPER, "--background"],
                             capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "message": str(exc)[:300]}
    if out.returncode != 0:
        msg = (out.stderr or out.stdout).strip()[:300] or "falha"
        log.error("Reseed do I2P falhou ao iniciar: %s", msg)
        return {"ok": False, "message": f"Não foi possível iniciar o reseed: {msg}. Rode o deploy de novo."}
    _cache["value"] = None
    log.info("Reseed manual do I2P solicitado pelo painel")
    return {"ok": True, "message": "Reseed iniciado: baixando a lista de roteadores (direto ou pelo Tor). "
                                   "Acompanhe abaixo; leva de 1 a 3 minutos."}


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
    data["uptime_s"] = uptime_seconds(data["uptime"])
    data["traffic_bytes"] = _bytes(data["received"]) + _bytes(data["sent"])
    data["min_routers"] = MIN_ROUTERS
    # Estado para a interface: "Conectado" só com pares e tráfego de verdade
    routers = data["routers"] or 0
    if (data["proxy_open"] and data["console"] and (data["client_tunnels"] or 0) > 0
            and routers >= MIN_ROUTERS and data["traffic_bytes"] > 0):
        data["state"] = "connected"
    elif data["console"] and routers < MIN_ROUTERS and data["uptime_s"] >= NO_PEERS_AFTER:
        data["state"] = "no_peers"
    elif data["proxy_open"] or data["service"] in ("active", "activating", "reloading"):
        # Recém-iniciado: o I2P leva alguns minutos para conhecer roteadores e montar túneis
        data["state"] = "bootstrapping"
    elif data["service"] in ("inactive", "failed", "deactivating"):
        data["state"] = "stopped"
    else:
        data["state"] = "offline"
    data["reseed_log"] = reseed_log() if data["state"] != "connected" else []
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
