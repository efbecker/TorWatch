"""Integração com o daemon Tor via stem (ControlPort + cookie) e systemd."""
import logging
import socket
import subprocess
import threading
import time

import requests

from .config import config

log = logging.getLogger("torwatch.tor")

ALLOWED_SERVICE_ACTIONS = ("start", "restart", "stop")

# Fases do bootstrap do Tor (TAG -> descrição em português)
BOOTSTRAP_PHASES = {
    "starting": "Iniciando",
    "conn_pt": "Conectando ao transporte plugável",
    "conn_done_pt": "Transporte plugável conectado",
    "conn_proxy": "Conectando ao proxy",
    "conn_done_proxy": "Proxy conectado",
    "conn": "Conectando a um relé",
    "conn_done": "Conectado a um relé",
    "handshake": "Handshake com o relé",
    "handshake_done": "Handshake concluído",
    "onehop_create": "Criando circuito de diretório",
    "requesting_status": "Pedindo consenso da rede",
    "loading_status": "Carregando consenso da rede",
    "loading_keys": "Carregando certificados das autoridades",
    "requesting_descriptors": "Pedindo informações dos relés",
    "loading_descriptors": "Carregando informações dos relés",
    "enough_dirinfo": "Informações de diretório suficientes",
    "ap_conn_pt": "Conectando ao transporte (circuito)",
    "ap_conn_done_pt": "Transporte conectado (circuito)",
    "ap_conn_proxy": "Conectando ao proxy (circuito)",
    "ap_conn_done_proxy": "Proxy conectado (circuito)",
    "ap_conn": "Conectando ao relé de entrada",
    "ap_conn_done": "Conectado ao relé de entrada",
    "ap_handshake": "Handshake com o relé de entrada",
    "ap_handshake_done": "Handshake de entrada concluído",
    "circuit_create": "Montando circuitos",
    "done": "Conectado",
}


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
    progress, tag, summary = 0, "", ""
    for part in raw.split(" "):
        if part.startswith("PROGRESS="):
            try:
                progress = int(part.split("=", 1)[1])
            except ValueError:
                pass
        elif part.startswith("TAG="):
            tag = part.split("=", 1)[1]
    if 'SUMMARY="' in raw:
        summary = raw.split('SUMMARY="', 1)[1].split('"', 1)[0]
    return progress, tag, summary


def _country(ctl, ip):
    if not ip:
        return ""
    try:
        cc = ctl.get_info(f"ip-to-country/{ip}", "")
        return "" if cc in ("??", "") else cc.upper()
    except Exception:
        return ""


def _relay(ctl, fingerprint, nickname):
    info = {"nickname": nickname or fingerprint[:8], "fingerprint": fingerprint, "address": "", "country": ""}
    try:
        desc = ctl.get_network_status(fingerprint)
        info["address"] = desc.address
        info["country"] = _country(ctl, desc.address)
    except Exception:
        pass
    return info


def status() -> dict:
    data = {
        "service": service_state(),
        "socks_port": config.TOR_SOCKS_PORT,
        "socks_open": socks_open(),
        "control": False,
        "version": None,
        "bootstrap": 0,
        "bootstrap_tag": "",
        "bootstrap_summary": "",
        "bootstrap_phase": "",
        "circuit_established": False,
        "circuits": [],
        "circuit_count": 0,
        "exit_relay": None,
        "guard_relay": None,
        "traffic_read": None,
        "traffic_written": None,
        "uptime": None,
        "newnym_available": False,
        "newnym_wait": 0,
        "error": None,
    }
    try:
        with _controller() as ctl:
            data["control"] = True
            data["version"] = str(ctl.get_version()).split(" ")[0]
            progress, tag, summary = _parse_bootstrap(ctl.get_info("status/bootstrap-phase", ""))
            data["bootstrap"] = progress
            data["bootstrap_tag"] = tag
            data["bootstrap_summary"] = summary
            data["bootstrap_phase"] = BOOTSTRAP_PHASES.get(tag, summary)
            data["circuit_established"] = ctl.get_info("status/circuit-established", "0") == "1"
            data["newnym_available"] = ctl.is_newnym_available()
            data["newnym_wait"] = round(ctl.get_newnym_wait(), 1)
            for key, name in (("traffic/read", "traffic_read"), ("traffic/written", "traffic_written"),
                              ("uptime", "uptime")):
                try:
                    data[name] = int(ctl.get_info(key))
                except Exception:
                    pass
            circuits, general = [], []
            for circ in ctl.get_circuits():
                if circ.status != "BUILT":
                    continue
                circuits.append({
                    "id": circ.id,
                    "purpose": circ.purpose,
                    "path": [nick or fp[:8] for fp, nick in circ.path],
                    "created": circ.created.isoformat() if circ.created else None,
                })
                if circ.purpose == "GENERAL" and len(circ.path) >= 3:
                    general.append(circ)
            data["circuits"] = circuits[:15]
            data["circuit_count"] = len(circuits)
            if general:
                newest = max(general, key=lambda c: c.created.timestamp() if c.created else 0)
                data["guard_relay"] = _relay(ctl, *newest.path[0])
                data["exit_relay"] = _relay(ctl, *newest.path[-1])
    except Exception as exc:  # stem levanta vários tipos (SocketError, AuthenticationFailure...)
        data["error"] = f"{type(exc).__name__}: {exc}"[:300]

    if data["control"] and data["bootstrap"] >= 100 and data["circuit_established"]:
        data["state"] = "connected"
    elif data["control"] or data["service"] in ("active", "activating", "reloading"):
        data["state"] = "bootstrapping"
    elif data["service"] in ("inactive", "failed", "deactivating"):
        data["state"] = "stopped"
    else:
        data["state"] = "offline"
    return data


# ---------------------------------------------------------------------------
# IP de saída (via Tor) e IP público do servidor (direto, sem Tor)
# ---------------------------------------------------------------------------
def _tor_session():
    s = requests.Session()
    s.trust_env = False
    proxy = f"socks5h://{config.TOR_SOCKS_HOST}:{config.TOR_SOCKS_PORT}"
    s.proxies = {"http": proxy, "https": proxy}
    s.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    return s


def _geo(session, ip):
    """Cidade/região/provedor via ipinfo.io (melhor esforço)."""
    try:
        r = session.get(f"https://ipinfo.io/{ip}/json", timeout=12)
        if r.ok:
            j = r.json()
            if j.get("bogon") or "error" in j:
                return {}
            return {"city": j.get("city", ""), "region": j.get("region", ""),
                    "country": j.get("country", ""), "org": j.get("org", ""),
                    "hostname": j.get("hostname", "")}
    except (requests.RequestException, ValueError):
        pass
    return {}


def _exit_info():
    info = {"ip": None, "is_tor": None, "country": "", "city": "", "region": "", "org": "",
            "checked_at": int(time.time()), "error": None}
    s = _tor_session()
    try:
        r = s.get("https://check.torproject.org/api/ip", timeout=30)
        j = r.json()
        info["ip"], info["is_tor"] = j.get("IP"), bool(j.get("IsTor"))
    except (requests.RequestException, ValueError) as exc:
        log.warning("check.torproject.org via Tor falhou: %s", exc)
        # Alternativa: só o IP (sem a confirmação "IsTor")
        try:
            info["ip"] = s.get("https://api.ipify.org", timeout=20).text.strip()[:45] or None
        except requests.RequestException as exc2:
            log.warning("api.ipify.org via Tor falhou: %s", exc2)
        if not info["ip"]:
            info["error"] = f"Não foi possível consultar o IP de saída: {type(exc).__name__}"
            return info
    try:
        with _controller() as ctl:
            info["country"] = _country(ctl, info["ip"])
    except Exception:
        pass
    # ipinfo.io costuma limitar consultas vindas de saídas Tor; nesse caso consulta
    # direto do servidor (só pergunta sobre um IP público de relé, nada sensível).
    geo = _geo(s, info["ip"])
    if not geo.get("city") and not geo.get("org"):
        geo = _geo(requests.Session(), info["ip"]) or geo
    info.update({k: v for k, v in geo.items() if v})
    return info


def _server_info():
    info = {"ip": None, "country": "", "city": "", "region": "", "org": "", "error": None}
    s = requests.Session()
    try:
        r = s.get("https://ipinfo.io/json", timeout=10)
        j = r.json()
        info.update({k: j.get(k, "") for k in ("ip", "city", "region", "country", "org")})
    except (requests.RequestException, ValueError) as exc:
        log.warning("ipinfo.io direto falhou: %s", exc)
        for url in ("https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"):
            try:
                ip = s.get(url, timeout=10).text.strip()[:45]
            except requests.RequestException:
                continue
            if ip:
                info["ip"] = ip
                break
        if not info["ip"]:
            info["error"] = f"Sem acesso direto à internet: {type(exc).__name__}"
    return info


# As consultas acima podem levar dezenas de segundos (circuitos Tor lentos). Por isso
# rodam em segundo plano e o resultado fica no banco (compartilhado entre os workers do
# Gunicorn); a requisição do painel responde na hora com o último valor conhecido.
EXIT_TTL, SERVER_TTL, RETRY_ERR, JOB_MAX = 300, 1800, 60, 150


def _load(key):
    from . import db
    row = db.query_one("""SELECT value, extract(epoch FROM now() - updated_at)::float AS age
                          FROM runtime_cache WHERE key = %s""", (key,))
    return (row["value"], row["age"]) if row else (None, None)


def _save(key, value):
    from psycopg.types.json import Jsonb
    from . import db
    db.execute("""INSERT INTO runtime_cache (key, value, updated_at) VALUES (%s, %s, now())
                  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()""",
               (key, Jsonb(value)))


def _mark_stale(key):
    from . import db
    db.execute("UPDATE runtime_cache SET updated_at = 'epoch' WHERE key = %s", (key,))


def _invalidate(key):
    if key == "exit":
        try:
            _mark_stale("tor_exit")
        except Exception:  # banco indisponível não deve quebrar a ação no Tor
            pass


def _claim_job():
    """Trava entre processos: só um worker atualiza por vez (expira em JOB_MAX s)."""
    from . import db
    return db.scalar(
        """INSERT INTO runtime_cache (key, value, updated_at) VALUES ('net_job', '{}', now())
           ON CONFLICT (key) DO UPDATE SET updated_at = now()
           WHERE runtime_cache.updated_at < now() - make_interval(secs => %s)
           RETURNING 1""", (JOB_MAX,)) is not None


def _job(do_exit, do_server):
    from . import db
    try:
        if do_exit:
            info = _exit_info() if socks_open() else {
                "ip": None, "error": "SOCKS do Tor fechado (Tor parado ou iniciando)",
                "checked_at": int(time.time())}
            _save("tor_exit", info)
            if info.get("ip"):
                log.info("IP de saída do Tor: %s (%s)", info["ip"],
                         " · ".join(x for x in (info.get("city"), info.get("country"), info.get("org")) if x),
                         extra={"details": info})
            else:
                log.warning("IP de saída indisponível: %s", info.get("error"))
        if do_server:
            _save("server_info", _server_info())
    except Exception:
        log.exception("Falha ao atualizar IP de saída/servidor")
    finally:
        try:
            db.execute("DELETE FROM runtime_cache WHERE key = 'net_job'")
        except Exception:
            pass


def _job_running():
    from . import db
    return bool(db.scalar(
        """SELECT 1 FROM runtime_cache WHERE key = 'net_job'
           AND updated_at > now() - make_interval(secs => %s)""", (JOB_MAX,)))


def details(refresh: bool = False) -> dict:
    exit_v, exit_age = _load("tor_exit")
    srv_v, srv_age = _load("server_info")
    need_exit = (refresh or exit_v is None or exit_age > EXIT_TTL
                 or (bool(exit_v.get("error") or not exit_v.get("ip")) and exit_age > RETRY_ERR))
    need_srv = (srv_v is None or srv_age > SERVER_TTL
                or (not srv_v.get("ip") and srv_age > RETRY_ERR))
    pending = False
    if need_exit or need_srv:
        if _claim_job():
            threading.Thread(target=_job, args=(need_exit, need_srv), daemon=True,
                             name="torwatch-netinfo").start()
            pending = True
        else:
            pending = _job_running()
    return {"exit": exit_v or {}, "server": srv_v or {}, "pending": pending}


# ---------------------------------------------------------------------------
# Ações
# ---------------------------------------------------------------------------
def new_identity() -> dict:
    from stem import Signal
    with _controller() as ctl:
        if not ctl.is_newnym_available():
            return {"ok": False, "message": f"Aguarde {ctl.get_newnym_wait():.0f}s para nova rotação."}
        ctl.signal(Signal.NEWNYM)
    log.info("Novo circuito solicitado (NEWNYM)")
    _invalidate("exit")
    return {"ok": True, "message": "Novo circuito solicitado (SIGNAL NEWNYM). Novas conexões usarão outra saída."}


def service_action(action: str) -> dict:
    """start/restart/stop via sudo (regra em /etc/sudoers.d/torwatch), sem bloquear a requisição."""
    if action not in ALLOWED_SERVICE_ACTIONS:
        raise ValueError("ação inválida")
    try:
        out = subprocess.run(
            ["sudo", "-n", "/usr/bin/systemctl", "--no-block", action, config.TOR_SERVICE],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "message": str(exc)[:300]}
    if out.returncode != 0:
        log.error("systemctl %s %s falhou: %s", action, config.TOR_SERVICE, (out.stderr or out.stdout).strip()[:300])
        return {"ok": False, "message": (out.stderr or out.stdout).strip()[:300] or "falha"}
    _invalidate("exit")
    log.info("Serviço do Tor: %s solicitado pelo painel", action)
    labels = {"start": "Iniciando", "restart": "Reiniciando", "stop": "Parando"}
    return {"ok": True, "message": f"{labels[action]} o Tor… acompanhe o progresso acima."}
