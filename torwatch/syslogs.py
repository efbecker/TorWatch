"""Leitura dos logs brutos do sistema (journal do systemd e arquivos do Apache).

Somente leitura e só fontes fixas (nada vem da requisição além do nome da fonte).
O serviço web roda com os grupos 'adm' e 'systemd-journal' para poder ler esses logs."""
import json
import os
import re
import subprocess
from datetime import datetime, timezone

from .config import config

APACHE_DIR = os.environ.get("TORWATCH_APACHE_LOG_DIR", "/var/log/apache2")

SOURCES = {
    "tor": {"label": "Tor (daemon)", "units": [config.TOR_SERVICE, "tor.service"]},
    "crawler": {"label": "Serviço do crawler", "units": ["torwatch-crawler.service"]},
    "web": {"label": "Serviço web (Gunicorn)", "units": ["torwatch-web.service"]},
    "apache_error": {"label": "Apache · erros", "file": "torwatch_error.log"},
    "apache_access": {"label": "Apache · acessos", "file": "torwatch_access.log"},
    "i2p": {"label": "I2P (i2pd) · journal", "units": ["i2pd.service"]},
    "i2p_file": {"label": "I2P (i2pd) · arquivo de log", "file": "/var/log/i2pd/i2pd.log"},
    "i2p_reseed": {"label": "I2P · reseed manual", "file": "/var/log/torwatch/i2p-reseed.log"},
    "postgresql": {"label": "PostgreSQL", "units": ["postgresql.service", "postgresql@*"]},
}
LINE_CHOICES = (100, 200, 500, 1000)
NO_PERM = ("Sem permissão para ler o journal. Rode o deploy de novo: o serviço web passa a "
           "usar os grupos adm e systemd-journal.")
_PRIO = {0: "error", 1: "error", 2: "error", 3: "error", 4: "warning"}
_LEVEL_RE = re.compile(r"\b(error|err|crit|alert|emerg|fatal|traceback|exception)\b|\[warn|\bwarn(ing)?\b", re.I)


def _level_of(text: str) -> str:
    m = _LEVEL_RE.search(text)
    if not m:
        return "info"
    return "warning" if "warn" in m.group(0).lower() else "error"


def _journal(units, lines):
    cmd = ["journalctl", "--no-pager", "-o", "json", "-n", str(lines), "--output-fields",
           "MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,__REALTIME_TIMESTAMP"]
    for u in units:
        cmd += ["-u", u]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    except FileNotFoundError:
        return None, "journalctl não encontrado neste sistema."
    except subprocess.TimeoutExpired:
        return None, "journalctl demorou demais para responder."
    rows = []
    for raw in out.stdout.splitlines():
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        msg = e.get("MESSAGE", "")
        if isinstance(msg, list):  # mensagem binária
            msg = bytes(msg).decode("utf-8", "replace")
        ts = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6
        prio = int(e.get("PRIORITY", 6))
        rows.append({
            "ts": datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None,
            "level": _PRIO.get(prio, _level_of(msg) if prio <= 5 else "info"),
            "unit": e.get("SYSLOG_IDENTIFIER") or e.get("_SYSTEMD_UNIT", ""),
            "text": msg[:4000],
        })
    stderr = (out.stderr or "").strip()
    if not rows and ("permission" in stderr.lower() or "not seeing messages" in stderr.lower()):
        return None, NO_PERM
    if not rows and out.returncode != 0:
        return None, (stderr or f"journalctl saiu com código {out.returncode}")[:300]
    return rows, None


def _tail(path, lines, block=65536):
    """Últimas N linhas de um arquivo, lendo do fim (não carrega o arquivo inteiro)."""
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        end = fh.tell()
        data, pos = b"", end
        while pos > 0 and data.count(b"\n") <= lines:
            step = min(block, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
            if end - pos > 32 * 1024 * 1024:
                break
    return data.decode("utf-8", "replace").splitlines()[-lines:]


def _file(name, lines):
    path = name if name.startswith("/") else os.path.join(APACHE_DIR, name)
    try:
        raw = _tail(path, lines)
    except FileNotFoundError:
        return None, f"Arquivo {path} não existe (ainda)."
    except PermissionError:
        return None, (f"Sem permissão para ler {path}. Rode o deploy de novo (o serviço web "
                      "precisa do grupo adm).")
    rows = []
    for line in raw:
        level = _level_of(line)
        m = re.search(r'" (\d{3}) ', line)  # log de acesso: status HTTP
        if m:
            code = int(m.group(1))
            level = "error" if code >= 500 else "warning" if code >= 400 else "info"
        rows.append({"ts": None, "level": level, "unit": name, "text": line[:4000]})
    return rows, None


def read(source: str, lines: int = 200, q: str = "", level: str = ""):
    spec = SOURCES.get(source)
    if not spec:
        return {"ok": False, "error": "Fonte inválida.", "rows": []}
    lines = lines if lines in LINE_CHOICES else 200
    if "file" in spec:
        rows, err = _file(spec["file"], lines)
    else:
        rows, err = _journal(spec["units"], lines)
    rows = rows or []
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in r["text"].lower()]
    if level == "warning":
        rows = [r for r in rows if r["level"] in ("warning", "error")]
    elif level == "error":
        rows = [r for r in rows if r["level"] == "error"]
    rows.reverse()  # mais recentes primeiro
    return {"ok": err is None, "error": err, "rows": rows, "label": spec["label"]}
