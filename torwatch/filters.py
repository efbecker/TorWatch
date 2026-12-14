"""Filtros Jinja."""
from datetime import datetime, timezone

from markupsafe import Markup, escape

SEVERITY_LABELS = {"low": "Baixa", "medium": "Média", "high": "Alta", "critical": "Crítica"}
STATUS_LABELS = {"new": "Novo", "in_review": "Em Análise", "resolved": "Resolvido"}
KIND_LABELS = {"keyword": "Palavra-chave", "domain": "Domínio", "cidr": "Bloco IP/CIDR", "asn": "ASN"}
QUEUE_LABELS = {"pending": "Pendente", "in_progress": "Coletando", "done": "Concluído",
                "error": "Erro", "skipped": "Ignorado"}


ORIGIN_LABELS = {"tor": "Tor", "i2p": "I2P", "api": "APIs de CTI", "ransomware_live": "ransomware.live", "otx": "OTX",
                 "hudsonrock": "Hudson Rock", "hibp": "HIBP", "generic_json": "API"}


def fmt_dt(value, fmt="%d/%m/%Y %H:%M"):
    if not value:
        return "—"
    if isinstance(value, datetime):
        # Exibe no fuso local do servidor
        return value.astimezone().strftime(fmt)
    return str(value)


def ago(value):
    if not value:
        return "nunca"
    delta = datetime.now(timezone.utc) - value
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"há {secs}s"
    if secs < 3600:
        return f"há {secs // 60} min"
    if secs < 86400:
        return f"há {secs // 3600} h"
    return f"há {secs // 86400} d"


def filesize(n):
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def highlight(text):
    """Converte marcadores \x01/\x02 (ts_headline) em <mark>, escapando todo o resto."""
    safe = str(escape(text or ""))
    return Markup(safe.replace("\x01", "<mark>").replace("\x02", "</mark>"))


_ERR_PATTERNS = (
    ("ConnectTimeoutError", "Tempo esgotado ao conectar (site fora do ar ou lento)"),
    ("ReadTimeout", "Tempo esgotado aguardando a resposta"),
    ("NewConnectionError", "Não foi possível conectar (site fora do ar)"),
    ("Remote end closed connection", "O site fechou a conexão sem responder"),
    ("Connection aborted", "Conexão interrompida"),
    ("Connection reset", "Conexão reiniciada pelo site"),
    ("SOCKS", "Falha no circuito Tor até o site"),
    ("Host not found", "Endereço I2P não encontrado"),
)


def short_error(value):
    """Resumo legível de erros longos do requests/urllib3 (o texto completo vai no title)."""
    text = str(value or "")
    if len(text) <= 90:
        return text
    for needle, label in _ERR_PATTERNS:
        if needle.lower() in text.lower():
            return label
    return text[:90] + "…"


def register_filters(app):
    app.jinja_env.filters.update(
        dt=fmt_dt,
        ago=ago,
        filesize=filesize,
        highlight=highlight,
        severity_label=lambda v: SEVERITY_LABELS.get(v, v),
        status_label=lambda v: STATUS_LABELS.get(v, v),
        kind_label=lambda v: KIND_LABELS.get(v, v),
        queue_label=lambda v: QUEUE_LABELS.get(v, v),
        origin_label=lambda v: ORIGIN_LABELS.get(v, v),
        short_error=short_error,
    )
