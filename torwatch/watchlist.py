"""Regras da watchlist: validação e cruzamento com páginas coletadas."""
import ipaddress
import json
import logging
import re
import unicodedata

import requests

from . import db, settings

log = logging.getLogger("torwatch.watchlist")

KINDS = ("keyword", "domain", "cidr", "asn")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)
CONTEXT_CHARS = 160


class RuleError(ValueError):
    pass


def normalize(kind: str, value: str):
    """Valida e normaliza a regra. Retorna (value, cidr_value)."""
    value = (value or "").strip()
    if kind not in KINDS:
        raise RuleError("Tipo de regra inválido.")
    if not value:
        raise RuleError("Informe o valor da regra.")
    if kind == "keyword":
        if len(value) < 3 or len(value) > 200:
            raise RuleError("Palavra-chave deve ter entre 3 e 200 caracteres.")
        return value, None
    if kind == "domain":
        value = value.lower().removeprefix("http://").removeprefix("https://").split("/")[0]
        if not DOMAIN_RE.match(value):
            raise RuleError("Domínio inválido.")
        return value, None
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise RuleError("Bloco IP/CIDR inválido (ex.: 200.10.20.0/22).") from None
        return str(net), str(net)
    m = ASN_RE.match(value.replace(" ", ""))
    if not m:
        raise RuleError("ASN inválido (ex.: AS12345).")
    return f"AS{int(m.group(1))}", None


def _context(text: str, start: int, end: int) -> str:
    a = max(0, start - CONTEXT_CHARS)
    b = min(len(text), end + CONTEXT_CHARS)
    snippet = text[a:b].replace("\n", " ")
    return ("…" if a > 0 else "") + snippet + ("…" if b < len(text) else "")


def _fold_char(c: str) -> str:
    if c.isascii():
        return c
    base = unicodedata.normalize("NFKD", c)
    return base[0] if base and not unicodedata.combining(base[0]) else c


def fold(text: str) -> str:
    """Remove acentos mantendo o mesmo comprimento (índices continuam válidos)."""
    return "".join(_fold_char(c) for c in text)


def _text_matches(rule, text: str):
    """Procura a regra no texto. Retorna lista de (valor_encontrado, contexto).

    Sem diferenciar maiúsculas/minúsculas nem acentos ("armazem" encontra "Armazém")."""
    kind, value = rule["kind"], fold(rule["value"])
    original, text = text, fold(text)
    if kind == "keyword":
        pattern = re.compile(r"(?<!\w)" + re.escape(value) + r"(?!\w)", re.I)
    elif kind == "domain":
        # domínio ou qualquer subdomínio/e-mail dele
        pattern = re.compile(r"(?<![\w.-])(?:[\w-]+\.)*" + re.escape(value) + r"(?![\w-])", re.I)
    elif kind == "asn":
        num = value[2:]
        pattern = re.compile(r"\bASN?[\s:#-]?" + num + r"\b", re.I)
    else:
        return []
    found = []
    for m in pattern.finditer(text):
        found.append((original[m.start():m.end()], _context(original, m.start(), m.end())))
        if len(found) >= 5:
            break
    return found


def match_page(conn, page_id: int, title: str, text: str) -> list:
    """Cruza a página com a watchlist e insere alertas novos. Retorna os alertas criados."""
    created = []
    full = f"{title}\n{text}"
    rules = conn.execute(
        "SELECT id, kind, value, severity FROM watchlist_rules WHERE enabled AND kind <> 'cidr'"
    ).fetchall()
    candidates = []
    for rule in rules:
        for matched, ctx in _text_matches(rule, full):
            candidates.append((rule, matched, ctx))

    # CIDR: deixa o PostgreSQL fazer o trabalho com o operador <<=
    cidr_hits = conn.execute(
        """SELECT r.id, r.kind, r.value, r.severity, host(i.ip) AS ip
           FROM page_ips i JOIN watchlist_rules r
             ON r.kind = 'cidr' AND r.enabled AND i.ip <<= r.cidr_value
           WHERE i.page_id = %s""",
        (page_id,),
    ).fetchall()
    for hit in cidr_hits:
        idx = full.find(hit["ip"])
        ctx = _context(full, idx, idx + len(hit["ip"])) if idx >= 0 else hit["ip"]
        candidates.append((hit, hit["ip"], ctx))

    for rule, matched, ctx in candidates:
        row = conn.execute(
            """INSERT INTO alerts (rule_id, page_id, matched_value, context, severity)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (rule_id, page_id, matched_value) DO NOTHING
               RETURNING id, severity""",
            (rule["id"], page_id, matched[:300], ctx[:1000], rule["severity"]),
        ).fetchone()
        if row:
            created.append({"id": row["id"], "rule_id": rule["id"], "kind": rule["kind"],
                            "rule": rule["value"], "severity": row["severity"],
                            "matched": matched, "context": ctx})
    return created


def notify_webhook(alerts: list, page_url: str) -> None:
    """Envia alertas acima da severidade mínima ao webhook configurado (JSON)."""
    cfg = settings.get_all()
    if not cfg.get("webhook_enabled") or not cfg.get("webhook_url") or not alerts:
        return
    levels = settings.SEVERITIES
    min_level = levels.index(cfg.get("webhook_min_severity", "high"))
    selected = [a for a in alerts if levels.index(a["severity"]) >= min_level]
    if not selected:
        return
    lines = [f"[{a['severity'].upper()}] {a['kind']} '{a['rule']}' -> {a['matched']}" for a in selected]
    payload = {
        "text": "TorWatch: novo(s) alerta(s) em " + page_url + "\n" + "\n".join(lines),
        "source": "torwatch",
        "url": page_url,
        "alerts": selected,
    }
    try:
        # Webhook vai para a rede interna/clearnet diretamente (não pelo Tor)
        resp = requests.post(cfg["webhook_url"], data=json.dumps(payload, default=str),
                             headers={"Content-Type": "application/json"}, timeout=10,
                             proxies={"http": None, "https": None})
        resp.raise_for_status()
        db.execute("UPDATE alerts SET webhook_sent = TRUE WHERE id = ANY(%s)",
                   ([a["id"] for a in selected],))
    except requests.RequestException as exc:
        log.warning("Falha ao enviar webhook: %s", exc)


def notify(alerts: list, page: dict) -> None:
    """Dispara os canais de notificação (webhook e e-mail) para os alertas de uma página.
    page: {"id", "url", "title", "origin"}. Falha de um canal não impede o outro."""
    if not alerts:
        return
    try:
        notify_webhook(alerts, page.get("url", ""))
    except Exception:
        log.exception("Erro no webhook de alertas")
    try:
        from . import mailer
        mailer.notify(alerts, page)
    except Exception:
        log.exception("Erro no envio de e-mail de alertas")
