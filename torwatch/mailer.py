"""Envio de alertas por e-mail (SMTP), com HTML pensado para clientes de e-mail.

Configuração em Administração › Configurações (chaves smtp_* na tabela settings)."""
import html
import logging
import re
import smtplib
import ssl
import time
from datetime import datetime
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from . import db, settings
from .config import config
from .filters import KIND_LABELS, ORIGIN_LABELS, SEVERITY_LABELS

log = logging.getLogger("torwatch.mail")

# Tokens do e-mail: espelham o :root de static/css/app.css (clientes de e-mail não aceitam variáveis CSS).
T = {
    "bg": "#0a0a0b", "surface": "#111113", "surface2": "#18181b", "border": "#2a2a2f", "border_strong": "#3f3f46",
    "text": "#f4f4f5", "text2": "#a1a1aa", "text3": "#71717a",
    "accent": "#ff5f1f", "accent_fg": "#0a0a0b",
    "ok": "#4ade80", "warn": "#facc15", "danger": "#f87171", "crit": "#ef4444", "crit_fg": "#ffffff",
}
SANS = "'IBM Plex Sans','Helvetica Neue',Helvetica,Arial,sans-serif"
MONO = "'JetBrains Mono',Consolas,Menlo,'Courier New',monospace"
SEV_COLORS = {  # cor de sinalização, texto sobre ela
    "low": (T["text2"], T["bg"]),
    "medium": (T["warn"], T["bg"]),
    "high": (T["danger"], T["bg"]),
    "critical": (T["crit"], T["crit_fg"]),
}
EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")


class MailError(Exception):
    pass


def recipients(raw: str) -> list:
    return [x.strip() for x in re.split(r"[,;\s]+", raw or "") if x.strip()]


def public_url(cfg) -> str:
    return (cfg.get("public_url") or config.PUBLIC_URL or "").rstrip("/")


# ---------------------------------------------------------------------------
# Conteúdo
# ---------------------------------------------------------------------------
def _highlight(context: str, matched: str) -> str:
    """Contexto escapado com o trecho encontrado destacado (sem diferenciar maiúsculas)."""
    esc = html.escape(context or "")
    if not matched:
        return esc
    pattern = re.compile(re.escape(html.escape(matched)), re.I)
    return pattern.sub(lambda m: (f'<span style="background:{T["warn"]};color:{T["bg"]};'
                                  f'padding:0 2px;font-weight:700">{m.group(0)}</span>'), esc, count=3)


def _pill(severity: str) -> str:
    bg, fg = SEV_COLORS.get(severity, (T["text3"], T["bg"]))
    return (f'<span style="display:inline-block;background:{bg};color:{fg};font-family:{MONO};font-size:11px;font-weight:700;'
            f'letter-spacing:.04em;text-transform:uppercase;padding:2px 7px;border-radius:2px">'
            f'{html.escape(SEVERITY_LABELS.get(severity, severity))}</span>')


def build(alerts: list, page: dict, cfg: dict):
    """Monta (assunto, texto, html) para os alertas de uma página."""
    levels = settings.SEVERITIES
    top = max((a["severity"] for a in alerts), key=levels.index)
    sev_color = SEV_COLORS.get(top, (T["text3"],))[0]
    base = public_url(cfg)
    alerts_link = f"{base}/alertas" if base else ""
    page_link = f"{base}/pagina/{page['id']}" if base and page.get("id") else alerts_link
    url = page.get("url") or ""
    host = page.get("host") or re.sub(r"^\w+://([^/]+).*", r"\1", url)
    origin = ORIGIN_LABELS.get(page.get("origin") or "", page.get("origin") or "")
    rules = sorted({a["rule"] for a in alerts})
    subject = (f"[TorWatch] {SEVERITY_LABELS.get(top, top)} · {len(alerts)} alerta(s): "
               f"{', '.join(rules)[:60]} em {host}")[:200]
    when = datetime.now().strftime("%d/%m/%Y %H:%M")

    # Texto puro (alternativa)
    lines = [f"TorWatch: {len(alerts)} novo(s) alerta(s) da watchlist", "",
             f"Página: {page.get('title') or '(sem título)'}", f"Endereço: {url}"]
    if origin:
        lines.append(f"Origem: {origin}")
    lines.append("")
    for a in alerts:
        lines += [f"[{SEVERITY_LABELS.get(a['severity'], a['severity']).upper()}] "
                  f"{KIND_LABELS.get(a['kind'], a['kind'])}: {a['rule']}",
                  f"  Encontrado: {a['matched']}", f"  Trecho: {(a.get('context') or '')[:400]}", ""]
    if page_link:
        lines.append(f"Abrir no TorWatch: {page_link}")
    text = "\n".join(lines)

    # HTML (tabelas + CSS inline: funciona em Gmail, Outlook, Apple Mail)
    rows = []
    for a in alerts:
        color = SEV_COLORS.get(a["severity"], (T["text3"],))[0]
        rows.append(f"""
        <tr><td style="padding:14px 20px;border-top:1px solid {T['border']}">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
            <td style="vertical-align:top">{_pill(a['severity'])}
              <span style="color:{T['text2']};font-size:11px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;margin-left:8px">{html.escape(KIND_LABELS.get(a['kind'], a['kind']))}</span>
              <div style="color:{T['text']};font-family:{MONO};font-size:15px;font-weight:700;margin:8px 0 2px;word-break:break-word">{html.escape(a['rule'])}</div>
              <div style="color:{T['text2']};font-size:13px">Encontrado: <span style="color:{T['warn']};font-family:{MONO}">{html.escape(str(a['matched']))}</span></div>
            </td></tr>
            <tr><td style="padding-top:10px">
              <div style="background:{T['bg']};border:1px solid {T['border']};border-left:3px solid {color};
                          border-radius:2px;padding:10px 12px;color:{T['text2']};font-size:12px;line-height:1.55;
                          font-family:{MONO};word-break:break-word">{_highlight((a.get('context') or '')[:600], str(a['matched']))}</div>
            </td></tr></table>
        </td></tr>""")
    button = (f"""<a href="{html.escape(page_link)}" style="display:inline-block;background:{T['accent']};color:{T['accent_fg']};
                 text-decoration:none;font-weight:600;font-size:14px;padding:10px 18px;border-radius:3px">Abrir no TorWatch</a>"""
              if page_link else "")
    secondary = (f"""<a href="{html.escape(alerts_link)}" style="color:{T['text']};text-decoration:underline;font-size:13px;
                    margin-left:16px">Ver todos os alertas →</a>""" if alerts_link and page_link != alerts_link else "")
    label = f"color:{T['text2']};font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.08em"
    body = f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light"><title>{html.escape(subject)}</title></head>
<body style="margin:0;padding:0;background:{T['bg']}">
<div style="display:none;max-height:0;overflow:hidden;color:{T['bg']}">{html.escape(f"{len(alerts)} alerta(s) em {host}: " + ", ".join(rules))[:150]}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{T['bg']};padding:24px 10px">
<tr><td align="center">
  <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background:{T['surface']};
         border:1px solid {T['border']};border-radius:3px;font-family:{SANS}">
    <tr><td style="padding:14px 20px;border-bottom:1px solid {T['border']}">
      <span style="display:inline-block;width:12px;height:12px;background:{T['accent']};vertical-align:middle"></span>
      <span style="color:{T['text']};font-weight:700;font-size:14px;letter-spacing:.04em;text-transform:uppercase;margin-left:8px;vertical-align:middle">TorWatch</span>
      <span style="color:{T['text3']};font-family:{MONO};font-size:11px;float:right;line-height:20px">{when}</span>
    </td></tr>
    <tr><td style="padding:18px 20px;border-bottom:1px solid {T['border']};border-left:4px solid {sev_color}">
      <div style="{label}">Alerta da watchlist · severidade <span style="color:{sev_color}">{html.escape(SEVERITY_LABELS.get(top, top))}</span></div>
      <div style="color:{T['text']};font-size:20px;font-weight:600;margin-top:6px;word-break:break-word;overflow-wrap:anywhere">
        <span style="font-family:{MONO}">{len(alerts)}</span> novo(s) alerta(s) em <span style="font-family:{MONO};font-size:16px">{html.escape(host)}</span></div>
    </td></tr>
    <tr><td style="padding:16px 20px">
      <div style="{label}">Página coletada</div>
      <div style="color:{T['text']};font-size:15px;font-weight:600;margin:4px 0">{html.escape(page.get('title') or '(sem título)')}</div>
      <div style="color:{T['text2']};font-size:12px;font-family:{MONO};word-break:break-all">{html.escape(url)}</div>
      {f'<div style="margin-top:6px;color:{T["text2"]};font-size:12px">Origem: <b style="color:{T["text"]}">{html.escape(origin)}</b></div>' if origin else ''}
    </td></tr>
    {''.join(rows)}
    <tr><td style="padding:18px 20px;border-top:1px solid {T['border']}">{button}{secondary}</td></tr>
    <tr><td style="padding:14px 20px;border-top:1px solid {T['border']};color:{T['text3']};font-size:11px;line-height:1.5">
      Você recebe este e-mail porque está na lista de destinatários de alertas do TorWatch
      (Administração › Configurações › E-mail). Conteúdo coletado da darknet: não abra links da página
      fora de um ambiente isolado.
    </td></tr>
  </table>
</td></tr></table>
</body></html>"""
    return subject, text, body


# ---------------------------------------------------------------------------
# Envio
# ---------------------------------------------------------------------------
def send(cfg: dict, to: list, subject: str, text: str, html_body: str):
    host = (cfg.get("smtp_host") or "").strip()
    if not host:
        raise MailError("Servidor SMTP não configurado.")
    sender = (cfg.get("smtp_from") or cfg.get("smtp_user") or "").strip()
    if not EMAIL_RE.match(sender):
        raise MailError("Remetente (From) inválido.")
    bad = [t for t in to if not EMAIL_RE.match(t)]
    if not to or bad:
        raise MailError("Destinatário(s) inválido(s): " + (", ".join(bad) or "nenhum informado"))
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr(("TorWatch", sender))
    msg["To"] = ", ".join(to)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1])
    msg["X-Mailer"] = "TorWatch"
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")

    port = int(cfg.get("smtp_port") or 587)
    security = cfg.get("smtp_security") or "starttls"
    ctx = ssl.create_default_context()
    if not cfg.get("smtp_verify_tls", True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=20, context=ctx)
        else:
            server = smtplib.SMTP(host, port, timeout=20)
        with server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ctx)
                server.ehlo()
            if cfg.get("smtp_user"):
                server.login(cfg["smtp_user"], cfg.get("smtp_password") or "")
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise MailError("Autenticação recusada pelo servidor SMTP (usuário/senha).") from None
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise MailError(f"{type(exc).__name__}: {str(exc)[:200]}") from None


def _rate_ok(limit: int) -> bool:
    """Janela de 1 hora compartilhada entre processos (runtime_cache 'smtp_rate')."""
    row = db.query_one(
        """INSERT INTO runtime_cache (key, value, updated_at)
           VALUES ('smtp_rate', jsonb_build_object('start', extract(epoch FROM now()), 'count', 1), now())
           ON CONFLICT (key) DO UPDATE SET updated_at = now(), value =
             CASE WHEN (runtime_cache.value->>'start')::float < extract(epoch FROM now()) - 3600
                  THEN jsonb_build_object('start', extract(epoch FROM now()), 'count', 1)
                  ELSE jsonb_set(runtime_cache.value, '{count}',
                                 to_jsonb((runtime_cache.value->>'count')::int + 1)) END
           RETURNING (value->>'count')::int AS n""")
    return row["n"] <= limit


def notify(alerts: list, page: dict) -> bool:
    """Envia um e-mail com os alertas (acima da severidade mínima) de uma página."""
    cfg = settings.get_all()
    if not cfg.get("smtp_enabled") or not alerts:
        return False
    levels = settings.SEVERITIES
    min_level = levels.index(cfg.get("smtp_min_severity") or "medium")
    selected = [a for a in alerts if levels.index(a["severity"]) >= min_level]
    if not selected:
        return False
    if not _rate_ok(int(cfg.get("smtp_max_per_hour") or 30)):
        log.warning("Limite de e-mails por hora atingido; alerta em %s não enviado por e-mail", page.get("url"))
        return False
    subject, text, body = build(selected, page, cfg)
    to = recipients(cfg.get("smtp_to"))
    started = time.monotonic()
    try:
        send(cfg, to, subject, text, body)
    except MailError as exc:
        log.error("Falha ao enviar e-mail de alerta: %s", exc)
        return False
    db.execute("UPDATE alerts SET email_sent = TRUE WHERE id = ANY(%s)", ([a["id"] for a in selected],))
    log.info("E-mail de alerta enviado para %d destinatário(s) em %.1fs: %s", len(to),
             time.monotonic() - started, subject)
    return True


def sample(cfg: dict):
    """E-mail de teste com alertas fictícios."""
    page = {"id": None, "url": "http://exemplo" + "x" * 46 + ".onion/forum/thread/123",
            "title": "[TESTE] Venda de acessos — fórum de exemplo", "origin": "tor"}
    alerts = [
        {"id": 0, "severity": "critical", "kind": "cidr", "rule": "200.10.20.0/22", "matched": "200.10.21.99",
         "context": "…lista de servidores comprometidos: 200.10.21.99 (painel aberto), 45.1.2.3…"},
        {"id": 0, "severity": "medium", "kind": "keyword", "rule": "minha empresa", "matched": "Minha Empresa",
         "context": "…vendo acesso VPN da Minha Empresa Ltda, credenciais válidas, chama no privado…"},
    ]
    subject, text, body = build(alerts, page, cfg)
    return "[TESTE] " + subject, text, body
