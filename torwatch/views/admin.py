"""Administração: usuários, configurações do crawler e auditoria."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from psycopg import errors

from .. import admin_required, audit, client_ip, db, security, settings
from ..config import config

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.before_request
@admin_required
def _guard():
    return None


@bp.route("/usuarios")
def users():
    rows = db.query(
        """SELECT id, username, full_name, email, role, active, must_change_password,
                  last_login_at, last_login_ip, created_at,
                  (locked_until IS NOT NULL AND locked_until > now()) AS locked
           FROM users ORDER BY lower(username)"""
    )
    return render_template("admin/users.html", users=rows, min_len=config.PASSWORD_MIN_LENGTH)


def _user_form():
    role = request.form.get("role", "analyst")
    if role not in ("admin", "analyst"):
        abort(400)
    return {
        "full_name": (request.form.get("full_name") or "").strip()[:160],
        "email": (request.form.get("email") or "").strip()[:254],
        "role": role,
    }


@bp.route("/usuarios/novo", methods=["POST"])
def user_create():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    data = _user_form()
    if not security.USERNAME_RE.match(username):
        flash("Usuário inválido: 3-64 caracteres (letras, números, . _ -).", "error")
        return redirect(url_for("admin.users"))
    problems = security.password_problems(password, username)
    if problems:
        flash("Senha fraca: " + ", ".join(problems) + ".", "error")
        return redirect(url_for("admin.users"))
    try:
        db.execute(
            """INSERT INTO users (username, full_name, email, password_hash, role, must_change_password)
               VALUES (%s, %s, %s, %s, %s, TRUE)""",
            (username, data["full_name"], data["email"], security.hash_password(password), data["role"]),
        )
    except errors.UniqueViolation:
        flash("Já existe um usuário com esse nome.", "error")
        return redirect(url_for("admin.users"))
    audit.log("user_create", user=g.user, ip=client_ip(), target=username, role=data["role"])
    flash(f"Usuário {username} criado. Ele deverá trocar a senha no primeiro acesso.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/usuarios/<int:user_id>/editar", methods=["POST"])
def user_update(user_id):
    data = _user_form()
    active = request.form.get("active") == "1"
    if user_id == g.user["id"] and (not active or data["role"] != "admin"):
        flash("Você não pode desativar nem rebaixar a própria conta.", "error")
        return redirect(url_for("admin.users"))
    if not active or data["role"] != "admin":
        remaining = db.scalar(
            "SELECT count(*) FROM users WHERE role = 'admin' AND active AND id <> %s", (user_id,))
        target = db.query_one("SELECT role FROM users WHERE id = %s", (user_id,))
        if target and target["role"] == "admin" and remaining == 0:
            flash("É necessário manter ao menos um administrador ativo.", "error")
            return redirect(url_for("admin.users"))
    row = db.query_one(
        """UPDATE users SET full_name = %s, email = %s, role = %s, active = %s, updated_at = now()
           WHERE id = %s RETURNING username""",
        (data["full_name"], data["email"], data["role"], active, user_id),
    )
    if not row:
        abort(404)
    if not active:
        security.destroy_user_sessions(user_id)
    audit.log("user_update", user=g.user, ip=client_ip(), target=row["username"],
              role=data["role"], active=active)
    flash(f"Usuário {row['username']} atualizado.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/usuarios/<int:user_id>/senha", methods=["POST"])
def user_reset_password(user_id):
    target = db.query_one("SELECT username FROM users WHERE id = %s", (user_id,))
    if not target:
        abort(404)
    password = request.form.get("password") or ""
    generated = False
    if not password:
        password = security.generate_password()
        generated = True
    problems = security.password_problems(password, target["username"])
    if problems:
        flash("Senha fraca: " + ", ".join(problems) + ".", "error")
        return redirect(url_for("admin.users"))
    db.execute(
        """UPDATE users SET password_hash = %s, must_change_password = TRUE, failed_logins = 0,
                  locked_until = NULL, password_changed_at = now(), updated_at = now()
           WHERE id = %s""",
        (security.hash_password(password), user_id),
    )
    security.destroy_user_sessions(user_id)
    audit.log("user_password_reset", user=g.user, ip=client_ip(), target=target["username"])
    if generated:
        flash(f"Senha temporária de {target['username']}: {password} (exibida apenas uma vez; "
              "troca obrigatória no próximo login).", "warning")
    else:
        flash(f"Senha de {target['username']} redefinida (troca obrigatória no próximo login).", "success")
    return redirect(url_for("admin.users"))


@bp.route("/usuarios/<int:user_id>/desbloquear", methods=["POST"])
def user_unlock(user_id):
    row = db.query_one(
        "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = %s RETURNING username",
        (user_id,))
    if not row:
        abort(404)
    audit.log("user_unlock", user=g.user, ip=client_ip(), target=row["username"])
    flash(f"Conta {row['username']} desbloqueada.", "success")
    return redirect(url_for("admin.users"))


def _render_settings(cfg, status=200):
    from ..config import config as appcfg
    return render_template("admin/settings.html", cfg=cfg, severities=settings.SEVERITIES,
                           secret_mask=SECRET_MASK, default_public_url=appcfg.PUBLIC_URL), status


def _send_test_email():
    from .. import mailer
    cfg = settings.get_all()
    to = mailer.recipients(cfg.get("smtp_to"))
    try:
        subject, text, body = mailer.sample(cfg)
        mailer.send(cfg, to, subject, text, body)
    except mailer.MailError as exc:
        audit.log("smtp_test", user=g.user, ip=client_ip(), ok=False, error=str(exc))
        flash(f"Configurações salvas, mas o e-mail de teste falhou: {exc}", "error")
        return False
    audit.log("smtp_test", user=g.user, ip=client_ip(), ok=True, recipients=len(to))
    flash(f"Configurações salvas e e-mail de teste enviado para {', '.join(to)}. "
          "Confira a caixa de entrada (e o spam).", "success")
    return True


@bp.route("/configuracoes", methods=["GET", "POST"])
def config_view():
    if request.method == "GET":
        return _render_settings(settings.get_all())
    from .. import mailer
    f = request.form
    new, errors = {}, []
    for key, (lo, hi) in settings.INT_BOUNDS.items():
        try:
            new[key] = min(hi, max(lo, int(f.get(key, ""))))
        except ValueError:
            errors.append(f"Valor inválido para {key}.")
            new[key] = f.get(key, "")
    if not errors and new["request_delay_max"] < new["request_delay_min"]:
        new["request_delay_max"] = new["request_delay_min"]
    for key in ("crawler_enabled", "discover_new_domains", "i2p_enabled", "webhook_enabled",
                "smtp_enabled", "smtp_verify_tls"):
        new[key] = f.get(key) == "1"
    url = (f.get("webhook_url") or "").strip()[:500]
    if url and not url.startswith(("https://", "http://")):
        errors.append("URL do webhook deve começar com https://")
    new["webhook_url"] = url
    sev = f.get("webhook_min_severity", "high")
    new["webhook_min_severity"] = sev if sev in settings.SEVERITIES else "high"
    ua = (f.get("user_agent") or "").strip()[:300]
    if ua:
        new["user_agent"] = ua
    # E-mail (SMTP)
    for key, size in (("smtp_host", 255), ("smtp_user", 255), ("smtp_from", 255),
                      ("smtp_to", 2000), ("public_url", 300)):
        new[key] = (f.get(key) or "").strip()[:size]
    sec = f.get("smtp_security", "starttls")
    new["smtp_security"] = sec if sec in ("starttls", "ssl", "none") else "starttls"
    sev = f.get("smtp_min_severity", "medium")
    new["smtp_min_severity"] = sev if sev in settings.SEVERITIES else "medium"
    pwd = f.get("smtp_password") or ""
    if pwd and pwd != SECRET_MASK:
        new["smtp_password"] = pwd[:500]
    elif f.get("smtp_password_clear") == "1":
        new["smtp_password"] = ""
    if new["public_url"] and not new["public_url"].startswith(("https://", "http://")):
        errors.append("URL pública deve começar com https://")
    bad = [r for r in mailer.recipients(new["smtp_to"]) if not mailer.EMAIL_RE.match(r)]
    if bad:
        errors.append("Destinatário(s) inválido(s): " + ", ".join(bad[:5]))
    if new["smtp_from"] and not mailer.EMAIL_RE.match(new["smtp_from"]):
        errors.append("Remetente (From) inválido.")
    testing = f.get("action") == "test_email"
    if (new["smtp_enabled"] or testing) and (not new["smtp_host"] or not mailer.recipients(new["smtp_to"])):
        errors.append("Para enviar e-mails, informe o servidor SMTP e ao menos um destinatário.")
    if errors:
        # Não perde o que foi digitado: mostra a página de novo com os valores enviados
        for e in errors:
            flash(e, "error")
        cfg = settings.get_all()
        cfg.update({k: v for k, v in new.items() if k != "smtp_password"})
        if "smtp_password" in new:
            cfg["smtp_password"] = new["smtp_password"]
        return _render_settings(cfg, 400)
    settings.set_many(new, g.user["id"])
    logged = {k: v for k, v in new.items() if k not in ("webhook_url", "smtp_password")}
    logged["webhook_url_set"] = bool(url)
    logged["smtp_password_changed"] = "smtp_password" in new
    audit.log("settings_update", user=g.user, ip=client_ip(), **logged)
    if testing:
        _send_test_email()
        return redirect(url_for("admin.config_view") + "#email")
    flash("Configurações salvas. O crawler aplica no próximo ciclo.", "success")
    return redirect(url_for("admin.config_view"))


@bp.route("/configuracoes/email-teste", methods=["POST"])
def smtp_test():
    """Compatibilidade: envia o teste com a configuração já salva."""
    _send_test_email()
    return redirect(url_for("admin.config_view") + "#email")


@bp.route("/auditoria")
def audit_view():
    action = (request.args.get("action") or "").strip()[:64]
    username = (request.args.get("user") or "").strip()[:64]
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    per_page = 100
    rows = db.query(
        """SELECT a.*, count(*) OVER () AS total FROM audit_log a
           WHERE (%s = '' OR a.action = %s) AND (%s = '' OR lower(a.username) = lower(%s))
           ORDER BY a.created_at DESC LIMIT %s OFFSET %s""",
        (action, action, username, username, per_page, (page - 1) * per_page),
    )
    actions = [r["action"] for r in db.query("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    total = rows[0]["total"] if rows else 0
    return render_template("admin/audit.html", rows=rows, actions=actions, action=action,
                           username=username, page=page, pages=max(1, -(-total // per_page)),
                           total=total)


# ---------------------------------------------------------------------------
# Conectores de CTI por API
# ---------------------------------------------------------------------------
SECRET_MASK = "••••••••"


def _connector_config(cls, old=None):
    old = old or {}
    cfg = {}
    for f in cls.fields:
        if f.kind == "bool":
            cfg[f.name] = request.form.get(f.name) == "1"
            continue
        raw = (request.form.get(f.name) or "").strip()
        if f.kind == "secret" and (raw == "" or raw == SECRET_MASK):
            cfg[f.name] = old.get(f.name, "")  # mantém a chave atual
            continue
        if f.kind == "number" and raw:
            try:
                raw = int(raw)
            except ValueError:
                raise ValueError(f"{f.label}: número inválido")
        cfg[f.name] = raw[:5000] if isinstance(raw, str) else raw
    return cfg


@bp.route("/conectores")
def connectors_view():
    from .. import connectors as cmod
    rows = db.query(
        """SELECT c.*, (SELECT count(*) FROM pages p WHERE p.connector_id = c.id) AS pages
           FROM connectors c ORDER BY c.created_at""")
    return render_template("admin/connectors.html", rows=rows, catalog=cmod.catalog(),
                           classes={c.kind: c for c in cmod.catalog()}, mask=SECRET_MASK)


@bp.route("/conectores/novo", methods=["POST"])
def connector_create():
    from .. import connectors as cmod
    cls = cmod.get_class(request.form.get("kind", ""))
    if not cls:
        abort(400)
    try:
        cfg = _connector_config(cls)
        interval = max(5, min(10080, int(request.form.get("interval_minutes") or cls.default_interval)))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.connectors_view"))
    missing = [f.label for f in cls.fields if f.required and not cfg.get(f.name)]
    if missing:
        flash("Preencha: " + ", ".join(missing), "error")
        return redirect(url_for("admin.connectors_view"))
    from psycopg.types.json import Jsonb
    name = (request.form.get("name") or cls.label).strip()[:120]
    db.execute(
        """INSERT INTO connectors (kind, name, config, interval_minutes, run_now)
           VALUES (%s, %s, %s, %s, TRUE)""",
        (cls.kind, name, Jsonb(cfg), interval),
    )
    audit.log("connector_create", user=g.user, ip=client_ip(), kind=cls.kind, name=name)
    flash(f"Conector \"{name}\" criado. A primeira coleta roda em até 1 minuto.", "success")
    return redirect(url_for("admin.connectors_view"))


@bp.route("/conectores/<int:cid>/editar", methods=["POST"])
def connector_update(cid):
    from psycopg.types.json import Jsonb
    from .. import connectors as cmod
    row = db.query_one("SELECT * FROM connectors WHERE id = %s", (cid,))
    if not row:
        abort(404)
    cls = cmod.get_class(row["kind"])
    try:
        cfg = _connector_config(cls, row["config"])
        interval = max(5, min(10080, int(request.form.get("interval_minutes") or row["interval_minutes"])))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.connectors_view"))
    enabled = request.form.get("enabled") == "1"
    name = (request.form.get("name") or row["name"]).strip()[:120]
    db.execute(
        """UPDATE connectors SET name = %s, config = %s, interval_minutes = %s, enabled = %s,
                  updated_at = now() WHERE id = %s""",
        (name, Jsonb(cfg), interval, enabled, cid),
    )
    audit.log("connector_update", user=g.user, ip=client_ip(), connector_id=cid, kind=row["kind"],
              enabled=enabled)
    flash(f"Conector \"{name}\" atualizado.", "success")
    return redirect(url_for("admin.connectors_view"))


@bp.route("/conectores/<int:cid>/executar", methods=["POST"])
def connector_run(cid):
    row = db.query_one("UPDATE connectors SET run_now = TRUE WHERE id = %s RETURNING name", (cid,))
    if not row:
        abort(404)
    audit.log("connector_run_now", user=g.user, ip=client_ip(), connector_id=cid)
    flash(f"\"{row['name']}\" vai rodar no próximo ciclo do worker (até 1 minuto).", "success")
    return redirect(url_for("admin.connectors_view"))


@bp.route("/conectores/<int:cid>/excluir", methods=["POST"])
def connector_delete(cid):
    row = db.query_one("DELETE FROM connectors WHERE id = %s RETURNING name, kind", (cid,))
    if not row:
        abort(404)
    audit.log("connector_delete", user=g.user, ip=client_ip(), connector_id=cid, kind=row["kind"])
    flash(f"Conector \"{row['name']}\" removido (os itens já indexados permanecem).", "success")
    return redirect(url_for("admin.connectors_view"))
