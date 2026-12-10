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


@bp.route("/configuracoes", methods=["GET", "POST"])
def config_view():
    if request.method == "POST":
        new = {}
        for key, (lo, hi) in settings.INT_BOUNDS.items():
            try:
                new[key] = min(hi, max(lo, int(request.form.get(key, ""))))
            except ValueError:
                flash(f"Valor inválido para {key}.", "error")
                return redirect(url_for("admin.config_view"))
        if new["request_delay_max"] < new["request_delay_min"]:
            new["request_delay_max"] = new["request_delay_min"]
        new["crawler_enabled"] = request.form.get("crawler_enabled") == "1"
        new["webhook_enabled"] = request.form.get("webhook_enabled") == "1"
        url = (request.form.get("webhook_url") or "").strip()[:500]
        if url and not url.startswith(("https://", "http://")):
            flash("URL do webhook deve começar com https://", "error")
            return redirect(url_for("admin.config_view"))
        new["webhook_url"] = url
        sev = request.form.get("webhook_min_severity", "high")
        new["webhook_min_severity"] = sev if sev in settings.SEVERITIES else "high"
        ua = (request.form.get("user_agent") or "").strip()[:300]
        if ua:
            new["user_agent"] = ua
        settings.set_many(new, g.user["id"])
        logged = {k: v for k, v in new.items() if k != "webhook_url"}
        logged["webhook_url_set"] = bool(url)
        audit.log("settings_update", user=g.user, ip=client_ip(), **logged)
        flash("Configurações salvas. O crawler aplica no próximo ciclo.", "success")
        return redirect(url_for("admin.config_view"))
    return render_template("admin/settings.html", cfg=settings.get_all(),
                           severities=settings.SEVERITIES)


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
