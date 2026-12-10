"""Login, logout e troca de senha."""
from flask import (Blueprint, abort, flash, g, make_response, redirect, render_template,
                   request, url_for)

from .. import _check_origin, audit, client_ip, db, security
from ..config import config

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Usuário ou senha inválidos, ou acesso temporariamente bloqueado."


def _set_cookie(resp, name, value, max_age=None):
    resp.set_cookie(name, value, max_age=max_age, path="/", secure=config.COOKIE_SECURE,
                    httponly=True, samesite="Strict")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None and request.method == "GET":
        return redirect(url_for("main.dashboard"))

    if request.method == "GET":
        token = security.new_csrf_token()
        resp = make_response(render_template("login.html", login_csrf=token))
        _set_cookie(resp, security.PRELOGIN_CSRF_COOKIE, token, max_age=1800)
        return resp

    # POST: CSRF "double submit" (ainda não há sessão) + checagem de origem
    _check_origin()
    if not security.tokens_equal(request.form.get("csrf_token"),
                                 request.cookies.get(security.PRELOGIN_CSRF_COOKIE)):
        abort(400, description="Token CSRF inválido. Recarregue a página.")

    ip = client_ip()
    username = (request.form.get("username") or "").strip()[:64]
    password = request.form.get("password") or ""

    def fail():
        flash(GENERIC_ERROR, "error")
        return redirect(url_for("auth.login"))

    if security.ip_locked(ip):
        security.verify_password(None, password)  # tempo constante
        audit.log("login_blocked_ip", ip=ip, username=username)
        return fail()

    user = db.query_one(
        """SELECT id, username, password_hash, active,
                  (locked_until IS NOT NULL AND locked_until > now()) AS locked
           FROM users WHERE lower(username) = lower(%s)""",
        (username,),
    )
    ok = security.verify_password(user["password_hash"] if user else None, password)

    if not user or not ok or not user["active"] or user["locked"]:
        security.record_attempt(ip, username, False)
        if user and not user["locked"] and not ok:
            security.register_failure(user["id"])
        reason = ("usuário inexistente" if not user else "conta bloqueada" if user["locked"]
                  else "conta desativada" if not user["active"] else "senha incorreta")
        audit.log("login_failed", user=user if user else None, ip=ip,
                  username=username, reason=reason)
        return fail()

    security.record_attempt(ip, username, True)
    security.register_success(user["id"], ip)
    if security.needs_rehash(user["password_hash"]):
        db.execute("UPDATE users SET password_hash = %s WHERE id = %s",
                   (security.hash_password(password), user["id"]))
    # Nova sessão a cada login (evita session fixation)
    if g.session_token:
        security.destroy_session(g.session_token)
    token = security.create_session(user["id"], ip, request.headers.get("User-Agent", ""))
    audit.log("login_success", user=user, ip=ip)
    security.purge_expired_sessions()

    resp = make_response(redirect(url_for("main.dashboard")))
    _set_cookie(resp, security.SESSION_COOKIE, token)  # cookie de sessão (sem max_age)
    resp.delete_cookie(security.PRELOGIN_CSRF_COOKIE, path="/", secure=config.COOKIE_SECURE,
                       samesite="Strict")
    return resp


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit.log("logout", user=g.user, ip=client_ip())
    security.destroy_session(g.session_token)
    resp = make_response(redirect(url_for("auth.login")))
    resp.delete_cookie(security.SESSION_COOKIE, path="/", secure=config.COOKIE_SECURE,
                       samesite="Strict")
    return resp


@bp.route("/conta/senha", methods=["GET", "POST"])
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password") or ""
        new = request.form.get("new_password") or ""
        confirm = request.form.get("confirm_password") or ""
        row = db.query_one("SELECT password_hash FROM users WHERE id = %s", (g.user["id"],))
        if not security.verify_password(row["password_hash"], current):
            flash("Senha atual incorreta.", "error")
        elif new != confirm:
            flash("A confirmação não confere.", "error")
        elif new == current:
            flash("A nova senha deve ser diferente da atual.", "error")
        else:
            problems = security.password_problems(new, g.user["username"])
            if problems:
                flash("Senha fraca: " + ", ".join(problems) + ".", "error")
            else:
                db.execute(
                    """UPDATE users SET password_hash = %s, must_change_password = FALSE,
                              password_changed_at = now(), updated_at = now() WHERE id = %s""",
                    (security.hash_password(new), g.user["id"]),
                )
                security.destroy_user_sessions(g.user["id"], except_token=g.session_token)
                audit.log("password_changed", user=g.user, ip=client_ip())
                flash("Senha alterada com sucesso.", "success")
                return redirect(url_for("main.dashboard"))
    return render_template("change_password.html", min_len=config.PASSWORD_MIN_LENGTH)
