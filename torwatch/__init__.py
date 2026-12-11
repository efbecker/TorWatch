"""TorWatch - Monitoramento de Threat Intelligence na rede Tor."""
import logging
import os
import secrets
import socket
from functools import wraps
from urllib.parse import urlparse

from flask import Flask, abort, flash, g, jsonify, redirect, request, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from . import security, settings
from .config import config

__version__ = "1.0.0"

# Rotas acessíveis sem sessão
PUBLIC_ENDPOINTS = {"auth.login", "static", "health"}
# Rotas liberadas quando o usuário precisa trocar a senha
PASSWORD_CHANGE_ENDPOINTS = {"auth.change_password", "auth.logout", "static"}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def client_ip() -> str:
    return request.remote_addr or "0.0.0.0"


def create_app(testing: bool = False) -> Flask:
    app = Flask(__name__)
    if not config.SECRET_KEY and not testing:
        raise RuntimeError("TORWATCH_SECRET_KEY não definido (veja /etc/torwatch/torwatch.env)")
    app.config.update(
        SECRET_KEY=config.SECRET_KEY or secrets.token_hex(32),
        TESTING=testing,
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,
        # Não usamos a sessão assinada do Flask (sessões ficam no PostgreSQL),
        # mas endurecemos o cookie caso algum componente a utilize.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=config.COOKIE_SECURE,
        SESSION_COOKIE_SAMESITE="Strict",
        TEMPLATES_AUTO_RELOAD=False,
    )
    if config.TRUSTED_PROXIES:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=config.TRUSTED_PROXIES,
                                x_proto=config.TRUSTED_PROXIES, x_host=config.TRUSTED_PROXIES)

    @app.before_request
    def load_user_and_check_csrf():
        g.user = None
        g.session_token = request.cookies.get(security.SESSION_COOKIE)
        g.csp_nonce = secrets.token_urlsafe(16)
        if g.session_token and request.endpoint != "static":
            idle = int(settings.get("session_idle_minutes") or 30)
            g.user = security.load_session(g.session_token, idle)

        if request.endpoint in PUBLIC_ENDPOINTS:
            return None
        if g.user is None:
            if request.path.startswith("/api/"):
                return jsonify(error="não autenticado"), 401
            return redirect(url_for("auth.login"))

        if g.user["must_change_password"] and request.endpoint not in PASSWORD_CHANGE_ENDPOINTS:
            flash("Defina uma nova senha antes de continuar.", "warning")
            return redirect(url_for("auth.change_password"))

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            _check_origin()
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
            if not security.tokens_equal(sent, g.user["csrf_token"]):
                abort(400, description="Token CSRF inválido")
        return None

    @app.after_request
    def security_headers(resp):
        # Defesa em profundidade: o Apache também aplica estes cabeçalhos.
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        resp.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        if config.COOKIE_SECURE:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    import hashlib
    _static_versions = {}

    def static_url(filename):
        """URL de arquivo estático com ?v=<hash do conteúdo> (cache busting no Cloudflare/navegador)."""
        ver = _static_versions.get(filename)
        if ver is None:
            try:
                with open(f"{app.static_folder}/{filename}", "rb") as fh:
                    ver = hashlib.sha256(fh.read()).hexdigest()[:12]
            except OSError:
                ver = __version__
            _static_versions[filename] = ver
        return url_for("static", filename=filename, v=ver)

    @app.context_processor
    def inject_globals():
        return {
            "static_url": static_url,
            "current_user": g.get("user"),
            "csrf_token": (g.user["csrf_token"] if g.get("user") else ""),
            "app_version": __version__,
        }

    @app.route("/healthz")
    def health():
        return {"status": "ok"}

    from .views import register_blueprints
    from .filters import register_filters
    from . import eventlog
    register_blueprints(app)
    register_filters(app)
    eventlog.install(f"web ({socket.gethostname()}:{os.getpid()})")

    @app.errorhandler(500)
    def server_error(err):
        logging.getLogger("torwatch.web").error(
            "Erro interno em %s %s", request.method, request.path,
            exc_info=getattr(err, "original_exception", None) or err)
        return "Erro interno. O detalhe foi registrado em Logs.", 500

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def http_error(err):
        from flask import render_template
        if request.path.startswith("/api/"):
            return jsonify(error=err.description), err.code
        return render_template("error.html", error=err), err.code

    return app


def _check_origin():
    """Rejeita POST cross-origin quando o navegador informa Origin/Referer."""
    origin = request.headers.get("Origin") or request.headers.get("Referer")
    if not origin:
        return
    parsed = urlparse(origin)
    if parsed.netloc and parsed.netloc != request.host:
        abort(403, description="Origem não permitida")
