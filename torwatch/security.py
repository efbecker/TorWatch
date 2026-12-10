"""Senhas (Argon2id), política de senha, sessões no PostgreSQL, CSRF e anti força bruta."""
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import db
from .config import config

# Parâmetros alinhados à recomendação OWASP para Argon2id (64 MiB, t=3, p=4)
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)
# Hash "fantasma" usado quando o usuário não existe, para igualar o tempo de resposta
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))

SESSION_COOKIE = "__Host-torwatch_session" if config.COOKIE_SECURE else "torwatch_session"
PRELOGIN_CSRF_COOKIE = "__Host-torwatch_csrf" if config.COOKIE_SECURE else "torwatch_csrf"

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")


# ----------------------------------------------------------------------------
# Senhas
# ----------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def password_problems(password: str, username: str = "") -> list:
    """Retorna a lista de violações da política de senha (vazia = OK)."""
    problems = []
    if len(password) < config.PASSWORD_MIN_LENGTH:
        problems.append(f"mínimo de {config.PASSWORD_MIN_LENGTH} caracteres")
    if len(password) > 256:
        problems.append("máximo de 256 caracteres")
    if not re.search(r"[a-z]", password):
        problems.append("ao menos uma letra minúscula")
    if not re.search(r"[A-Z]", password):
        problems.append("ao menos uma letra maiúscula")
    if not re.search(r"\d", password):
        problems.append("ao menos um número")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("ao menos um símbolo")
    if username and username.lower() in password.lower():
        problems.append("não pode conter o nome de usuário")
    return problems


def generate_password(length: int = 20) -> str:
    """Gera senha aleatória que satisfaz a política."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_=+"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if not password_problems(pwd):
            return pwd


# ----------------------------------------------------------------------------
# Sessões
# ----------------------------------------------------------------------------
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(user_id: int, ip: str, user_agent: str) -> str:
    token = secrets.token_urlsafe(48)
    expires = datetime.now(timezone.utc) + timedelta(hours=config.SESSION_ABSOLUTE_HOURS)
    db.execute(
        """INSERT INTO sessions (token_hash, user_id, csrf_token, ip, user_agent, expires_at)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (_token_hash(token), user_id, secrets.token_hex(32), ip, (user_agent or "")[:400], expires),
    )
    return token


def load_session(token: str, idle_minutes: int):
    """Valida o token e renova last_seen. Retorna dict com sessão+usuário ou None."""
    if not token or len(token) > 128:
        return None
    th = _token_hash(token)
    with db.connection() as conn:
        row = conn.execute(
            """UPDATE sessions s SET last_seen_at = now()
               FROM users u
               WHERE s.token_hash = %s AND u.id = s.user_id
                 AND s.expires_at > now()
                 AND s.last_seen_at > now() - make_interval(mins => %s)
                 AND u.active
               RETURNING s.token_hash, s.csrf_token, s.created_at,
                         u.id, u.username, u.full_name, u.email, u.role,
                         u.must_change_password""",
            (th, idle_minutes),
        ).fetchone()
        if row is None:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (th,))
    return row


def destroy_session(token: str) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token_hash = %s", (_token_hash(token),))


def destroy_user_sessions(user_id: int, except_token: str = None) -> None:
    if except_token:
        db.execute(
            "DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s",
            (user_id, _token_hash(except_token)),
        )
    else:
        db.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))


def purge_expired_sessions() -> None:
    db.execute("DELETE FROM sessions WHERE expires_at < now() OR last_seen_at < now() - interval '1 day'")
    db.execute("DELETE FROM login_attempts WHERE created_at < now() - interval '30 days'")


# ----------------------------------------------------------------------------
# CSRF
# ----------------------------------------------------------------------------
def tokens_equal(a, b) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(str(a), str(b))


def new_csrf_token() -> str:
    return secrets.token_hex(32)


# ----------------------------------------------------------------------------
# Anti força bruta
# ----------------------------------------------------------------------------
def ip_locked(ip: str) -> bool:
    """IP bloqueado se as últimas N tentativas (na janela) falharam consecutivamente."""
    rows = db.query(
        """SELECT success FROM login_attempts
           WHERE ip = %s AND created_at > now() - make_interval(mins => %s)
           ORDER BY created_at DESC LIMIT %s""",
        (ip, config.LOCKOUT_MINUTES, config.LOCKOUT_THRESHOLD),
    )
    return len(rows) >= config.LOCKOUT_THRESHOLD and not any(r["success"] for r in rows)


def record_attempt(ip: str, username: str, success: bool) -> None:
    db.execute(
        "INSERT INTO login_attempts (ip, username, success) VALUES (%s, %s, %s)",
        (ip, (username or "")[:64], success),
    )


def register_failure(user_id: int) -> None:
    db.execute(
        """UPDATE users SET failed_logins = failed_logins + 1,
                  locked_until = CASE WHEN failed_logins + 1 >= %s
                                      THEN now() + make_interval(mins => %s)
                                      ELSE locked_until END
           WHERE id = %s""",
        (config.LOCKOUT_THRESHOLD, config.LOCKOUT_MINUTES, user_id),
    )


def register_success(user_id: int, ip: str) -> None:
    db.execute(
        """UPDATE users SET failed_logins = 0, locked_until = NULL,
                  last_login_at = now(), last_login_ip = %s
           WHERE id = %s""",
        (ip, user_id),
    )
