"""Configuração carregada de variáveis de ambiente.

Em produção o systemd injeta /etc/torwatch/torwatch.env (EnvironmentFile).
"""
import os


def _bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    # Conexão via socket Unix com autenticação "peer" (usuário de sistema
    # torwatch -> role torwatch), sem senha em disco.
    DATABASE_URL = os.environ.get("TORWATCH_DATABASE_URL", "postgresql:///torwatch")
    SECRET_KEY = os.environ.get("TORWATCH_SECRET_KEY", "")

    COOKIE_SECURE = _bool("TORWATCH_COOKIE_SECURE", True)
    SESSION_ABSOLUTE_HOURS = int(os.environ.get("TORWATCH_SESSION_ABSOLUTE_HOURS", "12"))

    LOCKOUT_THRESHOLD = int(os.environ.get("TORWATCH_LOCKOUT_THRESHOLD", "5"))
    LOCKOUT_MINUTES = int(os.environ.get("TORWATCH_LOCKOUT_MINUTES", "15"))

    PASSWORD_MIN_LENGTH = int(os.environ.get("TORWATCH_PASSWORD_MIN_LENGTH", "12"))

    TOR_SOCKS_HOST = os.environ.get("TORWATCH_TOR_SOCKS_HOST", "127.0.0.1")
    TOR_SOCKS_PORT = int(os.environ.get("TORWATCH_TOR_SOCKS_PORT", "9050"))
    TOR_CONTROL_HOST = os.environ.get("TORWATCH_TOR_CONTROL_HOST", "127.0.0.1")
    TOR_CONTROL_PORT = int(os.environ.get("TORWATCH_TOR_CONTROL_PORT", "9051"))
    TOR_SERVICE = os.environ.get("TORWATCH_TOR_SERVICE", "tor@default")

    # Número de proxies reversos confiáveis à frente do Gunicorn (Apache = 1)
    TRUSTED_PROXIES = int(os.environ.get("TORWATCH_TRUSTED_PROXIES", "1"))


config = Config()
