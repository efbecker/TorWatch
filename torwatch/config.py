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

    # URL pública do painel (links nos e-mails de alerta)
    PUBLIC_URL = os.environ.get("TORWATCH_PUBLIC_URL", "")

    # I2P (i2pd): proxy HTTP local para .i2p e console web (somente leitura de status)
    I2P_PROXY_HOST = os.environ.get("TORWATCH_I2P_PROXY_HOST", "127.0.0.1")
    I2P_PROXY_PORT = int(os.environ.get("TORWATCH_I2P_PROXY_PORT", "4444"))
    I2P_CONSOLE_URL = os.environ.get("TORWATCH_I2P_CONSOLE_URL", "http://127.0.0.1:7070/")
    I2P_SERVICE = os.environ.get("TORWATCH_I2P_SERVICE", "i2pd")

    # Número de proxies reversos confiáveis à frente do Gunicorn (Apache = 1)
    TRUSTED_PROXIES = int(os.environ.get("TORWATCH_TRUSTED_PROXIES", "1"))


config = Config()
