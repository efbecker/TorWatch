"""Configurações dinâmicas guardadas na tabela settings (editáveis no painel)."""
from psycopg.types.json import Jsonb

from . import db

DEFAULTS = {
    "crawler_enabled": True,
    "discover_new_domains": True,
    "crawler_workers": 2,
    "log_retention_days": 7,
    "i2p_enabled": True,
    "smtp_enabled": False,
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_security": "starttls",
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "smtp_to": "",
    "smtp_min_severity": "medium",
    "smtp_max_per_hour": 30,
    "smtp_verify_tls": True,
    "public_url": "",
    "max_depth_global": 3,
    "request_delay_min": 5,
    "request_delay_max": 15,
    "request_timeout": 60,
    "max_page_bytes": 2 * 1024 * 1024,
    "max_pages_per_domain": 500,
    "max_retries": 3,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
    "webhook_enabled": False,
    "webhook_url": "",
    "webhook_min_severity": "high",
    "session_idle_minutes": 30,
}

# Limites aceitos pelo painel (min, max) para valores inteiros
INT_BOUNDS = {
    "max_depth_global": (0, 5),
    "crawler_workers": (1, 8),
    "log_retention_days": (1, 90),
    "smtp_port": (1, 65535),
    "smtp_max_per_hour": (1, 1000),
    "request_delay_min": (0, 600),
    "request_delay_max": (0, 600),
    "request_timeout": (10, 180),
    "max_page_bytes": (64 * 1024, 10 * 1024 * 1024),
    "max_pages_per_domain": (1, 100000),
    "max_retries": (0, 10),
    "session_idle_minutes": (5, 480),
}

SEVERITIES = ["low", "medium", "high", "critical"]


def get_all() -> dict:
    values = dict(DEFAULTS)
    for row in db.query("SELECT key, value FROM settings"):
        values[row["key"]] = row["value"]
    return values


def get(key: str):
    row = db.query_one("SELECT value FROM settings WHERE key = %s", (key,))
    return row["value"] if row else DEFAULTS.get(key)


def set_many(values: dict, user_id=None) -> None:
    with db.connection() as conn:
        for key, value in values.items():
            conn.execute(
                """INSERT INTO settings (key, value, updated_at, updated_by)
                   VALUES (%s, %s, now(), %s)
                   ON CONFLICT (key) DO UPDATE
                   SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by""",
                (key, Jsonb(value), user_id),
            )
