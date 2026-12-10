"""Trilha de auditoria."""
from psycopg.types.json import Jsonb

from . import db


def log(action: str, user=None, ip=None, **details) -> None:
    db.execute(
        """INSERT INTO audit_log (user_id, username, ip, action, details)
           VALUES (%s, %s, %s, %s, %s)""",
        (
            user["id"] if user else None,
            user["username"] if user else details.pop("username", ""),
            ip,
            action,
            Jsonb(details),
        ),
    )
