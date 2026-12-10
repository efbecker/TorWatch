"""Acesso ao PostgreSQL (psycopg 3 + pool por processo)."""
import atexit
import os
import threading
from contextlib import contextmanager

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import config

_pool = None
_pool_pid = None
_lock = threading.Lock()


def get_pool() -> ConnectionPool:
    """Cria o pool de forma preguiçosa, uma vez por processo (seguro após fork do Gunicorn)."""
    global _pool, _pool_pid
    if _pool is None or _pool_pid != os.getpid():
        with _lock:
            if _pool is None or _pool_pid != os.getpid():
                _pool = ConnectionPool(
                    config.DATABASE_URL,
                    min_size=1,
                    max_size=int(os.environ.get("TORWATCH_DB_POOL_MAX", "8")),
                    kwargs={"row_factory": dict_row, "application_name": "torwatch",
                            "client_encoding": "UTF8"},
                    open=True,
                )
                _pool_pid = os.getpid()
                atexit.register(close_pool)
    return _pool


def close_pool():
    global _pool
    if _pool is not None and _pool_pid == os.getpid():
        _pool.close(timeout=2)
        _pool = None


@contextmanager
def connection():
    """Conexão transacional: commit ao final, rollback em exceção."""
    with get_pool().connection() as conn:
        yield conn


def query(sql, params=None):
    with connection() as conn:
        return conn.execute(sql, params).fetchall()


def query_one(sql, params=None):
    with connection() as conn:
        return conn.execute(sql, params).fetchone()


def execute(sql, params=None):
    with connection() as conn:
        cur = conn.execute(sql, params)
        return cur.rowcount


def scalar(sql, params=None):
    row = query_one(sql, params)
    if row is None:
        return None
    return next(iter(row.values()))
