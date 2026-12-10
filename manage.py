#!/usr/bin/env python3
"""CLI administrativa do TorWatch.

Uso:
  manage.py init-db                       aplica schema.sql (idempotente)
  manage.py create-admin [--username U]   cria administrador (senha interativa ou TORWATCH_ADMIN_PASSWORD)
  manage.py set-password USERNAME         redefine a senha de um usuário
  manage.py unlock USERNAME               remove bloqueio por tentativas falhas
  manage.py list-users                    lista usuários
  manage.py purge-sessions                remove sessões expiradas
"""
import argparse
import getpass
import os
import sys
from pathlib import Path

from torwatch import audit, db, security

BASE = Path(__file__).resolve().parent


def _read_password(username: str, generate_if_missing: bool = False) -> tuple:
    env = os.environ.get("TORWATCH_ADMIN_PASSWORD")
    if env:
        return env, False
    if not sys.stdin.isatty():
        try:
            tty = open("/dev/tty", "r+")
        except OSError:
            tty = None
        if tty is None:
            if generate_if_missing:
                return security.generate_password(), True
            sys.exit("Sem terminal interativo: defina TORWATCH_ADMIN_PASSWORD.")
        tty.close()
    while True:
        pwd = getpass.getpass(f"Senha para {username}: ")
        if not pwd and generate_if_missing:
            return security.generate_password(), True
        problems = security.password_problems(pwd, username)
        if problems:
            print("Senha fraca: " + ", ".join(problems))
            continue
        if getpass.getpass("Confirme a senha: ") != pwd:
            print("As senhas não conferem.")
            continue
        return pwd, False


def cmd_init_db(_args):
    sql = (BASE / "schema.sql").read_text(encoding="utf-8")
    with db.connection() as conn:
        conn.execute(sql)
    print("Schema aplicado.")


def cmd_create_admin(args):
    username = args.username
    if not security.USERNAME_RE.match(username):
        sys.exit("Nome de usuário inválido.")
    if args.if_no_admin and db.scalar("SELECT count(*) FROM users WHERE role = 'admin'"):
        print("Já existe administrador; nada a fazer.")
        return
    if db.query_one("SELECT 1 FROM users WHERE lower(username) = lower(%s)", (username,)):
        if args.if_missing:
            print(f"Usuário {username} já existe; nada a fazer.")
            return
        sys.exit(f"Usuário {username} já existe (use set-password).")
    password, generated = _read_password(username, generate_if_missing=True)
    problems = security.password_problems(password, username)
    if problems:
        sys.exit("Senha fraca: " + ", ".join(problems))
    db.execute(
        """INSERT INTO users (username, full_name, email, password_hash, role, must_change_password)
           VALUES (%s, %s, %s, %s, 'admin', %s)""",
        (username, args.full_name or "Administrador", args.email or "",
         security.hash_password(password), generated),
    )
    audit.log("user_create", ip=None, username="cli", target=username, role="admin")
    print(f"Administrador '{username}' criado.")
    if generated:
        print("=" * 60)
        print(f"  Senha temporária: {password}")
        print("  (troca obrigatória no primeiro login; anote agora)")
        print("=" * 60)


def cmd_set_password(args):
    user = db.query_one("SELECT id, username FROM users WHERE lower(username) = lower(%s)", (args.username,))
    if not user:
        sys.exit("Usuário não encontrado.")
    password, generated = _read_password(user["username"], generate_if_missing=True)
    db.execute(
        """UPDATE users SET password_hash = %s, must_change_password = %s, failed_logins = 0,
                  locked_until = NULL, password_changed_at = now(), updated_at = now() WHERE id = %s""",
        (security.hash_password(password), generated, user["id"]),
    )
    security.destroy_user_sessions(user["id"])
    audit.log("user_password_reset", ip=None, username="cli", target=user["username"])
    print("Senha redefinida." + (f" Temporária: {password}" if generated else ""))


def cmd_unlock(args):
    n = db.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE lower(username) = lower(%s)",
                   (args.username,))
    db.execute("DELETE FROM login_attempts WHERE lower(username) = lower(%s) AND NOT success", (args.username,))
    print("Desbloqueado." if n else "Usuário não encontrado.")


def cmd_list_users(_args):
    for u in db.query("SELECT username, role, active, last_login_at FROM users ORDER BY username"):
        print(f"{u['username']:<24} {u['role']:<8} {'ativo' if u['active'] else 'inativo':<8} "
              f"{u['last_login_at'] or '-'}")


def cmd_purge_sessions(_args):
    security.purge_expired_sessions()
    print("OK")


def main():
    p = argparse.ArgumentParser(description="TorWatch - CLI administrativa")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db").set_defaults(func=cmd_init_db)
    ca = sub.add_parser("create-admin")
    ca.add_argument("--username", default="admin")
    ca.add_argument("--full-name", default="")
    ca.add_argument("--email", default="")
    ca.add_argument("--if-missing", action="store_true", help="não falha se o usuário já existir")
    ca.add_argument("--if-no-admin", action="store_true", help="só cria se não houver nenhum admin")
    ca.set_defaults(func=cmd_create_admin)
    sp = sub.add_parser("set-password")
    sp.add_argument("username")
    sp.set_defaults(func=cmd_set_password)
    ul = sub.add_parser("unlock")
    ul.add_argument("username")
    ul.set_defaults(func=cmd_unlock)
    sub.add_parser("list-users").set_defaults(func=cmd_list_users)
    sub.add_parser("purge-sessions").set_defaults(func=cmd_purge_sessions)
    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
