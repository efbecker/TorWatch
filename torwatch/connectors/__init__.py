"""Conectores plugáveis de fontes de CTI por API.

Cada conector é uma classe registrada em REGISTRY que declara os campos de
configuração (exibidos em Administração › Conectores) e implementa fetch(),
devolvendo documentos que passam pelo mesmo índice, extração de indicadores,
watchlist e alertas das páginas .onion.

Para adicionar um conector novo: crie um módulo neste pacote com uma subclasse
de Connector decorada com @register.
"""
import logging
import time
from dataclasses import dataclass, field

import requests
from psycopg.types.json import Jsonb

from .. import db, ingest, tor_control
from .. import watchlist as wl
from ..config import config

log = logging.getLogger("torwatch.connectors")

REGISTRY = {}
USER_AGENT = "TorWatch-CTI/1.0 (+threat-intelligence; uso interno)"


@dataclass
class Field:
    name: str
    label: str
    kind: str = "text"          # text | secret | textarea | number | bool | select
    required: bool = False
    help: str = ""
    default: object = ""
    options: tuple = ()


@dataclass
class Document:
    key: str                    # identificador estável do item (vira a URL interna)
    title: str
    text: str
    url: str = ""               # link público do item, se houver
    published_at: object = None
    extra_ips: set = field(default_factory=set)


class ConnectorError(Exception):
    pass


class Connector:
    kind = ""
    label = ""
    description = ""
    signup_url = ""
    pricing = ""
    host = ""                   # origem virtual exibida como "domínio" do item
    default_interval = 60
    fields = ()

    def __init__(self, row):
        self.row = row
        self.config = dict(row.get("config") or {})
        self.state = dict(row.get("state") or {})

    # ---- utilitários ----
    def cfg(self, name, default=None):
        val = self.config.get(name)
        return default if val in (None, "") else val

    def list_cfg(self, name):
        raw = self.cfg(name, "") or ""
        return [x.strip().lower() for x in str(raw).replace(";", ",").replace("\n", ",").split(",") if x.strip()]

    def session(self):
        s = requests.Session()
        s.headers["User-Agent"] = USER_AGENT
        s.headers["Accept"] = "application/json"
        if self.cfg("via_tor") in (True, "1", "true", "on"):
            s.trust_env = False
            proxy = f"socks5h://{config.TOR_SOCKS_HOST}:{config.TOR_SOCKS_PORT}"
            s.proxies = {"http": proxy, "https": proxy}
        return s

    def get_json(self, session, url, **kwargs):
        kwargs.setdefault("timeout", 60)
        try:
            r = session.get(url, **kwargs)
        except requests.RequestException as exc:
            raise ConnectorError(f"Falha de conexão com {url.split('/')[2]}: {type(exc).__name__}") from None
        if r.status_code in (401, 403):
            raise ConnectorError(f"Acesso negado (HTTP {r.status_code}): verifique a API key/permissões.")
        if r.status_code == 429:
            raise ConnectorError("Limite de requisições atingido (HTTP 429); tentará no próximo ciclo.")
        if r.status_code == 404:
            return None
        if not r.ok:
            raise ConnectorError(f"HTTP {r.status_code} em {url.split('?')[0]}")
        try:
            return r.json()
        except ValueError:
            raise ConnectorError("Resposta não é JSON válido.") from None

    def fetch(self):
        """Devolve uma lista de Document. Pode atualizar self.state (checkpoint)."""
        raise NotImplementedError

    def validate(self):
        missing = [f.label for f in self.fields if f.required and not self.cfg(f.name)]
        if missing:
            raise ConnectorError("Configuração incompleta: " + ", ".join(missing))


def register(cls):
    REGISTRY[cls.kind] = cls
    return cls


def catalog():
    _load_all()
    return [REGISTRY[k] for k in sorted(REGISTRY, key=lambda k: REGISTRY[k].label.lower())]


def get_class(kind):
    _load_all()
    return REGISTRY.get(kind)


_loaded = False


def _load_all():
    global _loaded
    if not _loaded:
        from . import builtin  # noqa: F401  (registra os conectores)
        _loaded = True


# ---------------------------------------------------------------------------
# Execução
# ---------------------------------------------------------------------------
def run_connector(row) -> dict:
    cls = get_class(row["kind"])
    if cls is None:
        raise ConnectorError(f"Tipo de conector desconhecido: {row['kind']}")
    conn_obj = cls(row)
    conn_obj.validate()
    if conn_obj.cfg("via_tor") in (True, "1", "true", "on") and not tor_control.socks_open():
        raise ConnectorError("Configurado para usar o Tor, mas o SOCKS está fechado.")
    started = time.monotonic()
    docs = conn_obj.fetch()
    new_alerts, stored = [], 0
    with db.connection() as conn:
        for doc in docs:
            text = doc.text.strip()
            if doc.url:
                text = f"{text}\n\nFonte: {doc.url}"
            pid, _did, alerts = ingest.store_page(
                conn, host=cls.host, url=f"{cls.kind}://{doc.key}"[:2000], title=doc.title,
                text=text, origin=cls.kind, connector_id=row["id"], domain_kind="api",
                content_type="application/json", published_at=doc.published_at,
                ips=None if not doc.extra_ips else (doc.extra_ips | _ips(doc)))
            stored += 1
            if alerts:
                new_alerts.append((alerts, {"id": pid, "url": doc.url or f"{cls.kind}://{doc.key}",
                                            "title": doc.title, "origin": cls.kind}))
        conn.execute(
            """UPDATE connectors SET state = %s, last_run_at = now(), last_ok_at = now(),
                      last_status = 'ok', last_message = %s, items_last_run = %s,
                      items_total = items_total + %s, run_now = FALSE WHERE id = %s""",
            (Jsonb(conn_obj.state), f"{stored} item(ns) em {time.monotonic() - started:.1f}s",
             stored, stored, row["id"]),
        )
    for alerts, page in new_alerts:
        wl.notify(alerts, page)
    return {"items": stored, "alerts": sum(len(a) for a, _p in new_alerts)}


def _ips(doc):
    from ..crawler import parser
    return parser.extract_ips(f"{doc.title}\n{doc.text}")


def run_due(limit: int = 5) -> None:
    """Chamado pelo worker a cada ciclo de manutenção."""
    rows = db.query(
        """SELECT * FROM connectors
           WHERE enabled AND (run_now OR last_run_at IS NULL
                 OR last_run_at < now() - make_interval(mins => interval_minutes))
           ORDER BY run_now DESC, last_run_at NULLS FIRST LIMIT %s""",
        (limit,),
    )
    for row in rows:
        try:
            res = run_connector(row)
            log.info("Conector %s (%s): %d itens, %d alertas", row["name"], row["kind"],
                     res["items"], res["alerts"])
        except ConnectorError as exc:
            _fail(row, str(exc))
        except Exception as exc:  # nunca derruba o worker
            log.exception("Erro no conector %s", row["name"])
            _fail(row, f"Erro inesperado: {type(exc).__name__}: {exc}"[:500])


def _fail(row, message):
    log.warning("Conector %s falhou: %s", row["name"], message)
    db.execute(
        """UPDATE connectors SET last_run_at = now(), last_status = 'error', last_message = %s,
                  items_last_run = 0, run_now = FALSE WHERE id = %s""",
        (message[:500], row["id"]),
    )
