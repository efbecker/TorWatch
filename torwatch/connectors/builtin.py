"""Conectores incluídos no TorWatch."""
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import Connector, ConnectorError, Document, Field, register

VIA_TOR = Field("via_tor", "Consultar via Tor", "bool", default=False,
                help="Normalmente desligado: estes serviços são públicos e alguns bloqueiam saídas Tor.")


def parse_date(value):
    if not value:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip().replace("Z", "+00:00")
    for candidate in (s, s.replace(" ", "T"), s[:19], s[:10]):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def first(d, *keys, default=""):
    for k in keys:
        v = d.get(k) if isinstance(d, dict) else None
        if v not in (None, "", [], {}):
            return v
    return default


def dig(obj, path):
    """Acessa 'a.b.0.c' em JSON aninhado."""
    if not path:
        return obj
    for part in path.split("."):
        if isinstance(obj, list):
            try:
                obj = obj[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


def flatten(obj, prefix="", out=None, limit=400):
    """JSON -> linhas 'chave: valor' (para indexar respostas sem esquema fixo)."""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}{k}.", out, limit)
    elif isinstance(obj, list):
        for v in obj[:100]:
            flatten(v, prefix, out, limit)
    elif obj not in (None, ""):
        out.append(f"{prefix.rstrip('.')}: {obj}")
    return out


# ---------------------------------------------------------------------------
@register
class RansomwareLive(Connector):
    kind = "ransomware_live"
    label = "ransomware.live"
    host = "ransomware.live"
    description = ("Vítimas recém-publicadas nos sites de vazamento dos grupos de ransomware "
                   "(agregado de centenas de blogs .onion). Útil para saber se clientes, "
                   "parceiros ou o próprio datacenter foram expostos.")
    signup_url = "https://www.ransomware.live/api"
    pricing = "Gratuito, sem cadastro (API pública v2, sujeita a limite de requisições)."
    default_interval = 60
    fields = (
        Field("countries", "Filtrar países (ISO-2)", help="Ex.: BR, PT. Vazio = todos."),
        Field("search_terms", "Buscar também por termos", "textarea",
              help="Um por linha ou separados por vírgula (nomes de clientes, marcas...). "
                   "Usa /searchvictims para cada termo."),
        Field("import_leak_sites", "Cadastrar os sites .onion dos grupos como fontes do crawler", "bool",
              default=True,
              help="Uma vez por dia lê /v2/groups e adiciona os blogs de vazamento (.onion) online "
                   "como seeds (profundidade 1). O crawler coleta só texto."),
        VIA_TOR,
    )
    BASE = "https://api.ransomware.live/v2"
    GROUPS_EVERY = 24 * 3600

    def _sync_leak_sites(self, s):
        """Cadastra os sites .onion dos grupos (ransomware.live /v2/groups) como fontes."""
        from .. import db
        from ..crawler.urls import normalize_onion_url
        if self.config.get("import_leak_sites", True) in (False, "0", "false", "off"):
            return 0
        if time.time() - float(self.state.get("groups_synced_at", 0) or 0) < self.GROUPS_EVERY:
            return 0
        groups = self.get_json(s, f"{self.BASE}/groups") or []
        if isinstance(groups, dict):
            groups = first(groups, "groups", "data", "results", default=[])
        added = 0
        with db.connection() as conn:
            for g in groups:
                if not isinstance(g, dict):
                    continue
                gname = str(first(g, "name", "group", default="?"))[:100]
                for loc in g.get("locations") or []:
                    if not isinstance(loc, dict):
                        continue
                    if loc.get("available") is False or loc.get("enabled") is False:
                        continue
                    raw = str(first(loc, "slug", "fqdn", default=""))
                    if raw and "://" not in raw:
                        raw = "http://" + raw
                    url = normalize_onion_url(raw)
                    if not url:
                        continue
                    kind = str(loc.get("type") or "site")
                    cur = conn.execute(
                        """INSERT INTO sources (name, url, max_depth, same_domain_only, recrawl_hours, notes)
                           VALUES (%s, %s, 1, TRUE, 24, %s) ON CONFLICT (url) DO NOTHING""",
                        (f"ransomware.live: {gname} ({kind})"[:160], url,
                         "Importado automaticamente do conector ransomware.live (/v2/groups)."))
                    added += cur.rowcount or 0
        self.state["groups_synced_at"] = int(time.time())
        self.state["leak_sites_added"] = int(self.state.get("leak_sites_added", 0)) + added
        return added

    def _doc(self, v):
        name = str(first(v, "victim", "post_title", "name", "title", default="(sem nome)"))
        group = str(first(v, "group", "group_name", "gang", default="desconhecido"))
        country = str(first(v, "country", default=""))
        website = str(first(v, "website", "domain", default=""))
        sector = str(first(v, "sector", "activity", default=""))
        desc = str(first(v, "description", "summary", default=""))
        attack = first(v, "attackdate", "discovered", "published", "date", default="")
        link = str(first(v, "url", "post_url", "permalink", default=""))
        lines = [f"Vítima: {name}", f"Grupo de ransomware: {group}"]
        if website:
            lines.append(f"Site da vítima: {website}")
        if country:
            lines.append(f"País: {country}")
        if sector:
            lines.append(f"Setor: {sector}")
        if attack:
            lines.append(f"Data do ataque/publicação: {attack}")
        if desc:
            lines.append("")
            lines.append(desc)
        for extra in ("infostealer", "press", "updates"):
            if v.get(extra):
                lines.append(f"{extra}: {json.dumps(v[extra], ensure_ascii=False)[:2000]}")
        return Document(key=f"{group}/{name}".lower(), title=f"[{group}] {name}", text="\n".join(lines),
                        url=link, published_at=parse_date(attack))

    def fetch(self):
        s = self.session()
        try:
            self._sync_leak_sites(s)
        except ConnectorError as exc:  # não impede a coleta das vítimas
            self.state["groups_error"] = str(exc)[:300]
        items = self.get_json(s, f"{self.BASE}/recentvictims") or []
        if isinstance(items, dict):
            items = first(items, "victims", "data", "results", default=[])
        for term in self.list_cfg("search_terms")[:20]:
            found = self.get_json(s, f"{self.BASE}/searchvictims/{quote(term)}") or []
            if isinstance(found, dict):
                found = first(found, "victims", "data", "results", default=[])
            items.extend(found)
        countries = {c.upper() for c in self.list_cfg("countries")}
        docs, seen = [], set()
        for v in items:
            if not isinstance(v, dict):
                continue
            if countries and str(v.get("country", "")).upper() not in countries:
                continue
            doc = self._doc(v)
            if doc.key not in seen:
                seen.add(doc.key)
                docs.append(doc)
        return docs


# ---------------------------------------------------------------------------
@register
class AlienVaultOTX(Connector):
    kind = "otx"
    label = "AlienVault OTX (LevelBlue)"
    host = "otx.alienvault.com"
    description = ("Pulses da comunidade Open Threat Exchange: campanhas, IOCs (IPs, domínios, "
                   "hashes, CVEs) e grupos. Os IPs entram no índice e disparam alertas nos seus "
                   "blocos CIDR da watchlist.")
    signup_url = "https://otx.alienvault.com/"
    pricing = "Gratuito: crie uma conta e copie a OTX Key em Settings."
    default_interval = 60
    fields = (
        Field("api_key", "OTX API Key", "secret", required=True),
        Field("days_back", "Dias para trás na 1ª execução", "number", default=7),
        Field("max_pages", "Máximo de páginas por execução (50 pulses cada)", "number", default=5),
        VIA_TOR,
    )
    BASE = "https://otx.alienvault.com/api/v1"

    def fetch(self):
        s = self.session()
        s.headers["X-OTX-API-KEY"] = str(self.cfg("api_key"))
        since = self.state.get("modified_since")
        if not since:
            days = int(self.cfg("days_back", 7) or 7)
            since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
        url = f"{self.BASE}/pulses/subscribed?limit=50&modified_since={quote(since)}"
        docs, newest = [], since
        for _ in range(max(1, int(self.cfg("max_pages", 5) or 5))):
            data = self.get_json(s, url) or {}
            for p in data.get("results", []):
                modified = p.get("modified") or p.get("created") or ""
                if modified > newest:
                    newest = modified[:19]
                indicators = p.get("indicators") or []
                ind_lines = [f"{i.get('type', '')}: {i.get('indicator', '')}" for i in indicators[:2000]]
                lines = [f"Pulse OTX: {p.get('name', '')}", f"Autor: {p.get('author_name', '')}",
                         f"Modificado: {modified}"]
                for label, key in (("Tags", "tags"), ("Países-alvo", "targeted_countries"),
                                   ("Famílias de malware", "malware_families"), ("Setores", "industries"),
                                   ("Referências", "references")):
                    vals = p.get(key) or []
                    vals = [v.get("display_name", v.get("name", "")) if isinstance(v, dict) else str(v) for v in vals]
                    if vals:
                        lines.append(f"{label}: {', '.join(vals)[:3000]}")
                if p.get("adversary"):
                    lines.append(f"Adversário: {p['adversary']}")
                if p.get("description"):
                    lines += ["", p["description"]]
                if ind_lines:
                    lines += ["", f"Indicadores ({len(indicators)}):"] + ind_lines
                docs.append(Document(key=str(p.get("id")), title=f"OTX: {p.get('name', '')}"[:500],
                                     text="\n".join(lines), url=f"https://otx.alienvault.com/pulse/{p.get('id')}",
                                     published_at=parse_date(modified)))
            url = data.get("next")
            if not url:
                break
        self.state["modified_since"] = newest
        return docs


# ---------------------------------------------------------------------------
@register
class HudsonRock(Connector):
    kind = "hudsonrock"
    label = "Hudson Rock (infostealers por domínio)"
    host = "hudsonrock.com"
    description = ("Consulta se computadores infectados por infostealers (RedLine, Lumma, Raccoon...) "
                   "vazaram credenciais de funcionários ou usuários dos seus domínios. Só grava "
                   "quando há comprometimentos.")
    signup_url = "https://www.hudsonrock.com/free-tools"
    pricing = ("Endpoint OSINT gratuito, sem chave (dados resumidos). A API completa (Cavalier) "
               "é comercial.")
    default_interval = 1440
    fields = (
        Field("domains", "Domínios monitorados", "textarea", required=True,
              help="Ex.: meudatacenter.com.br, cliente.com.br"),
        VIA_TOR,
    )
    URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={}"

    def fetch(self):
        s = self.session()
        docs = []
        for domain in self.list_cfg("domains")[:50]:
            data = self.get_json(s, self.URL.format(quote(domain)))
            if not isinstance(data, dict):
                continue
            counts = {k: data.get(k) for k in ("total", "employees", "users", "third_parties", "totalStealers")
                      if isinstance(data.get(k), (int, float))}
            if not any(v > 0 for v in counts.values()):
                continue
            summary = ", ".join(f"{k}={v}" for k, v in counts.items())
            text = "\n".join([f"Domínio: {domain}", f"Comprometimentos por infostealer: {summary}", ""]
                             + flatten({k: v for k, v in data.items() if k not in counts}))
            docs.append(Document(key=f"domain/{domain}", title=f"Infostealers: {domain} ({summary})",
                                 text=text, url="https://www.hudsonrock.com/free-tools"))
        return docs


# ---------------------------------------------------------------------------
@register
class HaveIBeenPwned(Connector):
    kind = "hibp"
    label = "Have I Been Pwned (domínios)"
    host = "haveibeenpwned.com"
    description = ("E-mails dos seus domínios presentes em vazamentos de bases de dados conhecidos. "
                   "Exige domínio verificado no painel do HIBP.")
    signup_url = "https://haveibeenpwned.com/API/Key"
    pricing = "Pago (assinatura mensal, a partir do plano básico). Domínios precisam ser verificados."
    default_interval = 1440
    fields = (
        Field("api_key", "HIBP API Key", "secret", required=True),
        Field("domains", "Domínios verificados", "textarea", required=True),
    )
    URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{}"

    def fetch(self):
        s = self.session()
        s.headers["hibp-api-key"] = str(self.cfg("api_key"))
        docs = []
        for domain in self.list_cfg("domains")[:50]:
            data = self.get_json(s, self.URL.format(quote(domain)))
            if not data:
                continue
            breaches = sorted({b for v in data.values() for b in v})
            lines = [f"Domínio: {domain}", f"Contas expostas: {len(data)}",
                     f"Vazamentos: {', '.join(breaches)}", ""]
            lines += [f"{alias}@{domain}: {', '.join(v)}" for alias, v in sorted(data.items())]
            docs.append(Document(key=f"domain/{domain}", title=f"HIBP: {len(data)} conta(s) de {domain} em vazamentos",
                                 text="\n".join(lines), url="https://haveibeenpwned.com/DomainSearch"))
        return docs


# ---------------------------------------------------------------------------
@register
class GenericJSON(Connector):
    kind = "generic_json"
    label = "API JSON genérica (Flashpoint, Recorded Future, KELA, Cyble...)"
    host = "api-generica"
    description = ("Para plataformas comerciais (ou qualquer API REST que devolva JSON): informe a URL, "
                   "o cabeçalho de autenticação e onde estão os campos de cada item.")
    signup_url = ""
    pricing = "Depende do fornecedor (normalmente contrato corporativo com trial sob demanda)."
    default_interval = 60
    fields = (
        Field("url", "URL do endpoint (GET)", required=True,
              help="Pode usar {since} para a data ISO da última execução."),
        Field("auth_header", "Cabeçalho de autenticação", default="Authorization",
              help="Ex.: Authorization, X-RFToken, X-API-KEY"),
        Field("auth_value", "Valor do cabeçalho", "secret", help="Ex.: Bearer xxxxx"),
        Field("items_path", "Caminho da lista de itens", help="Ex.: data.items (vazio = a resposta é a lista)"),
        Field("id_field", "Campo de ID", default="id"),
        Field("title_field", "Campo de título", default="title"),
        Field("text_fields", "Campos de texto", help="Separados por vírgula. Vazio = indexa o item inteiro."),
        Field("url_field", "Campo de link"),
        Field("date_field", "Campo de data"),
        VIA_TOR,
    )

    def fetch(self):
        s = self.session()
        if self.cfg("auth_value"):
            s.headers[str(self.cfg("auth_header", "Authorization"))] = str(self.cfg("auth_value"))
        since = self.state.get("since") or (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        url = str(self.cfg("url")).replace("{since}", quote(since))
        data = self.get_json(s, url)
        items = dig(data, str(self.cfg("items_path", "")))
        if not isinstance(items, list):
            raise ConnectorError("O caminho da lista de itens não aponta para uma lista.")
        docs = []
        text_fields = [f.strip() for f in str(self.cfg("text_fields", "")).split(",") if f.strip()]
        for it in items[:2000]:
            if not isinstance(it, dict):
                continue
            ident = dig(it, str(self.cfg("id_field", "id")))
            title = dig(it, str(self.cfg("title_field", "title"))) or ident or "(item)"
            if text_fields:
                text = "\n".join(f"{f}: {json.dumps(dig(it, f), ensure_ascii=False) if not isinstance(dig(it, f), str) else dig(it, f)}"
                                 for f in text_fields if dig(it, f) is not None)
            else:
                text = "\n".join(flatten(it))
            key = str(ident) if ident is not None else hashlib.sha256(
                json.dumps(it, sort_keys=True, default=str).encode()).hexdigest()[:32]
            docs.append(Document(key=key, title=str(title)[:500], text=text,
                                 url=str(dig(it, self.cfg("url_field", "")) or "") if self.cfg("url_field") else "",
                                 published_at=parse_date(dig(it, self.cfg("date_field", ""))) if self.cfg("date_field") else None))
        self.state["since"] = datetime.now(timezone.utc).isoformat()
        return docs
