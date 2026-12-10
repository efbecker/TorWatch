# TorWatch

Monitoramento de Threat Intelligence na rede Tor (Dark Web Monitoring) para uso interno do datacenter/NOC.
Coleta páginas `.onion` (somente texto), indexa no PostgreSQL e permite buscar por palavras, IPs e blocos CIDR,
com watchlist e alertas automáticos quando um ativo do datacenter for citado.

**Stack monolítica, sem Docker nem microserviços:** Debian 13 · Apache2 (HTTPS + proxy reverso) · PostgreSQL ·
Python 3 (Flask + Gunicorn) · worker crawler em systemd · Tor nativo (`apt install tor`) controlado via `stem`.

---

## Deploy em um comando

Em um Debian 13 (Trixie) ou superior, recém-instalado, como root:

```bash
curl -fsSL https://raw.githubusercontent.com/efbecker/TorWatch/main/deploy.sh \
  | sudo bash -s -- --server-name cti.seudominio.com.br
```

O script instala os pacotes, cria o usuário de sistema `torwatch`, configura PostgreSQL, Tor (ControlPort + cookie),
sudoers, Apache com HTTPS e os serviços systemd, e por fim pede a senha do primeiro administrador
(usuário `admin`). Rodar o mesmo comando de novo **atualiza** a aplicação sem apagar dados.

Opções:

| Opção / variável | Descrição |
|---|---|
| `--server-name NOME` | Nome DNS do painel (padrão: `hostname -f`) |
| `--admin-user USUARIO` | Nome do primeiro administrador (padrão: `admin`) |
| `--cert ARQ --key ARQ` | Certificado e chave da sua CA. Sem isso, um certificado autoassinado é gerado |
| `TORWATCH_ADMIN_PASSWORD` | Senha do primeiro admin sem prompt interativo (ex.: automação) |
| `TORWATCH_REF` | Branch ou tag a instalar (padrão: `main`) |

Exemplo com certificado próprio e senha não interativa:

```bash
curl -fsSL https://raw.githubusercontent.com/efbecker/TorWatch/main/deploy.sh \
  | sudo TORWATCH_ADMIN_PASSWORD='Troque#Esta2026!' bash -s -- \
      --server-name cti.seudominio.com.br \
      --cert /etc/ssl/private/cti.pem --key /etc/ssl/private/cti.key
```

Sem terminal interativo e sem `TORWATCH_ADMIN_PASSWORD`, uma senha temporária é gerada e exibida uma única vez;
a troca é obrigatória no primeiro login.

Instalação a partir de um clone local: `sudo ./install.sh --server-name cti.seudominio.com.br`.

> **OPSEC:** suba a VM em VLAN/DMZ isolada da rede de produção e com saída para a internet por um IP fora do
> bloco principal do datacenter.

---

## Funcionalidades

- **Login seguro:** Argon2id, política de senha forte (12+ caracteres, complexidade), sessões no PostgreSQL com cookie
  `__Host-` `HttpOnly` + `Secure` + `SameSite=Strict`, expiração por inatividade (configurável) e absoluta (12 h),
  proteção CSRF em todos os formulários e chamadas de API, bloqueio por IP e por conta após 5 falhas consecutivas,
  respostas que não revelam se o usuário existe.
- **Perfis:** *Admin* (tudo, inclusive usuários, Tor, configurações e auditoria) e *Analista* (pesquisa, alertas,
  fontes e watchlist).
- **Gestão de usuários** no painel (criar, editar, ativar/desativar, redefinir senha, desbloquear) e via CLI.
- **Auditoria:** logins (sucesso/falha/bloqueio), usuários, ações no Tor, watchlist, fontes, configurações e termos pesquisados.
- **Tor no painel:** estado do systemd, bootstrap (%), versão, porta SOCKS, circuitos ativos, botão
  *Rotacionar Circuito (NEWNYM)* e *Iniciar/Reiniciar/Parar* (sudoers restrito a `systemctl start|restart|stop tor@default`).
- **Crawler recursivo** (`torwatch-crawler.service`): fila no PostgreSQL com `FOR UPDATE SKIP LOCKED`; aceita só
  `text/html`, `text/plain` e `application/xhtml+xml` (checa o `Content-Type` antes de baixar o corpo), limite de
  tamanho (2 MB), só segue endereços `.onion` v3 (redirecionamentos para a clearnet são bloqueados), DNS resolvido pelo
  Tor (`socks5h`), profundidade 0-5 por fonte, opção *mesmo domínio* ou *descobrir novos .onion*, intervalo com jitter,
  timeout, retentativas com backoff e limite de páginas por domínio.
- **Parser:** remove `script`/`style`/etc., extrai título e texto, IPv4/IPv6 **públicos**, e-mails, MD5/SHA1/SHA256,
  CVEs e links `.onion`.
- **Busca:** full-text com `tsvector` + GIN e `websearch_to_tsquery` (`"frase exata"`, `or`, `-excluir`) com destaque;
  IP ou CIDR detectados automaticamente (`ip <<= '200.10.20.0/22'` com índice GiST `inet_ops`); filtros por domínio e data.
- **Snapshot seguro:** texto limpo exibido como texto puro, links `.onion` não clicáveis.
- **Watchlist e alertas:** regras de palavra-chave, domínio, bloco CIDR e ASN com severidade; alertas com contexto,
  URL, data e status (Novo / Em Análise / Resolvido); reprocessamento do acervo; webhook JSON opcional
  (Slack/Teams/SOAR) a partir de uma severidade mínima.

---

## Estrutura

```
/opt/torwatch/app/                    código (este repositório)
├── torwatch/                         pacote Python
│   ├── __init__.py                   app Flask, middleware de sessão/CSRF/headers
│   ├── security.py                   Argon2id, política de senha, sessões, anti força bruta
│   ├── tor_control.py                stem (ControlPort 9051) + systemctl via sudo
│   ├── search.py                     busca full-text e CIDR
│   ├── watchlist.py                  regras, cruzamento e webhook
│   ├── crawler/                      worker, fetcher (SOCKS5), parser, URLs .onion
│   ├── views/                        rotas (auth, dashboard, watchlist, fontes, admin, api)
│   ├── templates/  static/           HTML, CSS e JS puro (sem CDN)
├── schema.sql                        schema PostgreSQL (idempotente)
├── manage.py                         CLI (init-db, create-admin, set-password, unlock...)
├── wsgi.py                           entrada do Gunicorn
├── install.sh                        instalação/atualização no Debian 13
├── deploy.sh                         bootstrap usado pelo curl
└── deploy/
    ├── apache/torwatch.conf          → /etc/apache2/sites-available/torwatch.conf
    ├── systemd/torwatch-web.service  → /etc/systemd/system/
    ├── systemd/torwatch-crawler.service
    ├── tor/torrc.snippet             → anexado a /etc/tor/torrc
    └── sudoers/torwatch              → /etc/sudoers.d/torwatch
/opt/torwatch/venv/                   ambiente virtual Python
/etc/torwatch/torwatch.env            segredos e parâmetros (0640 root:torwatch)
```

O PostgreSQL é acessado por socket Unix com autenticação *peer* (usuário de sistema `torwatch` → role `torwatch`),
então não há senha de banco em disco. O Gunicorn escuta apenas em `127.0.0.1:8000`.

## Operação

```bash
sudo torwatch-manage list-users
sudo torwatch-manage create-admin --username outro.admin
sudo torwatch-manage set-password fulano     # Enter vazio gera senha temporária
sudo torwatch-manage unlock fulano

systemctl status torwatch-web torwatch-crawler tor@default
journalctl -u torwatch-crawler -f
```

Primeiros passos no painel: cadastre em **Watchlist** seus blocos CIDR, domínios e ASN; em **Fontes** cadastre as
URLs `.onion` iniciais (diretórios, blogs de vazamento de ransomware, pastebins) com a profundidade desejada.

## Testes (desenvolvimento)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
createdb -E UTF8 torwatch_test
TORWATCH_DATABASE_URL=postgresql:///torwatch_test .venv/bin/python -m pytest -q tests
```
