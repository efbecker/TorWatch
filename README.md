# TorWatch

Monitoramento de Threat Intelligence na rede Tor (Dark Web Monitoring) para uso interno do datacenter/NOC.
Coleta páginas `.onion` (somente texto), indexa no PostgreSQL e permite buscar por palavras, IPs e blocos CIDR,
com watchlist e alertas automáticos quando um ativo do datacenter for citado.

**Stack monolítica, sem Docker nem microserviços:** Debian 13 · Apache2 (HTTPS + proxy reverso) · PostgreSQL ·
Python 3 (Flask + Gunicorn) · worker crawler em systemd · Tor nativo (`apt install tor`) controlado via `stem`.

---

## Deploy em um comando

Em um Debian 13 (Trixie) ou superior, como root:

```bash
curl -fsSL https://raw.githubusercontent.com/efbecker/TorWatch/main/deploy.sh | sudo bash
```

O padrão já é o cenário de produção: **`cti.eduardobecker.com.br` atrás de NAT + Cloudflare**, com a Origin Rule
do Cloudflare reescrevendo a porta para **8015**. O Apache escuta HTTPS na 8015 e o IP real de quem acessa vem
do cabeçalho `CF-Connecting-IP` (mod_remoteip, aceito só das faixas do Cloudflare). Assim o bloqueio por força
bruta, a auditoria e os logs registram o IP do visitante, não o do Cloudflare.

O script instala os pacotes, cria o usuário de sistema `torwatch`, configura PostgreSQL, Tor (ControlPort + cookie),
sudoers, Apache e os serviços systemd, e por fim pede a senha do primeiro administrador (usuário `admin`).
Rodar o mesmo comando de novo **atualiza** a aplicação sem apagar dados.

**No roteador/NAT:** encaminhe a porta TCP **8015** externa para a 8015 do servidor.
A porta **80** do servidor também serve o TorWatch em HTTP (útil se o NAT apontar para a 80 ou se o Cloudflare
estiver em modo *Flexible*), e o site padrão do Debian é desativado. No fim da instalação um autoteste confere
se o TorWatch responde no Gunicorn, na 8015 e na 80.
**No Cloudflare:** DNS `cti` com proxy ligado (nuvem laranja), Origin Rule `cti.eduardobecker.com.br → porta 8015`,
e SSL/TLS em **Full** (com o certificado autoassinado gerado) ou **Full (strict)** usando um *Origin Certificate*
do Cloudflare passado com `--cert/--key`.

Opções (passe com `sudo bash -s -- <opções>`):

| Opção / variável | Descrição |
|---|---|
| `--server-name NOME` | Nome DNS do painel (padrão: `cti.eduardobecker.com.br`) |
| `--port N` | Porta em que o Apache escuta (padrão: `8015`). Com `443` também cria o redirect 80→443 |
| `--no-tls` | Origem em HTTP puro, para Cloudflare SSL/TLS em modo *Flexible* (não recomendado) |
| `--no-cloudflare` | Não confia em `CF-Connecting-IP` (servidor exposto direto, sem Cloudflare) |
| `--admin-user USUARIO` | Nome do primeiro administrador (padrão: `admin`) |
| `--cert ARQ --key ARQ` | Certificado e chave (ex.: Origin Certificate do Cloudflare). Sem isso, gera um autoassinado |
| `TORWATCH_ADMIN_PASSWORD` | Senha do primeiro admin sem prompt interativo (ex.: automação) |
| `TORWATCH_REF` | Branch ou tag a instalar (padrão: `main`) |

Exemplo com Origin Certificate do Cloudflare (modo Full strict):

```bash
curl -fsSL https://raw.githubusercontent.com/efbecker/TorWatch/main/deploy.sh \
  | sudo bash -s -- --cert /etc/ssl/cloudflare/cti.pem --key /etc/ssl/cloudflare/cti.key
```

Sem terminal interativo e sem `TORWATCH_ADMIN_PASSWORD`, uma senha temporária é gerada e exibida uma única vez;
a troca é obrigatória no primeiro login.

Instalação a partir de um clone local: `sudo ./install.sh` (mesmas opções).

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
  timeout, retentativas com backoff e limite de páginas por domínio. Com a **descoberta automática** (Administração ›
  Configurações, ligada por padrão), cada `.onion` novo encontrado nos links tem a página inicial coletada e os links
  dele seguem até a profundidade global. O número de **workers em paralelo** (1-8, padrão 2) também fica em
  Configurações e vale em até 15 s, sem reiniciar o serviço (um mesmo `.onion` nunca recebe requisições simultâneas); o conector ransomware.live também cadastra os blogs `.onion` dos grupos como fontes.
- **Parser:** remove `script`/`style`/etc., extrai título e texto, IPv4/IPv6 **públicos**, e-mails, MD5/SHA1/SHA256,
  CVEs e links `.onion`.
- **Busca:** full-text com `tsvector` + GIN e `websearch_to_tsquery` (`"frase exata"`, `or`, `-excluir`) com destaque;
  IP ou CIDR detectados automaticamente (`ip <<= '200.10.20.0/22'` com índice GiST `inet_ops`); filtros por domínio e data.
- **Snapshot seguro:** texto limpo exibido como texto puro, links `.onion` não clicáveis.
- **Watchlist e alertas:** regras de palavra-chave, domínio, bloco CIDR e ASN com severidade; alertas com contexto,
  URL, data e status (Novo / Em Análise / Resolvido); reprocessamento do acervo; webhook JSON opcional
  (Slack/Teams/SOAR) a partir de uma severidade mínima.

---

## Alertas por e-mail (SMTP)

Em **Administração › Configurações › E-mail de alertas** informe o servidor SMTP (STARTTLS/587, SSL/465 ou relay
interno sem criptografia), usuário e senha (a senha nunca é reexibida), remetente, destinatários, severidade mínima e
limite de e-mails por hora. O botão **Enviar e-mail de teste** manda um exemplo. Cada página com alerta gera um e-mail
em HTML (com versão em texto) mostrando a severidade, a regra, o valor encontrado, o trecho com destaque e o botão
**Abrir no TorWatch** (usa `TORWATCH_PUBLIC_URL`, gravada pelo `install.sh`, ou a URL pública definida no painel).

## Rede I2P (.i2p)

O `install.sh` instala o **i2pd** (desative com `--no-i2p`), com proxy HTTP em `127.0.0.1:4444` e console em
`127.0.0.1:7070`, ambos só no loopback. O crawler envia os endereços `.i2p` (nomes do address book e `.b32.i2p`) pelo
proxy do i2pd e os `.onion` pelo Tor, sem nunca seguir redirecionamentos de uma rede para outra. Os `.i2p` encontrados
em links ou no texto entram na descoberta automática como os `.onion`. O dashboard tem um card **Rede I2P** (estado,
túneis, roteadores, tráfego e botões Iniciar/Reiniciar/Parar), e Domínios e Pesquisa têm filtro por rede. Em **Fontes**
há um botão que cadastra diretórios públicos do I2P (reg.i2p, notbob.i2p, identiguy.i2p) como seeds. Depois de
iniciado, o I2P leva de 3 a 10 minutos para montar os túneis; até lá os itens `.i2p` esperam na fila. A coleta I2P
pode ser desligada em Administração › Configurações.

## Logs

Menu **Logs** (administradores):

- **Eventos do TorWatch:** coletas, falhas, novos `.onion` descobertos, Tor (NEWNYM, IP de saída, start/stop),
  conectores, alertas da watchlist e erros do painel. A lista é atualizada ao vivo, tem filtros por origem, nível,
  processo e texto, pausa (também pausa sozinha quando você rola a página), resumo de erros e avisos da última hora
  e uma lista das falhas mais comuns. Os eventos ficam no PostgreSQL (`event_log`) por 7 dias (ajustável em Configurações).
- **Logs do sistema:** journal do Tor, do crawler, do serviço web e do PostgreSQL, além dos logs de erro e de acesso do
  Apache (somente leitura; o serviço web roda com os grupos `adm` e `systemd-journal`).

## Conectores de CTI (APIs)

Em **Administração › Conectores de CTI** é possível cadastrar fontes externas. Os itens
coletados entram no mesmo índice de busca (com selo de origem) e passam pela watchlist e pelos alertas/webhooks.
O crawler executa os conectores conforme o intervalo configurado, e também há o botão "Executar agora".

| Conector | Conta | Observação |
|---|---|---|
| ransomware.live | não precisa | vítimas recentes de ransomware; filtros por país e termos |
| Hudson Rock (OSINT) | não precisa | infostealers por domínio |
| AlienVault OTX | gratuita | chave em otx.alienvault.com › Settings › OTX Key |
| Have I Been Pwned | paga | chave em haveibeenpwned.com/API/Key; o domínio precisa ser verificado |
| API JSON genérica | depende | para Flashpoint, Recorded Future, KELA, Cyble etc. (contrato comercial) |

As chaves ficam no banco e nunca são reexibidas na interface.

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
    ├── apache/torwatch-common.conf   → /etc/apache2/ (headers, estáticos, proxy; o site é gerado)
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
