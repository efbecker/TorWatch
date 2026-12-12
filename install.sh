#!/usr/bin/env bash
# =============================================================================
# TorWatch - instalação/atualização automatizada para Debian 13 (Trixie)+
#
# Uso (a partir do diretório do repositório):
#   sudo ./install.sh [--server-name cti.eduardobecker.com.br] [--port 8015]
#                     [--admin-user admin] [--no-tls] [--no-cloudflare] [--no-i2p]
#                     [--cert /caminho/fullchain.pem --key /caminho/privkey.pem]
#
# Padrão: atrás de NAT + Cloudflare (Origin Rule reescrevendo a porta para
# 8015), Apache escutando HTTPS na 8015 e IP real via CF-Connecting-IP.
#   --port 443      instalação "normal" exposta direto (com redirect 80->443)
#   --no-tls        origem em HTTP puro (Cloudflare SSL/TLS em modo Flexible)
#   --no-cloudflare não confia em cabeçalhos do Cloudflare para o IP real
#   --no-i2p        não instala o i2pd (coleta da rede I2P/.i2p)
#
# Idempotente: rodar novamente atualiza código, dependências e schema, sem
# apagar dados nem recriar o administrador.
# Variáveis opcionais: TORWATCH_ADMIN_PASSWORD (senha do 1º admin, sem prompt)
# =============================================================================
set -Eeuo pipefail

APP_USER="torwatch"
BASE_DIR="/opt/torwatch"
APP_DIR="${BASE_DIR}/app"
VENV_DIR="${BASE_DIR}/venv"
ETC_DIR="/etc/torwatch"
ENV_FILE="${ETC_DIR}/torwatch.env"
DB_NAME="torwatch"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SERVER_NAME="${TORWATCH_SERVER_NAME:-cti.eduardobecker.com.br}"
LISTEN_PORT="${TORWATCH_PORT:-8015}"
ORIGIN_TLS="${TORWATCH_ORIGIN_TLS:-1}"
CLOUDFLARE="${TORWATCH_CLOUDFLARE:-1}"
INSTALL_I2P="${TORWATCH_I2P:-1}"
ADMIN_USER="${TORWATCH_ADMIN_USER:-admin}"
CERT_FILE="${TORWATCH_CERT_FILE:-}"
KEY_FILE="${TORWATCH_KEY_FILE:-}"

log()  { printf '\033[1;32m[torwatch]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[torwatch] AVISO:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[torwatch] ERRO:\033[0m %s\n' "$*" >&2; exit 1; }
trap 'die "falha na linha ${LINENO}: ${BASH_COMMAND}"' ERR

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-name) SERVER_NAME="$2"; shift 2 ;;
    --admin-user)  ADMIN_USER="$2"; shift 2 ;;
    --cert)        CERT_FILE="$2"; shift 2 ;;
    --key)         KEY_FILE="$2"; shift 2 ;;
    --port)        LISTEN_PORT="$2"; shift 2 ;;
    --no-tls)      ORIGIN_TLS=0; shift ;;
    --no-cloudflare) CLOUDFLARE=0; shift ;;
    --no-i2p)      INSTALL_I2P=0; shift ;;
    -h|--help)     sed -n '2,21p' "$0"; exit 0 ;;
    *) die "opção desconhecida: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "execute como root (sudo)."
[[ -f "${SRC_DIR}/schema.sql" && -d "${SRC_DIR}/torwatch" ]] || die "rode a partir do diretório do repositório."
[[ "$SERVER_NAME" =~ ^[A-Za-z0-9.-]+$ ]] || die "--server-name inválido: ${SERVER_NAME}"
[[ "$LISTEN_PORT" =~ ^[0-9]{2,5}$ && "$LISTEN_PORT" -le 65535 ]] || die "--port inválida."
[[ "$ADMIN_USER" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$ ]] || die "--admin-user inválido."

if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  if [[ "${ID:-}" != "debian" ]]; then
    warn "sistema detectado: ${PRETTY_NAME:-desconhecido}. Projetado para Debian 13+."
  elif [[ "${VERSION_ID:-0}" =~ ^[0-9]+$ && "${VERSION_ID}" -lt 13 ]]; then
    warn "Debian ${VERSION_ID} detectado; recomendado Debian 13 (Trixie) ou superior."
  fi
fi

# -----------------------------------------------------------------------------
log "1/9 Instalando pacotes (apache2, postgresql, tor, python3)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  apache2 postgresql postgresql-contrib tor tor-geoipdb sudo openssl ca-certificates curl \
  python3 python3-venv python3-pip python3-dev rsync >/dev/null

# -----------------------------------------------------------------------------
log "2/9 Criando usuário de sistema '${APP_USER}'..."
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$BASE_DIR" --no-create-home --shell /usr/sbin/nologin "$APP_USER"
fi
usermod -a -G debian-tor "$APP_USER"   # leitura do cookie do ControlPort
usermod -a -G adm,systemd-journal "$APP_USER" 2>/dev/null || usermod -a -G adm "$APP_USER"   # tela Logs (journal e Apache)

# -----------------------------------------------------------------------------
log "3/9 Copiando aplicação para ${APP_DIR}..."
install -d -m 0755 -o root -g root "$BASE_DIR" "$APP_DIR"
rsync -a --delete \
  --exclude '.git' --exclude '__pycache__' --exclude '*.pyc' --exclude '.venv' --exclude 'tests' \
  "${SRC_DIR}/" "${APP_DIR}/"
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 0755 {} +
find "$APP_DIR" -type f -exec chmod 0644 {} +
chmod 0755 "${APP_DIR}/manage.py" "${APP_DIR}/install.sh" "${APP_DIR}/deploy.sh" 2>/dev/null || true

# -----------------------------------------------------------------------------
log "4/9 Preparando ambiente virtual Python..."
if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  python3 -m venv "$VENV_DIR"
fi
"${VENV_DIR}/bin/pip" install -q --upgrade pip wheel
"${VENV_DIR}/bin/pip" install -q -r "${APP_DIR}/requirements.txt"
chown -R root:root "$VENV_DIR"

# -----------------------------------------------------------------------------
log "5/9 Configurando PostgreSQL (role/banco '${DB_NAME}', autenticação peer)..."
systemctl enable --now postgresql >/dev/null
if ! runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='${APP_USER}'" | grep -q 1; then
  runuser -u postgres -- createuser --no-superuser --no-createdb --no-createrole "$APP_USER"
fi
if ! runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'" | grep -q 1; then
  runuser -u postgres -- createdb -O "$APP_USER" -E UTF8 "$DB_NAME"
fi
runuser -u postgres -- psql -q -d "$DB_NAME" -c "REVOKE ALL ON DATABASE ${DB_NAME} FROM PUBLIC;" >/dev/null
# Busca sem acento (armazem = armazém)
runuser -u postgres -- psql -q -d "$DB_NAME" -c "CREATE EXTENSION IF NOT EXISTS unaccent;" >/dev/null

# -----------------------------------------------------------------------------
log "6/9 Gerando ${ENV_FILE}..."
install -d -m 0750 -o root -g "$APP_USER" "$ETC_DIR"
if [[ ! -f "$ENV_FILE" ]]; then
  umask 027
  cat > "$ENV_FILE" <<EOF
# TorWatch - configuração (lida pelos serviços systemd)
TORWATCH_SECRET_KEY=$(openssl rand -hex 32)
TORWATCH_DATABASE_URL=postgresql:///${DB_NAME}
TORWATCH_COOKIE_SECURE=true
TORWATCH_SESSION_ABSOLUTE_HOURS=12
TORWATCH_LOCKOUT_THRESHOLD=5
TORWATCH_LOCKOUT_MINUTES=15
TORWATCH_PASSWORD_MIN_LENGTH=12
TORWATCH_TOR_SOCKS_PORT=9050
TORWATCH_TOR_CONTROL_PORT=9051
TORWATCH_TOR_SERVICE=tor@default
TORWATCH_TRUSTED_PROXIES=1
TORWATCH_LOG_LEVEL=INFO
EOF
  umask 022
fi
# URL pública (links dos e-mails de alerta); acrescenta em instalações antigas
if ! grep -q '^TORWATCH_PUBLIC_URL=' "$ENV_FILE"; then
  if [[ "$CLOUDFLARE" == "1" || "$LISTEN_PORT" == "443" ]]; then
    echo "TORWATCH_PUBLIC_URL=https://${SERVER_NAME}" >> "$ENV_FILE"
  else
    echo "TORWATCH_PUBLIC_URL=https://${SERVER_NAME}:${LISTEN_PORT}" >> "$ENV_FILE"
  fi
fi
chown root:"$APP_USER" "$ENV_FILE"
chmod 0640 "$ENV_FILE"

# Atalho de CLI: torwatch-manage <comando> (roda como usuário torwatch)
cat > /usr/local/bin/torwatch-manage <<EOF
#!/usr/bin/env bash
# TorWatch - CLI administrativa (gerado pelo install.sh)
set -euo pipefail
[[ \$EUID -eq 0 ]] || { echo "use: sudo torwatch-manage ..." >&2; exit 1; }
cd ${APP_DIR}
exec runuser -u ${APP_USER} -- env \$(grep -E '^[A-Z_]+=' ${ENV_FILE} | xargs) ${VENV_DIR}/bin/python ${APP_DIR}/manage.py "\$@"
EOF
chmod 0750 /usr/local/bin/torwatch-manage
/usr/local/bin/torwatch-manage init-db

# -----------------------------------------------------------------------------
log "7/9 Configurando Tor (ControlPort 9051 + cookie) e sudoers..."
TORRC=/etc/tor/torrc
touch "$TORRC"
if grep -q '>>> TorWatch' "$TORRC"; then
  sed -i '/## >>> TorWatch/,/## <<< TorWatch <<</d' "$TORRC"
fi
cat "${APP_DIR}/deploy/tor/torrc.snippet" >> "$TORRC"
install -m 0440 -o root -g root "${APP_DIR}/deploy/sudoers/torwatch" /etc/sudoers.d/torwatch
visudo -cf /etc/sudoers.d/torwatch >/dev/null || { rm -f /etc/sudoers.d/torwatch; die "sudoers inválido"; }
systemctl enable tor >/dev/null 2>&1 || true
systemctl restart tor@default

# I2P (i2pd): proxy HTTP em 127.0.0.1:4444 e console em 127.0.0.1:7070 (padrões do pacote)
if [[ "$INSTALL_I2P" == "1" ]]; then
  log "7b/9 Instalando/atualizando o i2pd (rede I2P)..."
  if apt-get install -y -qq --no-install-recommends i2pd >/dev/null; then
    I2PCONF=/etc/i2pd/i2pd.conf
    if [[ -f "$I2PCONF" ]]; then
      # Garante que proxy HTTP e console fiquem só no loopback
      for sec in http httpproxy; do
        sed -i -E "/^\\[${sec}\\]/,/^\\[/{s/^#?\\s*address\\s*=.*/address = 127.0.0.1/}" "$I2PCONF"
      done
    fi
    install -m 0755 -o root -g root "${APP_DIR}/deploy/i2p/torwatch-i2p-reseed" /usr/local/sbin/torwatch-i2p-reseed
    install -d -m 0750 -o root -g adm /var/log/torwatch
    systemctl enable i2pd >/dev/null 2>&1 || true
    systemctl restart i2pd || warn "não foi possível iniciar o i2pd (veja journalctl -u i2pd)"
  else
    warn "falha ao instalar o i2pd; a coleta .i2p ficará indisponível (rode de novo ou use --no-i2p)"
  fi
fi

# -----------------------------------------------------------------------------
log "8/9 Configurando Apache (porta ${LISTEN_PORT}, TLS=${ORIGIN_TLS}, Cloudflare=${CLOUDFLARE})..."
if [[ "$ORIGIN_TLS" == "1" ]]; then
  if [[ -z "$CERT_FILE" || -z "$KEY_FILE" ]]; then
    CERT_DIR=/etc/ssl/torwatch
    CERT_FILE="${CERT_DIR}/torwatch.crt"
    KEY_FILE="${CERT_DIR}/torwatch.key"
    if [[ ! -f "$CERT_FILE" ]]; then
      install -d -m 0750 "$CERT_DIR"
      openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
        -keyout "$KEY_FILE" -out "$CERT_FILE" -subj "/CN=${SERVER_NAME}" \
        -addext "subjectAltName=DNS:${SERVER_NAME}" >/dev/null 2>&1
      chmod 0600 "$KEY_FILE"
      warn "certificado autoassinado gerado em ${CERT_DIR} (OK no Cloudflare SSL 'Full'; para 'Full (strict)' use um Origin Certificate do Cloudflare via --cert/--key)."
    fi
  fi
  [[ -f "$CERT_FILE" && -f "$KEY_FILE" ]] || die "certificado/chave não encontrados."
  a2enmod -q ssl >/dev/null
fi
a2enmod -q headers proxy proxy_http rewrite remoteip >/dev/null

# --- IP real do visitante vindo do Cloudflare (mod_remoteip) ---
CF_CONF=/etc/apache2/conf-available/torwatch-cloudflare.conf
if [[ "$CLOUDFLARE" == "1" ]]; then
  CF_IPS="$( { curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4; echo; \
               curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6; echo; } 2>/dev/null \
             | grep -E '^[0-9a-fA-F:.]+/[0-9]+$' || true)"
  if [[ -z "$CF_IPS" ]]; then
    warn "não foi possível baixar as faixas do Cloudflare; usando lista embutida."
    CF_IPS="$(cat "${APP_DIR}/deploy/apache/cloudflare-ips.txt")"
  fi
  {
    echo "# Gerado pelo install.sh - IP real do visitante via Cloudflare"
    echo "RemoteIPHeader CF-Connecting-IP"
    while read -r net; do [[ -n "$net" ]] && echo "RemoteIPTrustedProxy ${net}"; done <<< "$CF_IPS"
  } > "$CF_CONF"
  a2enconf -q torwatch-cloudflare >/dev/null
else
  a2disconf -q torwatch-cloudflare >/dev/null 2>&1 || true
  rm -f "$CF_CONF"
fi

# --- VirtualHosts ---
# Porta ${LISTEN_PORT}: entrada principal (HTTPS por padrão, alvo da Origin Rule do Cloudflare).
# Porta 80: também serve o TorWatch em HTTP (cobre NAT apontando para a 80 e
# Cloudflare em modo Flexible); com --port 443 vira apenas redirect para HTTPS.
install -m 0644 "${APP_DIR}/deploy/apache/torwatch-common.conf" /etc/apache2/torwatch-common.conf
SITE=/etc/apache2/sites-available/torwatch.conf
{
  echo "# Gerado pelo install.sh em $(date -Iseconds) - não edite (será sobrescrito)"
  echo "ServerTokens Prod"
  echo "ServerSignature Off"
  echo "TraceEnable Off"
  echo
  if [[ "$LISTEN_PORT" != "80" && "$LISTEN_PORT" != "443" ]]; then
    # Listen só se ainda não declarado em outro arquivo
    if ! grep -rqsE "^\s*Listen\s+([0-9.:\[\]]*:)?${LISTEN_PORT}(\s|$)" /etc/apache2/ports.conf /etc/apache2/conf-enabled/ \
         $(ls /etc/apache2/sites-enabled/* 2>/dev/null | grep -v '/torwatch.conf$'); then
      echo "Listen ${LISTEN_PORT}"
    fi
  fi
  echo
  echo "<VirtualHost *:${LISTEN_PORT}>"
  echo "    ServerName ${SERVER_NAME}"
  if [[ "$ORIGIN_TLS" == "1" && "$LISTEN_PORT" != "80" ]]; then
    cat <<EOF
    SSLEngine on
    SSLCertificateFile    ${CERT_FILE}
    SSLCertificateKeyFile ${KEY_FILE}
    SSLProtocol           -all +TLSv1.2 +TLSv1.3
    SSLHonorCipherOrder   off
    SSLCipherSuite        ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    SSLSessionTickets     off
    SSLCompression        off
EOF
  fi
  echo "    Include /etc/apache2/torwatch-common.conf"
  echo "</VirtualHost>"
  if [[ "$LISTEN_PORT" != "80" ]]; then
    echo
    echo "<VirtualHost *:80>"
    echo "    ServerName ${SERVER_NAME}"
    if [[ "$LISTEN_PORT" == "443" ]]; then
      echo "    RewriteEngine On"
      echo "    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]"
      echo "    ErrorLog \${APACHE_LOG_DIR}/torwatch_error.log"
    else
      echo "    Include /etc/apache2/torwatch-common.conf"
    fi
    echo "</VirtualHost>"
  fi
} > "$SITE"

# Remove o site padrão do Debian (era ele que mostrava "Apache2 Debian Default Page")
a2dissite -q 000-default default-ssl >/dev/null 2>&1 || true
a2ensite -q torwatch >/dev/null
apache2ctl configtest
systemctl enable apache2 >/dev/null
systemctl restart apache2

# -----------------------------------------------------------------------------
log "9/9 Instalando e iniciando serviços systemd..."
install -m 0644 "${APP_DIR}/deploy/systemd/torwatch-web.service" /etc/systemd/system/
install -m 0644 "${APP_DIR}/deploy/systemd/torwatch-crawler.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable torwatch-web torwatch-crawler >/dev/null
systemctl restart torwatch-web torwatch-crawler

/usr/local/bin/torwatch-manage create-admin --username "$ADMIN_USER" --if-no-admin

sleep 3
for svc in tor@default postgresql apache2 torwatch-web torwatch-crawler; do
  printf '  %-18s %s\n' "$svc" "$(systemctl is-active "$svc" || true)"
done

# --- Autoteste: o TorWatch precisa responder em cada porta ---
check() {  # check <descrição> <url>
  local code
  code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: ${SERVER_NAME}" "$2" || true)"
  if [[ "$code" == "200" ]]; then printf '  OK    %-34s %s\n' "$1" "$2"
  else printf '  FALHA %-34s %s (HTTP %s)\n' "$1" "$2" "${code:-sem resposta}"; CHECK_FAIL=1; fi
}
CHECK_FAIL=0
echo; echo "Autoteste:"
check "Gunicorn (app)" "http://127.0.0.1:8000/healthz"
if [[ "$ORIGIN_TLS" == "1" && "$LISTEN_PORT" != "80" ]]; then
  check "Apache porta ${LISTEN_PORT} (HTTPS)" "https://127.0.0.1:${LISTEN_PORT}/healthz"
else
  check "Apache porta ${LISTEN_PORT} (HTTP)" "http://127.0.0.1:${LISTEN_PORT}/healthz"
fi
if [[ "$LISTEN_PORT" != "80" && "$LISTEN_PORT" != "443" ]]; then
  check "Apache porta 80 (HTTP)" "http://127.0.0.1/healthz"
fi
if [[ "$CHECK_FAIL" == "1" ]]; then
  warn "autoteste falhou. Diagnóstico:"
  apache2ctl -S 2>&1 | sed 's/^/    /' || true
  journalctl -u torwatch-web -n 20 --no-pager 2>&1 | sed 's/^/    /' || true
fi
cat <<EOF

TorWatch instalado com sucesso.
  URL:           https://${SERVER_NAME}/   (origem: porta ${LISTEN_PORT}, TLS=${ORIGIN_TLS})
  Administrador: ${ADMIN_USER}
  Configuração:  ${ENV_FILE}
  Logs:          journalctl -u torwatch-web -u torwatch-crawler -f
  CLI:           sudo torwatch-manage --help   (create-admin, set-password, unlock, list-users)

Lembrete OPSEC: mantenha esta VM em VLAN/DMZ isolada e com saída por IP fora do bloco principal do datacenter.
EOF
