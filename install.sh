#!/usr/bin/env bash
# =============================================================================
# TorWatch - instalação/atualização automatizada para Debian 13 (Trixie)+
#
# Uso (a partir do diretório do repositório):
#   sudo ./install.sh [--server-name cti.exemplo.com.br] [--admin-user admin]
#                     [--cert /caminho/fullchain.pem --key /caminho/privkey.pem]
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

SERVER_NAME="${TORWATCH_SERVER_NAME:-$(hostname -f 2>/dev/null || hostname)}"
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
    -h|--help)     sed -n '2,13p' "$0"; exit 0 ;;
    *) die "opção desconhecida: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "execute como root (sudo)."
[[ -f "${SRC_DIR}/schema.sql" && -d "${SRC_DIR}/torwatch" ]] || die "rode a partir do diretório do repositório."
[[ "$SERVER_NAME" =~ ^[A-Za-z0-9.-]+$ ]] || die "--server-name inválido: ${SERVER_NAME}"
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
  apache2 postgresql postgresql-contrib tor sudo openssl ca-certificates \
  python3 python3-venv python3-pip python3-dev rsync >/dev/null

# -----------------------------------------------------------------------------
log "2/9 Criando usuário de sistema '${APP_USER}'..."
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$BASE_DIR" --no-create-home --shell /usr/sbin/nologin "$APP_USER"
fi
usermod -a -G debian-tor "$APP_USER"   # leitura do cookie do ControlPort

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

# -----------------------------------------------------------------------------
log "8/9 Configurando Apache (HTTPS + headers + proxy reverso)..."
if [[ -z "$CERT_FILE" || -z "$KEY_FILE" ]]; then
  CERT_DIR=/etc/ssl/torwatch
  CERT_FILE="${CERT_DIR}/torwatch.crt"
  KEY_FILE="${CERT_DIR}/torwatch.key"
  if [[ ! -f "$CERT_FILE" ]]; then
    install -d -m 0750 "$CERT_DIR"
    openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
      -keyout "$KEY_FILE" -out "$CERT_FILE" -subj "/CN=${SERVER_NAME}" \
      -addext "subjectAltName=DNS:${SERVER_NAME}" >/dev/null 2>&1
    chmod 0600 "$KEY_FILE"
    warn "certificado autoassinado gerado em ${CERT_DIR}. Troque por um certificado da sua CA (--cert/--key)."
  fi
fi
[[ -f "$CERT_FILE" && -f "$KEY_FILE" ]] || die "certificado/chave não encontrados."
a2enmod -q ssl headers proxy proxy_http rewrite >/dev/null
sed -e "s|@@SERVER_NAME@@|${SERVER_NAME}|g" \
    -e "s|@@CERT_FILE@@|${CERT_FILE}|g" \
    -e "s|@@KEY_FILE@@|${KEY_FILE}|g" \
    "${APP_DIR}/deploy/apache/torwatch.conf" > /etc/apache2/sites-available/torwatch.conf
a2dissite -q 000-default >/dev/null 2>&1 || true
a2ensite -q torwatch >/dev/null
apache2ctl configtest
systemctl enable apache2 >/dev/null
systemctl reload-or-restart apache2

# -----------------------------------------------------------------------------
log "9/9 Instalando e iniciando serviços systemd..."
install -m 0644 "${APP_DIR}/deploy/systemd/torwatch-web.service" /etc/systemd/system/
install -m 0644 "${APP_DIR}/deploy/systemd/torwatch-crawler.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable torwatch-web torwatch-crawler >/dev/null
systemctl restart torwatch-web torwatch-crawler

/usr/local/bin/torwatch-manage create-admin --username "$ADMIN_USER" --if-no-admin

sleep 2
for svc in tor@default postgresql apache2 torwatch-web torwatch-crawler; do
  printf '  %-18s %s\n' "$svc" "$(systemctl is-active "$svc" || true)"
done
cat <<EOF

TorWatch instalado com sucesso.
  URL:           https://${SERVER_NAME}/
  Administrador: ${ADMIN_USER}
  Configuração:  ${ENV_FILE}
  Logs:          journalctl -u torwatch-web -u torwatch-crawler -f
  CLI:           sudo torwatch-manage --help   (create-admin, set-password, unlock, list-users)

Lembrete OPSEC: mantenha esta VM em VLAN/DMZ isolada e com saída por IP fora do bloco principal do datacenter.
EOF
