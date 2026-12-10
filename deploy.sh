#!/usr/bin/env bash
# =============================================================================
# TorWatch - deploy em um comando (Debian 13+). Instala ou atualiza.
#
#   curl -fsSL https://raw.githubusercontent.com/efbecker/TorWatch/main/deploy.sh | sudo bash
#
# Padrão: cti.eduardobecker.com.br atrás de NAT + Cloudflare, Apache HTTPS na
# porta 8015 (Origin Rule do Cloudflare reescrevendo a porta para 8015).
# Opções repassadas ao install.sh: --server-name, --port, --no-tls,
#   --no-cloudflare, --admin-user, --cert, --key
# Variáveis: TORWATCH_REF (branch/tag, padrão main)
#            TORWATCH_REPO (padrão https://github.com/efbecker/TorWatch.git)
#            TORWATCH_ADMIN_PASSWORD (senha do 1º admin sem prompt)
# =============================================================================
set -Eeuo pipefail

REPO="${TORWATCH_REPO:-https://github.com/efbecker/TorWatch.git}"
REF="${TORWATCH_REF:-main}"
SRC="/usr/local/src/torwatch"

[[ $EUID -eq 0 ]] || { echo "Execute com sudo: curl ... | sudo bash  (ou: sudo bash -s -- [opções])" >&2; exit 1; }

echo "[torwatch] Preparando deploy (${REPO} @ ${REF})..."
export DEBIAN_FRONTEND=noninteractive
if ! command -v git >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null
fi

if [[ -d "${SRC}/.git" ]]; then
  git -C "$SRC" remote set-url origin "$REPO"
  git -C "$SRC" fetch --depth 1 origin "$REF"
  git -C "$SRC" checkout -q -f FETCH_HEAD
  git -C "$SRC" clean -qfdx
else
  rm -rf "$SRC"
  git clone -q --depth 1 --branch "$REF" "$REPO" "$SRC"
fi

echo "[torwatch] Versão: $(git -C "$SRC" rev-parse --short HEAD)"
exec bash "${SRC}/install.sh" "$@"
