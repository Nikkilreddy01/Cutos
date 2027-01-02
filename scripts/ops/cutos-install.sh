#!/usr/bin/env bash
# Turnkey local Docker Compose installer for Cutos (dry-run by default).
# Usage: bash scripts/ops/cutos-install.sh [--apply]
set -euo pipefail

APPLY=0
if [[ "${1:-}" == "--apply" ]]; then
  APPLY=1
fi

echo "Cutos installer — preflight checks"
for bin in docker curl openssl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: required binary missing: $bin" >&2
    exit 1
  fi
done

if [[ ! -f "docker-compose.playground.yml" ]]; then
  echo "ERROR: run from the Cutos repository root" >&2
  exit 1
fi

if [[ "$APPLY" -eq 0 ]]; then
  echo "DRY RUN: preflight OK. Re-run with --apply to write .env.cutos (0600) and start the local stack."
  exit 0
fi

if [[ ! -f ".env.cutos" ]]; then
  umask 077
  cat > .env.cutos <<EOF
CUTOS_AUTH_SECRET=$(openssl rand -hex 32)
CLIF_HMAC_KEY=$(openssl rand -hex 32)
CLICKHOUSE_PASSWORD=$(openssl rand -hex 24)
EOF
  echo "Generated .env.cutos with mode 600"
fi

docker compose -f docker-compose.playground.yml up -d --build
echo "Cutos playground starting on http://127.0.0.1:8790/"
