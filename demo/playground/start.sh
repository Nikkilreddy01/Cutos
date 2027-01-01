#!/bin/sh
set -eu
CLICKHOUSE_PASSWORD=$(cat /run/demo/password)
CLIF_HMAC_KEY=$(cat /run/demo/hmac)
export CLICKHOUSE_PASSWORD CLIF_HMAC_KEY
exec "$@"
