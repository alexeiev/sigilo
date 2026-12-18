#!/usr/bin/env bash
set -euo pipefail

cp -L /run/identity/..data/{generation,primary-started,approval-id,mode} /run/renew/
cp -L /run/witness/..data/{checkpoint,pvc-uid,approval-used} /run/renew/
[[ $(cat /run/renew/mode) == active ]] || { echo "Lease blocked by the restore hold"; exit 1; }

snapshot=$(cat /run/renew/checkpoint)
witness='{}'
if [[ -n "$snapshot" ]]; then witness=$(printf %s "$snapshot" | base64 -d); fi
psql -XqtA -v ON_ERROR_STOP=1 "$(cat /run/db/lease.dsn)" \
  -v generation="$(cat /run/renew/generation)" -v approved_started="$(cat /run/renew/primary-started)" \
  -v allow_empty=false -v witness="$witness" -f /run/scripts/observe.sql > /run/renew/observation
[[ -s /run/renew/observation ]] || { echo "PostgreSQL is unavailable or generation/settings differ"; exit 1; }
