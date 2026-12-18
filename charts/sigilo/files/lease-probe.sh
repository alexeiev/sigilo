#!/bin/sh
set -eu

dsn=$(cat /run/sigilo-fence/dsn)
witness=$(cat /run/lease-work/witness)
approved=$(cat /run/lease-work/approved)
if [ -z "$approved" ]; then
    # The database initialization records the first boot. The publisher also
    # verifies that the state ConfigMap predates that boot before seeding.
    approved=$(psql -XAtq -v ON_ERROR_STOP=1 "$dsn" \
      -c 'SELECT started_at::text FROM control.helm_primary WHERE singleton')
fi
psql -XAtq -v ON_ERROR_STOP=1 "$dsn" -v generation="$EXPECTED_GENERATION" \
  -v approved_started="${approved:-infinity}" -v witness="$witness" -v allow_empty=true \
  -f /run/sigilo-bootstrap/observe.sql > /run/lease-work/observation
test -s /run/lease-work/observation || {
    echo 'Lease blocked: PostgreSQL unavailable or generation/settings differ' >&2
    exit 1
}
