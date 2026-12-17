#!/bin/sh
set -eu

# The application opens this candidate on its next start. Replace it atomically.
# On database errors the last accepted lease expires and the application fences itself.
refresh() {
    lease=$(psql -XAt "$(cat /run/sigilo-fence/dsn)" -f /run/sigilo-bootstrap/lease.sql) || return 1
    [ -n "$lease" ] || return 1
    printf '%s\n' "$lease" > /run/sigilo-lease/candidate.tmp
    mv /run/sigilo-lease/candidate.tmp /run/sigilo-lease/candidate
}

while :; do
    if refresh; then
        sleep 300
    else
        sleep 5
    fi
done
