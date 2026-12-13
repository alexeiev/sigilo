# Sourced by run-auth.sh. All stores and network names belong to this fixture.

recovery_network="sigilo-recovery-${tmp##*.}"
recovery_pg="sigilo-standby-${tmp##*.}"
mkdir "$tmp/standby"
cp "$tmp/postgres/"{server.crt,server.key,pg_hba.conf} "$tmp/standby/"
cp "$tmp/ca.crt" "$tmp/standby/ca.crt"
openssl rand -hex 32 > "$tmp/replica-password"
printf '%s:5432:replication:sigilo_replica:%s\n' "$pg" "$(cat "$tmp/replica-password")" > "$tmp/standby/pgpass"
psql -qc 'CREATE ROLE sigilo_replica LOGIN REPLICATION;'
{
  cat "$tmp/replica-password"
  cat "$tmp/replica-password"
} | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
    -c '\password sigilo_replica' >/dev/null 2>&1

recovery_check() {
  local db=$pg
  if [[ "$1" == promoted || "$1" == reopened ]]; then db=$recovery_pg; fi
  python3 -B "$root/tests/local/recovery.py" "$tmp" "$db" "$auth_origin" "$idp_origin" "${2:-$core_port_a}" "$valkey_port" "$1"
}
recovery_check prepare
docker network create "$recovery_network" >/dev/null
docker network connect "$recovery_network" "$pg"
if [[ "${SIGILO_TEST_PITR:-}" == 1 ]]; then
  source "$root/tests/local/pitr.sh"
  pitr_prepare
else
  docker run --rm -d --name "$recovery_pg" --network "$recovery_network" -p 127.0.0.1::5432 \
    --tmpfs /var/lib/postgresql:rw,nosuid,nodev --tmpfs /run/sigilo:rw,nosuid,nodev \
    --mount "type=bind,src=$tmp/standby,dst=/smoke,readonly" \
    -e "FIXTURE_PRIMARY=$pg" --entrypoint sh "$pg_image" -ec '
      for file in server.key server.crt ca.crt pg_hba.conf pgpass; do
        install -o postgres -g postgres -m 0600 /smoke/"$file" /run/sigilo/"$file"
      done
      install -d -o postgres -g postgres -m 0700 "$PGDATA"
      gosu postgres pg_basebackup --checkpoint=fast -R -X stream -D "$PGDATA" \
        -d "host=$FIXTURE_PRIMARY user=sigilo_replica sslmode=verify-full sslrootcert=/run/sigilo/ca.crt passfile=/run/sigilo/pgpass"
      exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/sigilo/server.crt \
        -c ssl_key_file=/run/sigilo/server.key -c hba_file=/run/sigilo/pg_hba.conf \
        -c fsync=on -c synchronous_commit=on -c wal_receiver_timeout=1000 -c log_statement=none
    ' >/dev/null
fi
standby_sql() {
  docker exec --user postgres "$recovery_pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 -qtAc "$1"
}
if [[ "${SIGILO_TEST_PITR:-}" != 1 ]]; then
  replicating() {
    [[ "$(standby_sql "SELECT pg_is_in_recovery() AND EXISTS (SELECT FROM pg_stat_wal_receiver WHERE status='streaming')")" == t ]]
  }
  if ! wait_for replicating; then
    docker logs "$recovery_pg" >&2
    exit 1
  fi
fi

recovery_port=$(docker port "$recovery_pg" 5432/tcp)
recovery_port=${recovery_port##*:}
cp "$tmp/core.dsn" "$tmp/primary.dsn"
sed "s/port=$pg_port /port=$recovery_port /" "$tmp/primary.dsn" > "$tmp/core.dsn"
core_health_status() {
  local port=$1
  request --cert "$tmp/gateway-client.crt" --key "$tmp/gateway-client.key" -o /dev/null -w '%{http_code}' \
    "https://127.0.0.1:$port/internal/v1/health"
}
if [[ "${SIGILO_TEST_PITR:-}" == 1 ]]; then
  recovery_check terminal
  pitr_fence
else
  # Point a separate process at the real read-only standby while other processes serve the primary.
  recovery_probe_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  start_fixture_core "$recovery_probe_port"
  standby_closed() { [[ "$(core_health_status "$recovery_probe_port")" == 503 ]]; }
  wait_for standby_closed

  # Break the replication network before writing terminal states. The fixture
  # primary remains reachable on its other network until the explicit freeze.
  docker network disconnect "$recovery_network" "$pg"
  receiver_detached() {
    [[ "$(standby_sql 'SELECT count(*) FROM pg_stat_wal_receiver')" == 0 ]]
  }
  wait_for receiver_detached
  recovery_check terminal
fi
for pid in "${core_pids[@]}"; do
  if [[ "$pid" != "$idp_pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
done
core_pids=("$idp_pid")
docker stop -t 2 "$pg" >/dev/null
pg_created=
if [[ "${SIGILO_TEST_PITR:-}" == 1 ]]; then
  pitr_replay
else
  docker exec --user postgres "$recovery_pg" sh -ec 'pg_ctl -D "$PGDATA" promote -w' >/dev/null
  [[ "$(standby_sql 'SELECT pg_is_in_recovery()')" == f ]]
fi
# A fresh process with the old lease must reject even after promotion. Cache
# deliberately holds stale live data at this stage.
start_fixture_core "$core_port_a"
old_lease_closed() { [[ "$(core_health_status "$core_port_a")" == 503 ]]; }
wait_for old_lease_closed
recovery_check promoted
pid=${core_pids[1]}
kill "$pid"
wait "$pid"
core_pids=("$idp_pid")

# Discard both old memory stores, then rotate the generation in isolation.
docker stop -t 2 "$valkey" "$session_valkey" >/dev/null
valkey_created=
session_valkey_created=
# Docker may still be removing the stopped --rm containers asynchronously.
valkey="${valkey}-recovered"
session_valkey="${session_valkey}-recovered"
start_fixture_valkey "$valkey" "$tmp/valkey" 192m 128m 64mb
valkey_created=1
start_fixture_valkey "$session_valkey" "$tmp/sessions" 128m 64m 16mb
session_valkey_created=1
valkey_port=$(docker port "$valkey" 6379/tcp)
valkey_port=${valkey_port##*:}
session_port=$(docker port "$session_valkey" 6379/tcp)
session_port=${session_port##*:}
wait_for valkey_probe
previous_generation=$(standby_sql 'SELECT generation FROM control.system_state')
new_generation=$(python3 -c 'from uuid import uuid4; print(uuid4())')
applied_generation=$(standby_sql "UPDATE control.system_state SET generation='$new_generation'
 WHERE generation='$previous_generation' RETURNING generation")
[[ "$applied_generation" == "$new_generation" ]]
standby_sql "SELECT jsonb_build_object('generation', generation, 'primary_started_at', pg_postmaster_start_time(),
 'not_after', clock_timestamp() + interval '10 minutes') FROM control.system_state" > "$tmp/core.lease"
python3 - "$tmp" "$pg_port" "$recovery_port" "$valkey_port" "$session_port" <<'PY'
import json
from pathlib import Path
import sys

temp, primary, promoted, payload, sessions = sys.argv[1:]
temp = Path(temp)
dsn = temp / 'gateway.dsn'
dsn.write_text(dsn.read_text().replace(f'port={primary} ', f'port={promoted} '))
config_file = temp / 'auth.json'
config = json.loads(config_file.read_text())
config['payload_store_address'] = f'127.0.0.1:{payload}'
config['session_store']['address'] = f'127.0.0.1:{sessions}'
config_file.write_text(json.dumps(config))
PY
start_fixture_core "$core_port_a"
new_core_ready() { [[ "$(core_health_status "$core_port_a")" == 204 ]]; }
wait_for new_core_ready
start_fixture_auth_gateway
recovery_check reopened
if [[ "${SIGILO_TEST_PITR:-}" == 1 ]]; then pitr_measure; fi
