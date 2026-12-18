#!/usr/bin/env bash
set -euo pipefail
umask 077

root=$(cd "$(dirname "$0")/../.." && pwd -P)
tmp=$(mktemp -d /tmp/sigilo-smoke.XXXXXX)
tmp=$(cd "$tmp" && pwd -P)
pg="sigilo-pg-${tmp##*.}"
valkey="sigilo-valkey-${tmp##*.}"
pg_created=
valkey_created=
session_valkey_created=
session_valkey=
gateway_pid=
secret_pid=
core_pids=()
recovery_pg=
recovery_network=
pitr_archive=
keycloak_container=
image_network=
image_core=
image_gateway=
image_valkey=
cleanup() {
  if declare -F cleanup_openshift_keycloak >/dev/null; then cleanup_openshift_keycloak; fi
  local pid
  for pid in "$gateway_pid" "$secret_pid" "${core_pids[@]}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [[ -n "$session_valkey_created" ]]; then docker stop -t 2 "$session_valkey" >/dev/null 2>&1 || true; fi
  if [[ -n "$valkey_created" ]]; then docker stop -t 2 "$valkey" >/dev/null 2>&1 || true; fi
  if [[ -n "$pg_created" ]]; then docker stop -t 2 "$pg" >/dev/null 2>&1 || true; fi
  for container in "$recovery_pg" "$image_gateway" "$image_core" "$image_valkey" "$keycloak_container"; do
    if [[ -n "$container" ]]; then docker stop -t 2 "$container" >/dev/null 2>&1 || true; fi
  done
  for network in "$recovery_network" "$image_network"; do
    if [[ -n "$network" ]]; then docker network rm "$network" >/dev/null 2>&1 || true; fi
  done
  if [[ -n "$pitr_archive" ]]; then docker volume rm "$pitr_archive" >/dev/null 2>&1 || true; fi
  find "$tmp" -depth -delete
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$tmp/postgres" "$tmp/valkey"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -subj '/CN=Sigilo local smoke CA' \
  -days 1 -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$tmp/ca.key" -out "$tmp/ca.crt" >/dev/null 2>&1
issue() {
  local target=$1 purpose=$2 san=$3
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -subj '/CN=Sigilo local smoke leaf' \
    -keyout "$target.key" -out "$tmp/cert.csr" >/dev/null 2>&1
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$purpose" "$san" > "$tmp/cert.ext"
  openssl x509 -req -in "$tmp/cert.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial \
    -days 1 -extfile "$tmp/cert.ext" -out "$target.crt" >/dev/null 2>&1
}
issue "$tmp/gateway" serverAuth 'IP:127.0.0.1,DNS:localhost'
issue "$tmp/secret" serverAuth 'IP:127.0.0.1,DNS:localhost,DNS:sigilo-core.sigilo.svc'
issue "$tmp/gateway-client" clientAuth 'URI:spiffe://sigilo.test/gateway'
issue "$tmp/other-client" clientAuth 'URI:spiffe://sigilo.test/other'
issue "$tmp/postgres/server" serverAuth "IP:127.0.0.1,DNS:$pg,DNS:sigilo-pg.sigilo.svc"
issue "$tmp/valkey/server" serverAuth 'IP:127.0.0.1,DNS:sigilo-payload.sigilo.svc'
cp "$tmp/ca.crt" "$tmp/valkey/ca.crt"

read -r web_port secret_port <<< "$(python3 - <<'PY'
import socket
with socket.socket() as web, socket.socket() as secret:
    web.bind(('127.0.0.1', 0))
    secret.bind(('127.0.0.1', 0))
    print(web.getsockname()[1], secret.getsockname()[1])
PY
)"
web="https://127.0.0.1:$web_port"
internal="https://127.0.0.1:$secret_port/internal/v1/health"
request() {
  curl --noproxy '*' --silent --show-error --max-time 2 --cacert "$tmp/ca.crt" "$@"
}
wait_for() {
  local n
  for n in {1..30}; do
    if "$@" >/dev/null 2>&1; then return; fi
    sleep 0.25
  done
  printf 'Timed out waiting for %s\n' "$1" >&2
  return 1
}
SIGILO_SECRET_ADDR="127.0.0.1:$secret_port" SIGILO_CLIENT_CA="$tmp/ca.crt" \
  SIGILO_TLS_CERT="$tmp/secret.crt" SIGILO_TLS_KEY="$tmp/secret.key" \
  "$root/.build/bin/secret-service" >"$tmp/secret.log" 2>&1 &
secret_pid=$!
wait_for request --fail --cert "$tmp/gateway-client.crt" --key "$tmp/gateway-client.key" "$internal"

if request --fail "$internal" >/dev/null 2>&1 ||
   request --fail --cert "$tmp/other-client.crt" --key "$tmp/other-client.key" "$internal" >/dev/null 2>&1; then
  printf 'Internal service accepted an unauthorized peer\n' >&2
  exit 1
fi
SIGILO_WEB_ADDR="127.0.0.1:$web_port" SIGILO_UI_DIST="$root/frontend/dist" \
  SIGILO_INTERNAL_CA="$tmp/ca.crt" SIGILO_CLIENT_CERT="$tmp/gateway-client.crt" SIGILO_CLIENT_KEY="$tmp/gateway-client.key" \
  SIGILO_TLS_CERT="$tmp/gateway.crt" SIGILO_TLS_KEY="$tmp/gateway.key" SIGILO_SECRET_ORIGIN="https://127.0.0.1:$secret_port" \
  "$root/.build/bin/gateway" >"$tmp/gateway.log" 2>&1 &
gateway_pid=$!
wait_for request --fail "$web/"

if request --fail --resolve "wrong.sigilo.test:$web_port:127.0.0.1" "https://wrong.sigilo.test:$web_port/" >/dev/null 2>&1; then
  printf 'Gateway certificate was accepted for the wrong host\n' >&2
  exit 1
fi
status=$(request -D "$tmp/headers" -o "$tmp/page" -w '%{http_code}' "$web/s")
[[ "$status" == 200 ]]
grep -qi '^cache-control: no-store' "$tmp/headers"
grep -qi '^referrer-policy: no-referrer' "$tmp/headers"
grep -qi "^content-security-policy: .*frame-ancestors 'none'" "$tmp/headers"
if grep -qi '^location:' "$tmp/headers"; then exit 1; fi
[[ "$(request -I -o /dev/null -w '%{http_code}' "$web/s")" == 200 ]]
[[ "$(request -o /dev/null -w '%{http_code}' "$web/api/v1/secrets/consume")" == 405 ]]
[[ "$(request -X POST -o /dev/null -w '%{http_code}' "$web/api/v1/secrets/consume")" == 503 ]]
for asset in "$root"/frontend/dist/assets/*; do
  request --fail -o /dev/null "$web/assets/${asset##*/}"
done
printf 'Gateway e Secret Service: HTTPS, mTLS e rota neutra verificados.\n'

pg_image='docker.io/library/postgres:19.0@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e'
openssl rand -hex 32 > "$tmp/postgres/bootstrap-password"
openssl rand -hex 32 > "$tmp/migration-password"
cat > "$tmp/postgres/pg_hba.conf" <<'HBA'
local all all peer
hostssl all all all scram-sha-256
HBA

if [[ "${SIGILO_TEST_G4:-}" == 1 ]]; then
  printf 'hostssl replication sigilo_replica all scram-sha-256\n' >> "$tmp/postgres/pg_hba.conf"
fi

if [[ "${SIGILO_TEST_PITR:-}" == 1 ]]; then
  pitr_archive="sigilo-wal-${tmp##*.}"
  docker volume create "$pitr_archive" >/dev/null
  pg_archive_args=(--mount "type=volume,src=$pitr_archive,dst=/sigilo-wal" -e SIGILO_FIXTURE_ARCHIVE=1)
else
  pg_archive_args=(-e SIGILO_FIXTURE_ARCHIVE=0)
fi
docker run --rm -d --name "$pg" -p 127.0.0.1::5432 "${pg_archive_args[@]}" \
  --tmpfs /var/lib/postgresql:rw,nosuid,nodev --tmpfs /run/sigilo:rw,nosuid,nodev \
  --mount "type=bind,src=$tmp/postgres,dst=/smoke,readonly" \
  -e POSTGRES_DB=sigilo --entrypoint sh "$pg_image" -ec '
    for file in server.key server.crt bootstrap-password pg_hba.conf; do
      install -o postgres -g postgres -m 0600 /smoke/"$file" /run/sigilo/"$file"
    done
    export POSTGRES_PASSWORD_FILE=/run/sigilo/bootstrap-password
    if [ "$SIGILO_FIXTURE_ARCHIVE" = 1 ]; then
      chown postgres:postgres /sigilo-wal
      chmod 0700 /sigilo-wal
      archive=$(cat <<\ARCHIVE
if test -f /sigilo-wal/%f; then cmp %p /sigilo-wal/%f; else cp %p /sigilo-wal/%f.tmp && mv /sigilo-wal/%f.tmp /sigilo-wal/%f; fi
ARCHIVE
)
      set -- -c archive_mode=on -c "archive_command=$archive"
    fi
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/run/sigilo/server.crt \
      -c ssl_key_file=/run/sigilo/server.key -c hba_file=/run/sigilo/pg_hba.conf \
      -c fsync=on -c synchronous_commit=on -c log_statement=none "$@"
  ' >/dev/null
pg_created=1
psql() {
  docker exec --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 "$@"
}
pg_pid_ready() {
  [[ "$(docker exec "$pg" cat /proc/1/comm)" == postgres ]] && psql -qtAc 'SELECT 1'
}
wait_for pg_pid_ready
psql -qc 'CREATE ROLE sigilo_ddl LOGIN; GRANT CREATE ON DATABASE sigilo TO sigilo_ddl;'
{
  cat "$tmp/migration-password"
  cat "$tmp/migration-password"
} | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
    -c '\password sigilo_ddl' >/dev/null 2>&1
pg_port=$(docker port "$pg" 5432/tcp)
pg_port=${pg_port##*:}
printf "host=127.0.0.1 port=%s user=sigilo_ddl password=%s dbname=sigilo sslmode=verify-full sslrootcert='%s'\n" \
  "$pg_port" "$(cat "$tmp/migration-password")" "$tmp/ca.crt" > "$tmp/migration.dsn"
sed 's/sslmode=verify-full/sslmode=disable/' "$tmp/migration.dsn" > "$tmp/insecure.dsn"
if SIGILO_MIGRATION_DSN_FILE="$tmp/insecure.dsn" "$root/.build/bin/migrate" > "$tmp/migrate-insecure.log" 2>&1; then
  printf 'Migration runner accepted unverified TLS\n' >&2
  exit 1
fi
grep -q 'migration_requires_verified_tls' "$tmp/migrate-insecure.log"
export SIGILO_MIGRATION_DSN_FILE="$tmp/migration.dsn"
"$root/.build/bin/migrate" &
first=$!
"$root/.build/bin/migrate" &
second=$!
wait "$first"
wait "$second"
[[ "$(psql -qtAc 'SELECT count(*) FROM control.schema_migrations;')" == 13 ]]
local_admin_grants=$(docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 -qtA <<'SQL'
BEGIN;
SELECT iam.bootstrap_local_admin(
  '00000000-0000-4000-8000-000000000099', decode(repeat('00', 16), 'hex'), decode(repeat('00', 32), 'hex')
);
SELECT string_agg(g.capability, ',' ORDER BY g.capability)
FROM iam.local_administrator a JOIN iam.principal_grants g ON g.principal_id=a.principal_id;
ROLLBACK;
SQL
)
[[ "$local_admin_grants" == $'t\ncreate,read,recipient,revoke' ]]
auditor_changes=$(docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 -qtA <<'SQL'
BEGIN;
INSERT INTO control.system_state(generation) VALUES ('00000000-0000-4000-8000-000000000001');
INSERT INTO control.policy_versions VALUES (1, 300, 3600, 86400, true, 16384, false, 1, false, 90);
INSERT INTO control.policy_current(version) VALUES (1);
INSERT INTO iam.principals(id, provider_id, trust_domain, subject, kind) VALUES
 ('00000000-0000-4000-8000-000000000002', 'test', 'urn:sigilo:test', 'operator', 'human'),
 ('00000000-0000-4000-8000-000000000003', 'test', 'urn:sigilo:test', 'recipient', 'human');
INSERT INTO iam.principal_roles VALUES
 ('00000000-0000-4000-8000-000000000002', 'Admin'),
 ('00000000-0000-4000-8000-000000000003', 'User');
SELECT iam.set_auditor('00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000003', true);
SELECT iam.set_auditor('00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000003', true);
SELECT iam.set_auditor('00000000-0000-4000-8000-000000000002', '00000000-0000-4000-8000-000000000003', false);
SELECT string_agg(role, ',' ORDER BY role) FROM iam.principal_roles WHERE principal_id='00000000-0000-4000-8000-000000000003';
SELECT count(*) FROM audit.management_events
WHERE principal_id='00000000-0000-4000-8000-000000000002' AND resource_id='00000000-0000-4000-8000-000000000003';
UPDATE control.policy_versions SET api_enabled=true WHERE version=1;
INSERT INTO iam.principal_grants VALUES ('00000000-0000-4000-8000-000000000003', 'read');
SELECT EXTRACT(epoch FROM expires_at-created_at)::bigint FROM iam.issue_api_token(
 '00000000-0000-4000-8000-000000000003', '00000000-0000-4000-8000-000000000004',
 decode(repeat('00', 32), 'hex'), ARRAY['secrets:read'], 31536000);
DO $$
BEGIN
    PERFORM iam.issue_api_token(
      '00000000-0000-4000-8000-000000000003', '00000000-0000-4000-8000-000000000005',
      decode(repeat('01', 32), 'hex'), ARRAY['secrets:read'], 31536001);
    RAISE EXCEPTION 'longer token expiry accepted';
EXCEPTION WHEN invalid_parameter_value THEN
    NULL;
END;
$$;
ROLLBACK;
SQL
)
[[ "$auditor_changes" == $'t\nt\nt\nUser\n2\n31536000' ]]
[[ "$(psql -qtAc "SELECT count(*) FROM pg_namespace WHERE nspname IN ('control','iam','lifecycle','audit') AND nspowner = 'sigilo_ddl'::regrole;")" == 4 ]]
printf 'PostgreSQL: migration idempotente sob concorrência, com TLS e papel próprio.\n'

valkey_image=${SIGILO_TEST_VALKEY_IMAGE:-docker.io/valkey/valkey:9.2.1-alpine@sha256:89a978dab433c98ba6dfcd06cb94a8adb57ccc465306d35e4e03bd3ce5083b66}
openssl rand -hex 32 > "$tmp/valkey-password"
hash=$(printf '%s' "$(cat "$tmp/valkey-password")" | openssl dgst -sha256 -r | cut -d' ' -f1)
{
  printf 'user default off\nuser smoke on #%s -@all +ping +config|get' "$hash"
  if [[ "${SIGILO_TEST_CORE:-}" == 1 ]]; then
    openssl rand -hex 32 > "$tmp/cache-runtime-password"
    runtime_hash=$(printf '%s' "$(cat "$tmp/cache-runtime-password")" | openssl dgst -sha256 -r | cut -d' ' -f1)
    printf ' +acl|setuser +exists +pexpiretime +del +set ~secret:*\nuser lifecycle on #%s -@all +hello +ping +client|setinfo +client|id +time +getdel +set +del ~secret:*' \
      "$runtime_hash"
  fi
  printf '\n'
} > "$tmp/valkey/users.acl"
cat > "$tmp/valkey/valkey.conf" <<'VALKEY'
port 0
tls-port 6379
tls-cert-file /run/sigilo/server.crt
tls-key-file /run/sigilo/server.key
tls-ca-cert-file /run/sigilo/ca.crt
tls-auth-clients yes
aclfile /run/sigilo/users.acl
save ""
appendonly no
maxmemory 64mb
maxmemory-policy noeviction
dir /data
VALKEY
start_fixture_valkey() {
  local name=$1 source=$2 memory=$3 data_size=$4 max_memory=$5
  docker run --rm -d --name "$name" -p 127.0.0.1::6379 --read-only \
  --user 0:0 --memory="$memory" --memory-swap="$memory" --tmpfs "/data:rw,nosuid,nodev,size=$data_size" --tmpfs /run/sigilo:rw,nosuid,nodev \
  --mount "type=bind,src=$source,dst=/smoke,readonly" \
  --entrypoint sh "$valkey_image" -ec '
    for file in server.key server.crt ca.crt users.acl valkey.conf; do
      install -o valkey -g valkey -m 0600 /smoke/"$file" /run/sigilo/"$file"
    done
    exec docker-entrypoint.sh valkey-server /run/sigilo/valkey.conf --maxmemory "$1"
  ' sh "$max_memory" >/dev/null
}
start_fixture_valkey "$valkey" "$tmp/valkey" 192m 128m 64mb
valkey_created=1
valkey_port=$(docker port "$valkey" 6379/tcp)
valkey_port=${valkey_port##*:}
valkey_probe() {
  python3 - "$tmp" "$valkey_port" <<'PY'
import socket
import ssl
import sys
from pathlib import Path

temporary = Path(sys.argv[1])
context = ssl.create_default_context(cafile=temporary / 'ca.crt')
context.load_cert_chain(temporary / 'gateway-client.crt', temporary / 'gateway-client.key')

with socket.create_connection(('127.0.0.1', int(sys.argv[2])), timeout=2) as raw:
    with context.wrap_socket(raw, server_hostname='127.0.0.1') as tls:
        with tls.makefile('rb') as reply:
            def command(*args):
                lines = [f'*{len(args)}\r\n'.encode()]
                for arg in args:
                    lines.extend((f'${len(arg)}\r\n'.encode(), arg, b'\r\n'))
                tls.sendall(b''.join(lines))
                return reply.readline()

            password = (temporary / 'valkey-password').read_bytes().strip()
            assert command(b'AUTH', b'smoke', password) == b'+OK\r\n'
            assert command(b'PING') == b'+PONG\r\n'
            for key, expected in ((b'appendonly', b'no'), (b'save', b''), (b'maxmemory-policy', b'noeviction')):
                assert command(b'CONFIG', b'GET', key) == b'*2\r\n'
                assert reply.readline() == f'${len(key)}\r\n'.encode()
                assert reply.readline() == key + b'\r\n'
                assert reply.readline() == f'${len(expected)}\r\n'.encode()
                assert reply.readline() == expected + b'\r\n'
            assert command(b'SAVE').startswith(b'-NOPERM')
PY
}
wait_for valkey_probe
docker exec "$valkey" sh -ec '
  grep -q " /data .* - tmpfs " /proc/self/mountinfo
  if test -r /sys/fs/cgroup/memory.swap.max; then
    test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
  else
    grep -Eq "^SwapTotal:[[:space:]]+0 kB$" /proc/meminfo
  fi
'
printf 'Valkey: TLS, tmpfs, AOF/RDB desativados e ACL verificados.\n'
if [[ "${SIGILO_TEST_CORE:-}" == 1 ]]; then
  source "$root/tests/local/run-core.sh"
fi
