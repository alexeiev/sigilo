# Sourced by smoke.sh after the disposable stores are ready.
openssl rand -hex 32 > "$tmp/core-password"
psql -qc 'CREATE ROLE sigilo_lifecycle LOGIN;'
{
  cat "$tmp/core-password"
  cat "$tmp/core-password"
} | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
    -c '\password sigilo_lifecycle' >/dev/null 2>&1
docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
  -v runtime_role=sigilo_lifecycle < "$root/backend/db/grant-lifecycle.sql" >/dev/null
cat <<'SQL' | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 >/dev/null
INSERT INTO iam.principals (id, provider_id, trust_domain, subject, kind) VALUES
 ('00000000-0000-4000-8000-000000000001', 'synthetic', 'sigilo.test', 'creator', 'human'),
 ('00000000-0000-4000-8000-000000000002', 'synthetic', 'sigilo.test', 'recipient', 'human'),
 ('00000000-0000-4000-8000-000000000003', 'synthetic', 'sigilo.test', 'other', 'human');
INSERT INTO iam.principal_grants (principal_id, capability) VALUES
 ('00000000-0000-4000-8000-000000000001', 'create'),
 ('00000000-0000-4000-8000-000000000001', 'revoke'),
 ('00000000-0000-4000-8000-000000000002', 'recipient'),
 ('00000000-0000-4000-8000-000000000003', 'revoke');
INSERT INTO control.system_state (generation, public_allowed_by_environment)
 VALUES ('00000000-0000-4000-8000-000000000004', true);
INSERT INTO control.policy_versions VALUES (1, 300, 3600, 86400, true, 16384, true, 1, true, 90);
INSERT INTO control.policy_current (version) VALUES (1);
SQL
psql -qtAc "SELECT jsonb_build_object('generation', generation, 'primary_started_at', pg_postmaster_start_time(),
 'not_after', clock_timestamp() + interval '10 minutes') FROM control.system_state;" > "$tmp/core.lease"
printf "host=127.0.0.1 port=%s user=sigilo_lifecycle password=%s dbname=sigilo sslmode=verify-full sslrootcert='%s'\n" \
  "$pg_port" "$(cat "$tmp/core-password")" "$tmp/ca.crt" > "$tmp/core.dsn"

read -r core_port_a core_port_b public_port <<< "$(python3 - <<'PY'
import socket
with socket.socket() as a, socket.socket() as b, socket.socket() as public:
    for s in (a, b, public):
        s.bind(('127.0.0.1', 0))
    print(*(s.getsockname()[1] for s in (a, b, public)))
PY
)"
start_fixture_core() {
  local port=$1
  SIGILO_SECRET_ADDR="127.0.0.1:$port" SIGILO_CLIENT_CA="$tmp/ca.crt" \
    SIGILO_TLS_CERT="$tmp/secret.crt" SIGILO_TLS_KEY="$tmp/secret.key" \
    SIGILO_CORE_LEASE_FILE="$tmp/core.lease" SIGILO_CORE_DSN_FILE="$tmp/core.dsn" \
    SIGILO_VALKEY_ADDR="127.0.0.1:$valkey_port" SIGILO_VALKEY_USER=lifecycle \
    SIGILO_VALKEY_PASSWORD_FILE="$tmp/cache-runtime-password" SIGILO_VALKEY_CA="$tmp/ca.crt" \
    SIGILO_VALKEY_CLIENT_CERT="$tmp/gateway-client.crt" SIGILO_VALKEY_CLIENT_KEY="$tmp/gateway-client.key" \
    "$root/.build/bin/secret-service" >"$tmp/core-$port.log" 2>&1 &
  core_pids+=("$!")
}
for port in "$core_port_a" "$core_port_b"; do
  start_fixture_core "$port"
  if ! wait_for request --fail --cert "$tmp/gateway-client.crt" --key "$tmp/gateway-client.key" "https://127.0.0.1:$port/internal/v1/health"; then
    cat "$tmp/core-$port.log" >&2
    exit 1
  fi
done
SIGILO_WEB_ADDR="127.0.0.1:$public_port" SIGILO_UI_DIST="$root/frontend/dist" \
  SIGILO_INTERNAL_CA="$tmp/ca.crt" SIGILO_CLIENT_CERT="$tmp/gateway-client.crt" SIGILO_CLIENT_KEY="$tmp/gateway-client.key" \
  SIGILO_TLS_CERT="$tmp/gateway.crt" SIGILO_TLS_KEY="$tmp/gateway.key" SIGILO_SECRET_ORIGIN="https://127.0.0.1:$core_port_a" \
  SIGILO_CORE_LEASE_FILE="$tmp/core.lease" SIGILO_PUBLIC_ORIGIN="https://127.0.0.1:$public_port" \
  "$root/.build/bin/gateway" >"$tmp/core-gateway.log" 2>&1 &
core_pids+=("$!")
wait_for request --fail "https://127.0.0.1:$public_port/s"

if [[ -n "${SIGILO_TEST_IMAGE:-}" ]]; then
  source "$root/tests/local/run-image.sh"
fi
if [[ "${SIGILO_TEST_G3:-}" == 1 ]]; then
  source "$root/tests/local/run-auth.sh"
  return
fi

(
  cd "$root"
  SIGILO_CORE_LEASE_FILE="$tmp/core.lease" SIGILO_CORE_DSN_FILE="$tmp/core.dsn" \
    SIGILO_VALKEY_ADDR="127.0.0.1:$valkey_port" SIGILO_VALKEY_PASSWORD_FILE="$tmp/cache-runtime-password" \
    SIGILO_VALKEY_CA="$tmp/ca.crt" SIGILO_VALKEY_CLIENT_CERT="$tmp/gateway-client.crt" SIGILO_VALKEY_CLIENT_KEY="$tmp/gateway-client.key" \
    GOTOOLCHAIN=go1.27.5 go test -race -count=1 -tags lifecycle_integration -run '^TestLostCommitAcknowledgment$' -v ./backend/internal/lifecycle
)

python3 "$root/tests/local/core.py" "$tmp" "$pg" "$valkey" "$valkey_port" "$core_port_a" "$core_port_b" "$public_port"
