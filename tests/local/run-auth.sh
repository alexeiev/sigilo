# Sourced by run-core.sh with the disposable security core active.
session_valkey="sigilo-sessions-${tmp##*.}"
mkdir "$tmp/sessions"
issue "$tmp/sessions/server" serverAuth 'IP:127.0.0.1,DNS:localhost'
cp "$tmp/ca.crt" "$tmp/sessions/ca.crt"
openssl rand -hex 32 > "$tmp/session-password"
digest=$(printf '%s' "$(cat "$tmp/session-password")" | openssl dgst -sha256 -r | cut -d' ' -f1)
printf 'user default off\nuser sessions on #%s -@all +hello +ping +client|setinfo +client|id +get +getdel +set +del +eval +pttl +incr ~auth:*\n' \
  "$digest" > "$tmp/sessions/users.acl"
cp "$tmp/valkey/valkey.conf" "$tmp/sessions/valkey.conf"
start_fixture_valkey "$session_valkey" "$tmp/sessions" 128m 64m 16mb
session_valkey_created=1
session_port=$(docker port "$session_valkey" 6379/tcp)
session_port=${session_port##*:}

read -r idp_port auth_port <<< "$(python3 - <<'PY'
import socket
with socket.socket() as a, socket.socket() as b:
    a.bind(('127.0.0.1', 0))
    b.bind(('127.0.0.1', 0))
    print(a.getsockname()[1], b.getsockname()[1])
PY
)"
issue "$tmp/idp" serverAuth 'DNS:localhost'
openssl rand -hex 32 > "$tmp/client-secret"
auth_origin="https://127.0.0.1:$auth_port"
idp_origin="https://localhost:$idp_port"
SIGILO_TEST_IDP_ADDR="127.0.0.1:$idp_port" SIGILO_TEST_PUBLIC_ORIGIN="$auth_origin" \
  SIGILO_TEST_OAUTH_SECRET_FILE="$tmp/client-secret" SIGILO_TLS_CERT="$tmp/idp.crt" SIGILO_TLS_KEY="$tmp/idp.key" \
  "$root/.build/bin/test-idp" >"$tmp/idp.log" 2>&1 &
idp_pid=$!
core_pids+=("$idp_pid")
wait_for request --fail "$idp_origin/oidc/.well-known/openid-configuration"

openssl rand -hex 32 > "$tmp/gateway-password"
psql -qc 'CREATE ROLE sigilo_gateway LOGIN;'
{
  cat "$tmp/gateway-password"
  cat "$tmp/gateway-password"
} | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
    -c '\password sigilo_gateway' >/dev/null 2>&1
docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
  -v gateway_role=sigilo_gateway < "$root/backend/db/grant-gateway.sql" >/dev/null
cat <<'SQL' | docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
  -v oidc="$idp_origin/oidc" -v oauth="$idp_origin/oauth" >/dev/null
UPDATE iam.principals SET provider_id='kc', trust_domain=:'oidc', subject='sender'
  WHERE id='00000000-0000-4000-8000-000000000001';
UPDATE iam.principals SET provider_id='kc', trust_domain=:'oidc', subject='receiver'
  WHERE id='00000000-0000-4000-8000-000000000002';
INSERT INTO iam.principals(id, provider_id, trust_domain, subject, kind) VALUES
 ('00000000-0000-4000-8000-000000000005','ocp',:'oauth','sender','human'),
 ('00000000-0000-4000-8000-000000000006','kc',:'oidc','admin','human'),
 ('00000000-0000-4000-8000-000000000007','kc',:'oidc','auditor','human'),
 ('00000000-0000-4000-8000-000000000008','kc',:'oidc','agent','service');
INSERT INTO iam.principal_roles (principal_id, role) VALUES
 ('00000000-0000-4000-8000-000000000001','User'),
 ('00000000-0000-4000-8000-000000000005','User'),
 ('00000000-0000-4000-8000-000000000006','Admin'),
 ('00000000-0000-4000-8000-000000000007','Auditor'),
 ('00000000-0000-4000-8000-000000000008','Automation');
INSERT INTO iam.principal_grants (principal_id, capability) VALUES
 ('00000000-0000-4000-8000-000000000001','read'),
 ('00000000-0000-4000-8000-000000000005','create'),
 ('00000000-0000-4000-8000-000000000006','revoke'),
 ('00000000-0000-4000-8000-000000000006','revoke_any'),
 ('00000000-0000-4000-8000-000000000008','create'),
 ('00000000-0000-4000-8000-000000000008','read');
SQL
printf "host=127.0.0.1 port=%s user=sigilo_gateway password=%s dbname=sigilo sslmode=verify-full sslrootcert='%s'\n" \
  "$pg_port" "$(cat "$tmp/gateway-password")" "$tmp/ca.crt" > "$tmp/gateway.dsn"
python3 - "$tmp" "$idp_origin" "$valkey_port" "$session_port" <<'PY' > "$tmp/auth.json"
import json
import sys
from pathlib import Path
temp, idp, payload, sessions = sys.argv[1:]
def provider(id, kind, issuer, **metadata):
    return dict(id=id, kind=kind, issuer=idp+issuer, allowed_origins=[idp], client_id='sigilo-fixture',
                client_secret_file=temp+'/client-secret', ca_file=temp+'/ca.crt', **metadata)
print(json.dumps({
    'directory_dsn_file': temp+'/gateway.dsn',
    'payload_store_address': '127.0.0.1:'+payload,
    'session_store': dict(address='127.0.0.1:'+sessions, user='sessions', password_file=temp+'/session-password',
                          ca_file=temp+'/ca.crt', cert_file=temp+'/gateway-client.crt', key_file=temp+'/gateway-client.key'),
    'providers': [
        provider('kc','keycloak','/oidc', api_audience='sigilo-api-fixture',
                 api_clients={'sigilo-cli-fixture':'human','sigilo-agent-fixture':'service'}),
        provider('ocp','openshift','/oauth', metadata_url=idp+'/oauth/.well-known/oauth-authorization-server',
                 identity_url=idp+'/oauth/identity'),
    ],
}))
PY
start_fixture_auth_gateway() {
  local port=${1:-$auth_port}
  SIGILO_WEB_ADDR="127.0.0.1:$port" SIGILO_UI_DIST="$root/frontend/dist" \
    SIGILO_INTERNAL_CA="$tmp/ca.crt" SIGILO_CLIENT_CERT="$tmp/gateway-client.crt" SIGILO_CLIENT_KEY="$tmp/gateway-client.key" \
    SIGILO_TLS_CERT="$tmp/gateway.crt" SIGILO_TLS_KEY="$tmp/gateway.key" SIGILO_SECRET_ORIGIN="https://127.0.0.1:$core_port_a" \
    SIGILO_CORE_LEASE_FILE="$tmp/core.lease" SIGILO_PUBLIC_ORIGIN="$auth_origin" SIGILO_AUTH_CONFIG_FILE="$tmp/auth.json" \
    "$root/.build/bin/gateway" >"$tmp/g3-gateway.log" 2>&1 &
  core_pids+=("$!")
  if ! wait_for request --fail "https://127.0.0.1:$port/api/v1/auth/providers"; then
    cat "$tmp/g3-gateway.log" >&2
    return 1
  fi
}
if [[ "${SIGILO_TEST_KEYCLOAK:-}" == 1 ]]; then
  source "$root/tests/local/run-keycloak.sh"
  return
fi
if [[ "${SIGILO_TEST_HARDENING:-}" == 1 ]]; then
  docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 \
    < "$root/tests/local/retention.sql" >/dev/null
fi
start_fixture_auth_gateway
python3 "$root/tests/local/auth.py" "$tmp" "$pg" "$auth_origin" "$idp_origin"
if [[ "${SIGILO_TEST_HARDENING:-}" == 1 ]]; then
  replica_auth_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
  start_fixture_auth_gateway "$replica_auth_port"
  python3 -B "$root/tests/local/hardening.py" "$tmp" "$pg" "$auth_origin" "$idp_origin" "$auth_port" "$replica_auth_port" "$session_valkey"
  return
fi
if [[ "${SIGILO_TEST_LOAD:-}" == 1 ]]; then
  python3 -B "$root/tests/local/load.py" "$tmp" "$pg" "$auth_origin" "$idp_origin"
fi
if [[ "${SIGILO_TEST_MANAGEMENT:-}" == 1 ]]; then
  python3 -B "$root/tests/local/management.py" "$tmp" "$pg" "$auth_origin" "$idp_origin" "$core_port_a"
fi

if [[ "${SIGILO_TEST_G4:-}" == 1 ]]; then
  python3 -B "$root/tests/local/cli.py" "$tmp" "$pg" "$auth_origin" "$idp_origin"
fi

if [[ "${SIGILO_TEST_BROWSER:-}" == 1 ]]; then
  mkdir "$tmp/browser-profile"
  if [[ -n "${SIGILO_CERTUTIL:-}" ]]; then
    "$SIGILO_CERTUTIL" -N -d "sql:$tmp/browser-profile" --empty-password
    "$SIGILO_CERTUTIL" -A -d "sql:$tmp/browser-profile" -n "Sigilo disposable CA" -t 'C,,' -i "$tmp/ca.crt"
  else
    docker run --rm --entrypoint sh \
      --mount "type=bind,src=$tmp/browser-profile,dst=/profile" \
      --mount "type=bind,src=$tmp/ca.crt,dst=/ca.crt,readonly" \
      -e "TEST_UID=$(id -u)" -e "TEST_GID=$(id -g)" "$pg_image" -ec '
        apt-get update -qq >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libnss3-tools=2:3.110-1+deb13u5 >/dev/null
        certutil -N -d sql:/profile --empty-password
        certutil -A -d sql:/profile -n "Sigilo disposable CA" -t "C,," -i /ca.crt
        chown "$TEST_UID:$TEST_GID" /profile/*
      '
  fi
  python3 -B "$root/tests/local/browser.py" "$tmp" "$auth_origin" "$tmp/browser-profile"
fi

if [[ "${SIGILO_TEST_G4:-}" == 1 ]]; then
  source "$root/tests/local/run-recovery.sh"
fi
