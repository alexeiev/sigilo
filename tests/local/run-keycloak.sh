# Sourced by run-auth.sh. The Keycloak server and identity data are disposable.
keycloak_image='quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43'
keycloak_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
keycloak_origin="https://127.0.0.1:$keycloak_port"
issuer="$keycloak_origin/realms/sigilo-local"
keycloak_directory="$tmp/keycloak"
mkdir -m 0755 "$keycloak_directory"
issue "$keycloak_directory/server" serverAuth 'IP:127.0.0.1'
python3 -B "$root/tests/local/keycloak-realm.py" "$tmp" "$auth_origin" "$issuer"
python3 - "$tmp" "$issuer" <<'PYREALM'
import json
from pathlib import Path
import sys

temp, issuer = sys.argv[1:]
temp = Path(temp)
audience = 'sigilo-api-fixture'
client = 'sigilo-workload'
settings = temp / 'auth.json'
cfg = json.loads(settings.read_text())
cfg['providers'] = [{
    'id': 'kc', 'kind': 'keycloak', 'issuer': issuer,
    'client_id': 'sigilo-browser', 'client_secret_file': str(temp / 'keycloak-client-secret'),
    'ca_file': str(temp / 'ca.crt'), 'allowed_origins': [issuer.split('/realms/', 1)[0]],
    'api_audience': audience, 'api_clients': {client: 'service'},
}]
settings.write_text(json.dumps(cfg))
PYREALM

if [[ -n "${SIGILO_TEST_KEYCLOAK_CONTEXT:-}" ]]; then
  source "$root/tests/local/keycloak-openshift.sh"
  prepare_openshift_keycloak
else
  keycloak_container="sigilo-keycloak-${tmp##*.}"
  # Docker maps the fixture to a non-root account. The host directory is private.
  chmod 0444 "$keycloak_directory"/server.{crt,key} "$keycloak_directory/sigilo-local-realm.json"
fi

start_keycloak_fixture() {
  if [[ -n "${keycloak_namespace:-}" ]]; then
    start_openshift_keycloak
  else
    docker run --rm -d --name "$keycloak_container" -p "127.0.0.1:$keycloak_port:8443" \
      --memory=1400m --memory-swap=1400m --cap-drop=ALL --security-opt no-new-privileges \
      --tmpfs /opt/keycloak/data:rw,nosuid,nodev,size=160m,uid=1000,gid=0,mode=0770 \
      --mount "type=bind,src=$keycloak_directory,dst=/fixture,readonly" \
      --mount "type=bind,src=$keycloak_directory/sigilo-local-realm.json,dst=/opt/keycloak/data/import/sigilo-local-realm.json,readonly" \
      "$keycloak_image" start-dev --import-realm --hostname="$keycloak_origin" --http-enabled=false \
      --https-certificate-file=/fixture/server.crt --https-certificate-key-file=/fixture/server.key >/dev/null
  fi
  metadata="$issuer/.well-known/openid-configuration"
  for ((n=0; n<90; n++)); do
    if request --fail "$metadata" -o /dev/null 2>/dev/null; then break; fi
    sleep 0.5
  done
  if ! request --fail "$metadata" -o /dev/null; then
    printf 'Keycloak fixture failed to expose OIDC discovery over verified TLS.\n' >&2
    exit 1
  fi
}
start_keycloak_fixture

docker exec -i --user postgres "$pg" psql -X -U postgres -d sigilo -v ON_ERROR_STOP=1 -v issuer="$issuer" <<'SQL' >/dev/null
UPDATE iam.principals SET trust_domain=:'issuer', subject='00000000-0000-4000-8000-000000000221'
WHERE id='00000000-0000-4000-8000-000000000001';
UPDATE iam.principals SET trust_domain=:'issuer', subject='00000000-0000-4000-8000-000000000222'
WHERE id='00000000-0000-4000-8000-000000000008';
SQL
start_fixture_auth_gateway
python3 -B "$root/tests/local/keycloak.py" "$tmp" "$pg" "$auth_origin" "$keycloak_origin" initial
# Reimport the same realm without its transient signing keys. The Gateway and
# its in-memory cache stay up with the exact same configured issuer and origin.
if [[ -n "${keycloak_namespace:-}" ]]; then
  stop_openshift_keycloak
else
  docker stop -t 2 "$keycloak_container" >/dev/null
  old_keycloak_removed() { ! docker container inspect "$keycloak_container" >/dev/null 2>&1; }
  wait_for old_keycloak_removed
fi
start_keycloak_fixture
python3 -B "$root/tests/local/keycloak.py" "$tmp" "$pg" "$auth_origin" "$keycloak_origin" rotated
