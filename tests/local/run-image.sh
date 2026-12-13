# Sourced by run-core.sh. Exercise the cluster binary/profile with real TLS stores.
image_network="sigilo-image-${tmp##*.}"
image_core="sigilo-image-core-${tmp##*.}"
image_gateway="sigilo-image-gateway-${tmp##*.}"
image_valkey="sigilo-image-valkey-${tmp##*.}"
docker network create "$image_network" >/dev/null
docker network connect --alias sigilo-pg.sigilo.svc "$image_network" "$pg"
mkdir -m 0755 "$tmp/image-valkey"
cp "$tmp/valkey/"{server.crt,server.key,ca.crt,users.acl,valkey.conf} "$tmp/image-valkey/"
chmod 0444 "$tmp"/image-valkey/*
docker run --rm -d --name "$image_valkey" --network "$image_network" \
  --network-alias sigilo-payload.sigilo.svc -p 127.0.0.1::6379 --user 1000830000:0 --read-only \
  --cap-drop=ALL --security-opt no-new-privileges --memory=192m --memory-swap=192m \
  --tmpfs /data:rw,nosuid,nodev,size=128m,mode=0770,uid=1000830000,gid=0 \
  --mount "type=bind,src=$tmp/image-valkey,dst=/run/sigilo,readonly" \
  --entrypoint valkey-server "$valkey_image" /run/sigilo/valkey.conf >/dev/null
(
  valkey_port=$(docker port "$image_valkey" 6379/tcp)
  valkey_port=${valkey_port##*:}
  wait_for valkey_probe
)

mkdir -m 0755 "$tmp/image-credentials"
for file in ca.crt gateway.crt gateway.key secret.crt secret.key gateway-client.crt gateway-client.key core.lease cache-runtime-password; do
  cp "$tmp/$file" "$tmp/image-credentials/$file"
done
sed -e 's/host=127.0.0.1/host=sigilo-pg.sigilo.svc/' -e "s/port=$pg_port /port=5432 /" \
    -e "s|$tmp/ca.crt|/run/sigilo/ca.crt|" "$tmp/core.dsn" > "$tmp/image-credentials/core.dsn"
# These short-lived, synthetic files are scoped to this temporary directory.
chmod 0444 "$tmp"/image-credentials/*
probe_image_ready() { docker exec "$1" /opt/sigilo/bin/probe; }
start_image() {
  docker run --rm -d --network "$image_network" --user 1000830000:0 --read-only \
    --cap-drop=ALL --security-opt no-new-privileges \
    --tmpfs /run/sigilo-probe:rw,nosuid,nodev,size=1m,mode=0770,uid=1000830000,gid=0 \
    --mount "type=bind,src=$tmp/image-credentials,dst=/run/sigilo,readonly" \
    -e SIGILO_TOPOLOGY=cluster-single-primary -e SIGILO_READY_SOCKET=/run/sigilo-probe/ready.sock \
    -e SIGILO_CORE_LEASE_FILE=/run/sigilo/core.lease "$@" >/dev/null
}
start_image --name "$image_core" --network-alias sigilo-core.sigilo.svc \
  -e SIGILO_SECRET_ADDR=0.0.0.0:9443 -e SIGILO_TLS_CERT=/run/sigilo/secret.crt -e SIGILO_TLS_KEY=/run/sigilo/secret.key \
  -e SIGILO_CLIENT_CA=/run/sigilo/ca.crt -e SIGILO_CORE_DSN_FILE=/run/sigilo/core.dsn \
  -e SIGILO_VALKEY_ADDR=sigilo-payload.sigilo.svc:6379 -e SIGILO_VALKEY_USER=lifecycle \
  -e SIGILO_VALKEY_PASSWORD_FILE=/run/sigilo/cache-runtime-password -e SIGILO_VALKEY_CA=/run/sigilo/ca.crt \
  -e SIGILO_VALKEY_CLIENT_CERT=/run/sigilo/gateway-client.crt -e SIGILO_VALKEY_CLIENT_KEY=/run/sigilo/gateway-client.key \
  --entrypoint /opt/sigilo/bin/secret-service "$SIGILO_TEST_IMAGE"
wait_for probe_image_ready "$image_core"
start_image --name "$image_gateway" -p 127.0.0.1::8443 \
  -e SIGILO_WEB_ADDR=0.0.0.0:8443 -e SIGILO_TLS_CERT=/run/sigilo/gateway.crt -e SIGILO_TLS_KEY=/run/sigilo/gateway.key \
  -e SIGILO_INTERNAL_CA=/run/sigilo/ca.crt -e SIGILO_CLIENT_CERT=/run/sigilo/gateway-client.crt \
  -e SIGILO_CLIENT_KEY=/run/sigilo/gateway-client.key -e SIGILO_SECRET_ORIGIN=https://sigilo-core.sigilo.svc:9443 \
  -e SIGILO_PUBLIC_ORIGIN=https://localhost:8443 --entrypoint /opt/sigilo/bin/gateway "$SIGILO_TEST_IMAGE"
wait_for probe_image_ready "$image_gateway"
image_port=$(docker port "$image_gateway" 8443/tcp)
image_port=${image_port##*:}
wait_for request --fail "https://127.0.0.1:$image_port/s"
docker stop -t 2 "$image_core" >/dev/null
# Readiness closes after the verified upstream disappears, while static assets still answer.
if probe_image_ready "$image_gateway" >/dev/null 2>&1; then
  printf 'Gateway readiness ignored loss of the core\n' >&2
  exit 1
fi
request --fail -o /dev/null "https://127.0.0.1:$image_port/s"
docker stop -t 2 "$image_gateway" "$image_valkey" >/dev/null
docker network disconnect "$image_network" "$pg"
docker network rm "$image_network" >/dev/null
image_core=
image_gateway=
image_valkey=
image_network=
printf 'G4: aplicação UBI e Valkey com UID arbitrário, rootfs somente leitura, TLS/mTLS e readiness verificados.\n'
