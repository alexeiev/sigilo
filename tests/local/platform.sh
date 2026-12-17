#!/usr/bin/env bash
set -euo pipefail
umask 077

root=$(cd "$(dirname "$0")/../.." && pwd -P)
tmp=$(mktemp -d /tmp/sigilo-platform.XXXXXX)
cluster="sigilo-g4-$(printf '%s' "${tmp##*.}" | tr '[:upper:]' '[:lower:]')"
cleanup_platform() {
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  find "$tmp" -depth -delete
}
trap cleanup_platform EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
namespace=sigilo
chart="$root/charts/sigilo"
node_image=kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed

helm lint "$chart" --strict
openshift=global.platform=openshift,global.appsDomain=example.invalid,observability.enabled=true
helm lint "$chart" --strict --set "$openshift,application.pdb.enabled=false"
helm package "$chart" -d "$tmp" >/dev/null
package=("$tmp"/sigilo-*.tgz)
if [[ -n "${SIGILO_CHART_OUTPUT:-}" ]]; then
  mkdir -p "$SIGILO_CHART_OUTPUT"
  cp "${package[0]}" "$SIGILO_CHART_OUTPUT/"
fi
render() { helm template sigilo "${package[0]}" --namespace "$namespace" "$@"; }
render --set "$openshift" > "$tmp/all.yaml"
render --set "$openshift,application.pdb.enabled=false" > "$tmp/sno.yaml"
render --set "$openshift,global.host=custom,exposure.route.termination=reencrypt,exposure.route.destinationCA=test-ca" > "$tmp/reencrypt.yaml"
render --set global.platform=openshift,global.host=full.example.net > "$tmp/full.yaml"
render > "$tmp/kubernetes.yaml"
render --set postgres.enabled=true > "$tmp/postgres.yaml"
render --set "$openshift,postgres.enabled=true,postgres.podSecurityContext.fsGroup=null,postgres.securityContext.runAsUser=null,postgres.securityContext.runAsGroup=null" > "$tmp/postgres-ocp.yaml"
edge=global.host=external.example.org,network.ingress.namespace=controllers
render --set "$edge,exposure.ingress.className=haproxy" > "$tmp/ingress.yaml"
render --set "$edge,exposure.ingress.className=traefik,exposure.ingress.controller=traefik,exposure.ingress.tlsSecretName=edge-tls,exposure.ingress.serversTransport=validated@file" > "$tmp/traefik.yaml"
render --set "$edge,exposure.type=gateway,exposure.gateway.name=edge,exposure.gateway.sectionName=tls" > "$tmp/tls.yaml"
for invalid in global.platform=openshift global.platform=unknown exposure.type=route \
  global.host=https://invalid.example application.replicas=0 valkey.payload.maxMemoryMi=0 \
  security.secrets.core=sigilo-gateway-files originHost=old.example \
  "$edge,exposure.type=gateway" "$edge,exposure.type=ingress" \
  "$edge,exposure.ingress.className=traefik,exposure.ingress.controller=traefik" \
  "$openshift,exposure.route.termination=reencrypt" images.app.repository=repo/name:latest; do
  if render --set "$invalid" >/dev/null 2>&1; then
    echo "Unexpectedly accepted $invalid" >&2
    exit 1
  fi
done
for key in images.app images.valkey; do
  for value in '' latest sha256:abcd; do
    if helm template sigilo "$chart" --namespace "$namespace" --set-string "$key.digest=$value" >/dev/null 2>&1; then
      printf 'Chart accepted an invalid digest for %s\n' "$key" >&2
      exit 1
    fi
  done
done

(
  cd "$root/frontend"
  node --input-type=module - "$tmp" <<'JS'
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { parseAllDocuments, stringify } from 'yaml';

const root = process.argv[2];
function readResources(file) {
  return parseAllDocuments(readFileSync(root + '/' + file, 'utf8')).map(doc => {
    assert.equal(doc.errors.length, 0);
    return doc.toJS();
  });
}

const standard = readResources('all.yaml');
const kube = readResources('kubernetes.yaml');
const chart = parseAllDocuments(readFileSync('../charts/sigilo/Chart.yaml', 'utf8'))[0].toJS();
const listedImages = parseAllDocuments(chart.annotations['artifacthub.io/images'])[0].toJS().map(i => i.image);
const resource = (docs, kind, name = 'sigilo-gateway') => docs.find(r => r.kind === kind && r.metadata.name === name);
const bundled = readResources('postgres.yaml');
const bundledOpenShift = readResources('postgres-ocp.yaml');
const databaseName = 'sigilo-postgres';
const database = resource(bundled, 'StatefulSet', databaseName);
assert.equal(resource(kube, 'StatefulSet', databaseName), undefined);
assert.equal(resource(kube, 'NetworkPolicy', databaseName+'-sigilo-ingress'), undefined);
assert.deepEqual(listedImages.sort(), [...new Set(bundled.filter(r => ['Deployment', 'StatefulSet'].includes(r.kind))
  .map(r => r.spec.template.spec.containers[0].image))].sort());
assert.equal(resource(bundled, 'Service', databaseName).spec.type, 'ClusterIP');
assert.equal(resource(bundled, 'ServiceAccount', databaseName).automountServiceAccountToken, false);
assert.equal(database.spec.replicas, 1);
assert.deepEqual(database.spec.volumeClaimTemplates[0].spec.resources.requests, {storage: '10Gi'});
assert.deepEqual(database.spec.persistentVolumeClaimRetentionPolicy, {whenDeleted:'Retain', whenScaled:'Retain'});
const databaseIngress = resource(bundled, 'NetworkPolicy', databaseName+'-sigilo-ingress').spec;
assert.deepEqual(databaseIngress.podSelector.matchLabels, database.spec.selector.matchLabels);
assert.deepEqual(databaseIngress.ingress[0].from.map(rule => rule.podSelector.matchLabels['app.kubernetes.io/component']).sort(), ['core','gateway']);
for (const name of ['sigilo-core-egress','sigilo-gateway-egress']) {
  const egress = resource(bundled, 'NetworkPolicy', name).spec.egress;
  const external = resource(kube, 'NetworkPolicy', name).spec.egress;
  assert.ok(egress.some(rule => rule.to[0].podSelector?.matchLabels['app.kubernetes.io/name'] === 'postgres'));
  assert.ok(external.some(rule => rule.to[0].namespaceSelector?.matchLabels['kubernetes.io/metadata.name'] === 'sigilo-data'));
}
const ocpDatabase = resource(bundledOpenShift, 'StatefulSet', databaseName).spec.template.spec;
assert.equal(ocpDatabase.securityContext.fsGroup, undefined);
for (const container of [...ocpDatabase.containers, ...ocpDatabase.initContainers]) {
  assert.equal(container.securityContext.runAsUser, undefined);
  assert.equal(container.securityContext.runAsGroup, undefined);
  assert.equal(container.securityContext.allowPrivilegeEscalation, false);
}
const origin = docs => resource(docs, 'Deployment').spec.template.spec.containers[0].env.find(v => v.name === 'SIGILO_PUBLIC_ORIGIN').value;
assert.equal(origin(standard), 'https://sigilo.example.invalid');
assert.equal(origin(readResources('full.yaml')), 'https://full.example.net');
const custom = readResources('reencrypt.yaml');
assert.equal(origin(custom), 'https://custom.example.invalid');
assert.equal(resource(custom, 'Route').spec.tls.destinationCACertificate, 'test-ca');
assert.equal(origin(kube), 'https://sigilo-gateway.sigilo.svc');
assert.equal(kube.some(r => ['Ingress','Route','TLSRoute'].includes(r.kind) || r.metadata.name === 'sigilo-router'), false);
assert.equal(JSON.stringify(kube).includes('openshift'), false);
const dns = resource(kube, 'NetworkPolicy', 'sigilo-core-egress').spec.egress.at(-1);
assert.deepEqual(dns.to[0].podSelector.matchLabels, {'k8s-app':'kube-dns'});
assert.equal(dns.to[0].namespaceSelector.matchLabels['kubernetes.io/metadata.name'], 'kube-system');
const ingress = readResources('ingress.yaml');
assert.equal(resource(ingress, 'Ingress').metadata.annotations['haproxy.org/ssl-passthrough'], 'true');
assert.equal(resource(ingress, 'Ingress').spec.rules[0].host, 'external.example.org');
assert.equal(resource(ingress, 'NetworkPolicy', 'sigilo-router').spec.ingress[0].from[0].namespaceSelector.matchLabels['kubernetes.io/metadata.name'], 'controllers');
const traefik = readResources('traefik.yaml');
assert.equal(resource(traefik, 'Service').metadata.annotations['traefik.ingress.kubernetes.io/service.serversscheme'], 'https');
assert.equal(resource(traefik, 'Ingress').spec.tls[0].secretName, 'edge-tls');
const tls = resource(readResources('tls.yaml'), 'TLSRoute');
assert.equal(tls.spec.parentRefs[0].sectionName, 'tls');
assert.equal(tls.spec.rules[0].backendRefs[0].port, 8443);
assert.deepEqual(tls.spec.hostnames, ['external.example.org']);
const resources = readResources('sno.yaml');
const isPdb = resource => resource.kind === 'PodDisruptionBudget';
assert.deepEqual(standard.filter(isPdb).map(resource => resource.metadata.name).sort(), ['sigilo-core', 'sigilo-gateway']);
assert.equal(resources.some(isPdb), false);
assert.deepEqual(resources, standard.filter(resource => !isPdb(resource)));
const routes = resources.filter(r => r.kind === 'Route');
assert.equal(routes.length, 1);
assert.deepEqual(routes[0].spec, {
  host: 'sigilo.example.invalid',
  to: { kind: 'Service', name: 'sigilo-gateway' },
  port: { targetPort: 'https' },
  tls: { termination: 'passthrough', insecureEdgeTerminationPolicy: 'None' }
});
const alerts = resources.find(r => r.kind === 'PrometheusRule');
assert.equal(alerts.spec.groups[0].rules.length, 2);
writeFileSync(root + '/alerts.yaml', stringify(alerts.spec));
const deny = resources.find(r => r.kind === 'NetworkPolicy' && r.metadata.name === 'sigilo-default-deny');
assert.deepEqual(deny.spec, { podSelector: {}, policyTypes: ['Ingress', 'Egress'] });
assert.equal(resources.some(r => r.kind === 'Secret' || r.kind === 'PersistentVolumeClaim'), false);

for (const r of resources.filter(r => ['Deployment', 'StatefulSet'].includes(r.kind))) {
  assert.equal(r.spec.template.spec.securityContext.fsGroup, undefined);
}
const workloads = kube.filter(r => ['Deployment', 'StatefulSet'].includes(r.kind));
assert.equal(workloads.length, 4);
for (const workload of workloads) {
  const {metadata, spec} = workload.spec.template;
  assert.equal(spec.automountServiceAccountToken, false);
  assert.equal(spec.securityContext.runAsUser, undefined);
  assert.equal(spec.securityContext.fsGroup, 1001);
  const container = spec.containers[0];
  const expectedImage = workload.kind === 'StatefulSet'
    ? 'docker.io/ceievfa/sigilo-valkey@sha256:94f2e60aa4ad72a35a17a34e1cdb94bc05ae89573597736435bdf31ec1105de2'
    : 'docker.io/ceievfa/sigilo@sha256:bf38cb20b528587f49537e365c1615d8fcff3ad8cdeaf770eb7a8a52917cad60';
  assert.equal(container.image, expectedImage);
  assert.equal(container.securityContext.readOnlyRootFilesystem, true);
  if (workload.kind === 'StatefulSet') {
    assert.equal(workload.spec.replicas, 1);
    assert.equal(workload.spec.volumeClaimTemplates, undefined);
    assert.equal(spec.volumes.find(v => v.name === 'volatile').emptyDir.medium, 'Memory');
    const config = kube.find(r => r.kind === 'ConfigMap' && r.metadata.name === workload.metadata.name);
    for (const setting of ['port 0', 'tls-auth-clients yes', 'appendonly no', 'save ""', 'maxmemory-policy noeviction']) {
      assert.ok(config.data['valkey.conf'].split('\n').includes(setting));
    }
  }
  writeFileSync(root + '/' + workload.metadata.name + '.json', JSON.stringify({
    apiVersion: 'v1', kind: 'Pod',
    metadata: { name: workload.metadata.name, labels: metadata.labels },
    spec
  }));
}
writeFileSync(root + '/policies.json', JSON.stringify({
  apiVersion: 'v1', kind: 'List',
  items: kube.filter(r => r.kind === 'NetworkPolicy')
}));
for (const [component, port] of Object.entries({gateway: 8443, core: 9443, payload: 6379, sessions: 6379, intruder: 8443})) {
  const name = 'network-' + component;
  writeFileSync(root + '/' + name + '.json', JSON.stringify({
    apiVersion: 'v1', kind: 'Pod',
    metadata: {
      name,
      labels: {'app.kubernetes.io/instance': 'sigilo', 'app.kubernetes.io/component': component, 'sigilo-test': 'network'}
    },
    spec: {
      automountServiceAccountToken: false,
      securityContext: {runAsNonRoot: true, runAsUser: 1000830000, seccompProfile: {type: 'RuntimeDefault'}},
      containers: [{
        name: 'tcp',
        image: 'docker.io/library/node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c',
        // The kubelet TCP readiness check can close before reading the reply.
        command: ['node', '-e', `
          require('node:net').createServer(socket => {
            socket.on('error', error => {
              if (!['ECONNRESET', 'EPIPE'].includes(error.code)) throw error;
            });
            socket.end('sigilo-test');
          }).listen(${port}, '0.0.0.0');
        `],
        readinessProbe: {tcpSocket: {port}},
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ['ALL']}}
      }]
    }
  }));
}
const unsafe = JSON.parse(readFileSync(root + '/sigilo-core.json'));
unsafe.metadata.name = 'sigilo-negative-admission';
unsafe.spec.containers[0].securityContext.privileged = true;
unsafe.spec.containers[0].securityContext.allowPrivilegeEscalation = true;
writeFileSync(root + '/negative.json', JSON.stringify(unsafe));
JS
)

if [[ -n "${SIGILO_PROMTOOL:-}" ]]; then
  "$SIGILO_PROMTOOL" check rules "$tmp/alerts.yaml"
fi
kind create cluster --name "$cluster" --kubeconfig "$tmp/kubeconfig" --image "$node_image" --wait 55s
kube() { kubectl --kubeconfig "$tmp/kubeconfig" "$@"; }
# Exercise actual Helm installation without starting pods that need operator credentials.
kube create namespace chart-test
kube -n chart-test create quota no-workloads --hard=pods=0
helm_cluster() { helm "$@" --kubeconfig "$tmp/kubeconfig" --namespace chart-test; }
helm_cluster install sigilo "${package[0]}"
helm_cluster upgrade sigilo "${package[0]}" --set "$edge,exposure.ingress.className=haproxy"
kube -n chart-test get ingress sigilo-gateway
helm_cluster uninstall sigilo
# Minimal, isolated OpenShift discovery fixture. Only the installer reads the resource.
kube apply -f - <<'YAML'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: ingresses.config.openshift.io}
spec:
  group: config.openshift.io
  scope: Cluster
  names: {kind: Ingress, plural: ingresses, singular: ingress}
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              properties:
                domain: {type: string}
                appsDomain: {type: string}
YAML
kube wait --for=condition=Established crd/ingresses.config.openshift.io --timeout=30s
kube apply -f - <<'YAML'
apiVersion: config.openshift.io/v1
kind: Ingress
metadata: {name: cluster}
spec: {domain: apps.example.test, appsDomain: custom.example.test}
YAML
check_domain() {
  helm_cluster install discovery "${package[0]}" --dry-run=server \
    --set global.platform=openshift,global.host=sigilo,exposure.type=none > "$tmp/discovery"
  grep -F "SIGILO_PUBLIC_ORIGIN, value: \"https://sigilo.$1\"" "$tmp/discovery"
}
check_domain custom.example.test
kube patch ingresses.config.openshift.io cluster --type=merge -p '{"spec":{"appsDomain":""}}'
check_domain apps.example.test
kube create namespace "$namespace"
kube label namespace "$namespace" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=v1.36
# The referenced ServiceAccounts must exist for direct Pod admission.
for role in gateway core payload sessions; do
  kube -n "$namespace" create serviceaccount "sigilo-$role"
done
kube -n "$namespace" apply --server-side --dry-run=server -f "$tmp/kubernetes.yaml"
for role in gateway core payload sessions; do
  kube -n "$namespace" create --dry-run=server -f "$tmp/sigilo-$role.json"
done
if kube -n "$namespace" create --dry-run=server -f "$tmp/negative.json" > "$tmp/denied.log" 2>&1; then
  printf 'Restricted admission accepted a privileged Pod\n' >&2
  exit 1
fi
grep -q 'violates PodSecurity "restricted' "$tmp/denied.log" || { cat "$tmp/denied.log" >&2; exit 1; }
printf 'Plataforma: dois PDBs no padrão, nenhum no perfil SNO, Route passthrough e admissão restricted dos quatro Pods em kind.\n'

for role in gateway core payload sessions intruder; do
  kube -n "$namespace" create -f "$tmp/network-$role.json"
done
kube -n "$namespace" wait --for=condition=Ready pod --selector=sigilo-test=network --timeout=90s
pod_ip() { kube -n "$namespace" get "pod/network-$1" -o jsonpath='{.status.podIP}'; }
core_ip=$(pod_ip core)
payload_ip=$(pod_ip payload)
sessions_ip=$(pod_ip sessions)
# Require an explicit result from inside the Pod. An exec error is never a deny.
probe() {
  local expected=$1 source=$2 address=$3 port=$4 attempt result
  for attempt in {1..10}; do
    if result=$(kube -n "$namespace" exec "network-$source" -- node -e '
      const client = require("node:net").connect({host: process.argv[1], port: Number(process.argv[2])});
      function finish(result) {
        client.destroy();
        console.log(result);
      }
      client.setTimeout(1500);
      client.on("connect", () => client.setTimeout(1500));
      client.on("data", data => finish(data.toString() === "sigilo-test" ? "allowed" : "invalid"));
      client.on("timeout", () => finish(client.connecting ? "blocked" : "invalid"));
      client.on("error", err => finish(["ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH"].includes(err.code) ? "blocked" : err.code));
    ' "$address" "$port"); then
      if [[ "$result" == "$expected" || ( "$expected" == converged && "$result" == blocked ) ]]; then return 0; fi
      # Never retry a successful unauthorized connection after convergence.
      if [[ "$result" == invalid || ( "$result" == allowed && "$expected" == blocked ) ]]; then break; fi
    else
      result=exec-failed
    fi
    sleep 1
  done
  printf 'Network check %s to port %s: expected %s, got %s\n' "$source" "$port" "$expected" "$result" >&2
  return 1
}
for endpoint in "$core_ip 9443" "$payload_ip 6379" "$sessions_ip 6379"; do
  read -r address port <<< "$endpoint"
  probe allowed intruder "$address" "$port"
done
kube -n "$namespace" apply -f "$tmp/policies.json"
probe converged intruder "$core_ip" 9443
probe allowed gateway "$core_ip" 9443
probe allowed gateway "$sessions_ip" 6379
probe allowed core "$payload_ip" 6379
probe blocked intruder "$core_ip" 9443
probe blocked intruder "$payload_ip" 6379
probe blocked gateway "$payload_ip" 6379
probe blocked core "$sessions_ip" 6379
printf 'G4: em kind, políticas aplicadas permitiram pares autorizados e bloquearam tráfego cruzado e intruso.\n'

# Exercise the packaged dependency with real TLS and a database on a retained PVC.
kube create namespace sigilo-postgres-test
kube label namespace sigilo-postgres-test pod-security.kubernetes.io/enforce=restricted
database_host=sigilo-postgres.sigilo-postgres-test.svc
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj '/CN=Sigilo platform test CA' -keyout "$tmp/pg-ca.key" -out "$tmp/pg-ca.crt" >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=$database_host" -keyout "$tmp/pg.key" -out "$tmp/pg.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$database_host" > "$tmp/pg.ext"
openssl x509 -req -in "$tmp/pg.csr" -CA "$tmp/pg-ca.crt" -CAkey "$tmp/pg-ca.key" -CAcreateserial \
  -days 1 -extfile "$tmp/pg.ext" -out "$tmp/pg.crt" >/dev/null 2>&1
openssl rand -hex 32 | tr -d '\n' > "$tmp/pg-password"
kube -n sigilo-postgres-test create secret generic sigilo-postgres-auth \
  --from-file=POSTGRES_PASSWORD="$tmp/pg-password"
kube -n sigilo-postgres-test create secret generic sigilo-postgres-tls \
  --from-file=tls.key="$tmp/pg.key" --from-file=tls.crt="$tmp/pg.crt" --from-file=ca.crt="$tmp/pg-ca.crt"
helm install sigilo "${package[0]}" --kubeconfig "$tmp/kubeconfig" --namespace sigilo-postgres-test \
  --set postgres.enabled=true
db_kube() { kube -n sigilo-postgres-test "$@"; }
wait_database() {
  if ! db_kube rollout status statefulset/sigilo-postgres --timeout=120s; then
    db_kube describe pod sigilo-postgres-0
    db_kube logs sigilo-postgres-0 -c postgres
    return 1
  fi
}
# The test connects to the local TCP socket while verifying the Service DNS in the TLS certificate.
query_database() {
  db_kube exec sigilo-postgres-0 -c postgres -- sh -ec '
    export PGPASSWORD="$POSTGRES_PASSWORD"
    psql "$1" -v ON_ERROR_STOP=1 -Atc "$2"
  ' sh "host=$database_host hostaddr=127.0.0.1 dbname=sigilo user=postgres connect_timeout=5 sslmode=$1 sslrootcert=/run/sigilo-postgres-tls/ca.crt" "$2"
}
wait_database
test "$(query_database verify-full 'SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()')" = t
if query_database disable 'SELECT 1' >"$tmp/postgres-plaintext.log" 2>&1; then
  printf 'Bundled PostgreSQL accepted plaintext TCP\n' >&2
  exit 1
fi
query_database verify-full 'CREATE TABLE chart_test (id integer PRIMARY KEY); INSERT INTO chart_test VALUES (1);'
db_kube delete pod sigilo-postgres-0 --wait
wait_database
test "$(query_database verify-full 'SELECT count(*) FROM chart_test')" = 1
helm uninstall sigilo --kubeconfig "$tmp/kubeconfig" --namespace sigilo-postgres-test
db_kube get pvc postgres-data-sigilo-postgres-0
printf 'PostgreSQL integrado: TLS validado, TCP sem TLS recusado e dados preservados após troca do pod.\n'
