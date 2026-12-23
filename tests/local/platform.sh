#!/usr/bin/env bash
set -euo pipefail
umask 077

root=$(cd "$(dirname "$0")/../.." && pwd -P)
tmp=$(mktemp -d /tmp/sigilo-platform.XXXXXX)
cluster="sigilo-g4-$(printf '%s' "${tmp##*.}" | tr '[:upper:]' '[:lower:]')"
cleanup_platform() {
  if [[ -n ${account_forward_pid:-} ]]; then kill "$account_forward_pid" 2>/dev/null || true; fi
  if [[ -n ${emulation_labels_pid:-} ]]; then kill "$emulation_labels_pid" 2>/dev/null || true; fi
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
external=postgres.enabled=false
openshift_postgres=postgres.podSecurityContext.fsGroup=null,postgres.securityContext.runAsUser=null,postgres.securityContext.runAsGroup=null
helm lint "$chart" --strict --set "$openshift,$openshift_postgres,application.pdb.enabled=false"
helm package "$chart" -d "$tmp" >/dev/null
package=("$tmp"/sigilo-*.tgz)
tar -xf "${package[0]}" -C "$tmp" sigilo/values-kind.yaml sigilo/values-openshift.yaml sigilo/values-kubernetes.yaml
if [[ -n "${SIGILO_CHART_OUTPUT:-}" ]]; then
  mkdir -p "$SIGILO_CHART_OUTPUT"
  cp "${package[0]}" "$SIGILO_CHART_OUTPUT/"
fi
render() { helm template sigilo "${package[0]}" --namespace "$namespace" "$@"; }
render --set "$openshift,$external" > "$tmp/all.yaml"
render --set "$openshift,$external,application.pdb.enabled=false" > "$tmp/sno.yaml"
render --set "$openshift,$external,global.host=custom,exposure.route.termination=reencrypt,exposure.route.destinationCA=test-ca" > "$tmp/reencrypt.yaml"
render --set "$external,global.platform=openshift,global.host=full.example.net" > "$tmp/full.yaml"
render --set "$external" > "$tmp/kubernetes.yaml"
render -f "$tmp/sigilo/values-kind.yaml" > "$tmp/postgres.yaml"
render -f "$tmp/sigilo/values-openshift.yaml" --set application.pdb.enabled=false > "$tmp/postgres-ocp.yaml"
render --set "$openshift,$external,network.ingress.namespace=custom-router,network.ingress.podLabels.app=router" > "$tmp/custom-router.yaml"
render -f "$tmp/sigilo/values-openshift.yaml" --set networkPolicy.enabled=false > "$tmp/policies-disabled.yaml"
edge=global.host=external.example.org,network.ingress.namespace=controllers
render -f "$tmp/sigilo/values-kubernetes.yaml" > "$tmp/ingress.yaml"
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
const routerIngress = docs => resource(docs, 'NetworkPolicy', 'sigilo-router').spec.ingress;
assert.deepEqual(routerIngress(bundledOpenShift), [{
  from: [{namespaceSelector: {matchLabels: {'policy-group.network.openshift.io/ingress': ''}}}],
  ports: [{protocol: 'TCP', port: 8443}],
}]);
assert.deepEqual(routerIngress(readResources('custom-router.yaml'))[0].from, [{
  namespaceSelector: {matchLabels: {'kubernetes.io/metadata.name': 'custom-router'}},
  podSelector: {matchLabels: {app: 'router'}},
}]);
const withoutPolicies = readResources('policies-disabled.yaml');
assert.equal(withoutPolicies.some(r => r.kind === 'NetworkPolicy'), false);
assert.ok(resource(withoutPolicies, 'StatefulSet', 'sigilo-postgres'));
assert.ok(resource(withoutPolicies, 'Route'));
const gatewayPod = docs => resource(docs, 'Deployment').spec.template.spec;
const gatewayEnv = docs => new Map(gatewayPod(docs).containers[0].env.map(({name, value}) => [name, value]));
assert.equal(gatewayEnv(bundled).get('SIGILO_LOCAL_SETUP_ADDR'), '127.0.0.1:9444');
assert.equal(gatewayEnv(bundled).has('SIGILO_DEV_ADMIN_BOOTSTRAP_FILE'), false);
assert.equal(resource(bundled, 'Secret', 'sigilo-admin-setup'), undefined);
assert.deepEqual(resource(bundled, 'Service').spec.ports.find(p => p.name === 'setup'), {
  name: 'setup', port: 9444, targetPort: 9444
});
for (const exposed of [bundledOpenShift, readResources('ingress.yaml')]) {
  const setup = resource(exposed, 'Secret', 'sigilo-admin-setup');
  assert.ok(/^[A-Za-z0-9_-]{43}$/.test(Buffer.from(setup.data.key, 'base64').toString()));
  assert.ok(setup.data.key === resource(exposed, 'Secret', '00-sigilo-bootstrap-material').data['admin-key']);
  const env = gatewayEnv(exposed);
  assert.equal(env.has('SIGILO_LOCAL_SETUP_ADDR'), false);
  assert.equal(env.get('SIGILO_DEV_ADMIN_BOOTSTRAP_FILE'), '/run/sigilo-admin/key');
  const pod = gatewayPod(exposed);
  assert.equal(pod.volumes.find(v => v.name === 'dev-admin-bootstrap').secret.secretName, setup.metadata.name);
  assert.deepEqual(pod.containers[0].volumeMounts.find(v => v.name === 'dev-admin-bootstrap'), {
    name: 'dev-admin-bootstrap', mountPath: '/run/sigilo-admin', readOnly: true
  });
  assert.equal(resource(exposed, 'Service').spec.ports.some(p => p.name === 'setup'), false);
}
const databaseName = 'sigilo-postgres';
const database = resource(bundled, 'StatefulSet', databaseName);
assert.equal(resource(kube, 'StatefulSet', databaseName), undefined);
assert.equal(resource(kube, 'NetworkPolicy', databaseName+'-sigilo-ingress'), undefined);
const publishedWorkloads = bundled.filter(r => ['Deployment', 'StatefulSet', 'CronJob'].includes(r.kind));
const renderedImages = publishedWorkloads.flatMap(r => {
  const pod = (r.kind === 'CronJob' ? r.spec.jobTemplate.spec : r.spec).template.spec;
  return [...pod.containers, ...(pod.initContainers ?? [])].map(c => c.image);
});
assert.deepEqual(listedImages.sort(), [...new Set(renderedImages)].sort());
assert.equal(resource(bundled, 'Service', databaseName).spec.type, 'ClusterIP');
assert.equal(resource(bundled, 'ServiceAccount', databaseName).automountServiceAccountToken, false);
assert.equal(database.spec.replicas, 1);
assert.deepEqual(database.spec.volumeClaimTemplates[0].spec.resources.requests, {storage: '10Gi'});
assert.deepEqual(database.spec.persistentVolumeClaimRetentionPolicy, {whenDeleted:'Retain', whenScaled:'Retain'});
const databaseIngress = resource(bundled, 'NetworkPolicy', databaseName+'-sigilo-ingress').spec;
assert.deepEqual(databaseIngress.podSelector.matchLabels, database.spec.selector.matchLabels);
assert.deepEqual(databaseIngress.ingress[0].from.map(rule => rule.podSelector.matchLabels['app.kubernetes.io/component']).sort(), ['core','db-init','gateway','lease']);
for (const name of ['sigilo-core-egress','sigilo-gateway-egress']) {
  const egress = resource(bundled, 'NetworkPolicy', name).spec.egress;
  const external = resource(kube, 'NetworkPolicy', name).spec.egress;
  assert.ok(egress.some(rule => rule.to[0].podSelector?.matchLabels['app.kubernetes.io/name'] === 'postgres'));
  assert.ok(external.some(rule => rule.to[0].namespaceSelector?.matchLabels['kubernetes.io/metadata.name'] === 'sigilo-data'));
}
assert.ok(resource(bundled, 'Job', 'sigilo-db-init-1'));
assert.equal(resource(kube, 'Job', 'sigilo-db-init-1'), undefined);
assert.equal(resource(bundled, 'Secret', 'sigilo-postgres-tls').type, 'kubernetes.io/tls');
assert.equal(resource(bundledOpenShift, 'Secret', 'sigilo-postgres-tls'), undefined);
assert.equal(resource(bundledOpenShift, 'ConfigMap', 'sigilo-postgres-ca').metadata.annotations['service.beta.openshift.io/inject-cabundle'], 'true');
assert.equal(resource(bundledOpenShift, 'Service', databaseName).metadata.annotations['service.beta.openshift.io/serving-cert-secret-name'], 'sigilo-postgres-tls');
assert.equal(bundledOpenShift.some(r => r.kind === 'PodDisruptionBudget'), false);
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
assert.equal(origin(bundled), 'https://sigilo.test');
assert.equal(resource(bundledOpenShift, 'Route').spec.host, 'sigilo.apps.example.org');
const custom = readResources('reencrypt.yaml');
assert.equal(origin(custom), 'https://custom.example.invalid');
assert.equal(resource(custom, 'Route').spec.tls.destinationCACertificate, 'test-ca');
assert.equal(resource(custom, 'Route').spec.tls.insecureEdgeTerminationPolicy, 'Redirect');
assert.equal(origin(kube), 'https://sigilo-gateway.sigilo.svc');
assert.equal(kube.some(r => ['Ingress','Route','TLSRoute'].includes(r.kind) || r.metadata.name === 'sigilo-router'), false);
assert.equal(JSON.stringify(kube).includes('openshift'), false);
const dns = resource(kube, 'NetworkPolicy', 'sigilo-core-egress').spec.egress.at(-1);
assert.deepEqual(dns.to[0].podSelector.matchLabels, {'k8s-app':'kube-dns'});
assert.equal(dns.to[0].namespaceSelector.matchLabels['kubernetes.io/metadata.name'], 'kube-system');
const ingress = readResources('ingress.yaml');
assert.equal(resource(ingress, 'Ingress').metadata.annotations['haproxy.org/ssl-passthrough'], 'true');
assert.equal(resource(ingress, 'Ingress').spec.rules[0].host, 'sigilo.example.org');
assert.equal(resource(ingress, 'NetworkPolicy', 'sigilo-router').spec.ingress[0].from[0].namespaceSelector.matchLabels['kubernetes.io/metadata.name'], 'haproxy-controller');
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
  tls: { termination: 'passthrough', insecureEdgeTerminationPolicy: 'Redirect' }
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
    ? 'docker.io/ceievfa/sigilo-valkey@sha256:79ea862cb4b53da5bf57fcbc50cddd617e1980da9277c8af599ca41481796bb5'
    : 'docker.io/ceievfa/sigilo@sha256:8734b504958e471e1f8c3f181a30a0e44ba0c0e85b2c4cdd09da637bcb850087';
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
helm_cluster install sigilo "${package[0]}" --set "$external"
helm_cluster upgrade sigilo "${package[0]}" --set "$edge,$external,exposure.ingress.className=haproxy"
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
    --set "$external,global.platform=openshift,global.host=sigilo,exposure.type=none" > "$tmp/discovery"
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

# The published workload images are AMD64. Keep the network suite portable and run
# the whole installation on AMD64 CI or a kind node with AMD64 emulation enabled.
if [[ $(kube get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}') != amd64 ]]; then
  if [[ ${SIGILO_KIND_AMD64_EMULATION:-0} != 1 ]]; then
    printf 'Instalação completa em kind exige nós Linux AMD64.\n'
    exit 0
  fi
  # Kubelet periodically restores the physical architecture label.
  for image in \
    docker.io/ceievfa/sigilo@sha256:8734b504958e471e1f8c3f181a30a0e44ba0c0e85b2c4cdd09da637bcb850087 \
    docker.io/ceievfa/sigilo-valkey@sha256:79ea862cb4b53da5bf57fcbc50cddd617e1980da9277c8af599ca41481796bb5; do
    docker exec "$cluster-control-plane" ctr -n k8s.io images pull --platform linux/amd64 "$image" >/dev/null
  done
  # The emulated test node still reports ARM64 in status. Kubelet refreshes
  # the architecture label periodically, so keep the test override in place.
  (
    while kube label node "$cluster-control-plane" kubernetes.io/arch=amd64 --overwrite >/dev/null; do sleep 2; done
  ) &
  emulation_labels_pid=$!
fi
# The runtime test needs the candidate migration. Keep the published defaults
# in the package and in the rendered-manifest checks above.
app_repository=docker.io/library/sigilo-platform-candidate
app_tag="$app_repository:$cluster"
docker build --build-arg SIGILO_VERSION=dev -f "$root/containers/Containerfile" -t "$app_tag" "$root"
docker save "$app_tag" -o "$tmp/candidate.tar"
app_digest=$(tar -xOf "$tmp/candidate.tar" index.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["manifests"][0]["digest"])')
docker exec -i "$cluster-control-plane" ctr -n k8s.io images import --digests - < "$tmp/candidate.tar"
docker exec "$cluster-control-plane" ctr -n k8s.io images tag "$app_tag" "$app_repository@$app_digest"
docker image rm "$app_tag" >/dev/null

database_host=sigilo-postgres.sigilo-postgres-test.svc
kube create namespace sigilo-postgres-test
kube -n sigilo-postgres-test label namespace sigilo-postgres-test pod-security.kubernetes.io/enforce=restricted
db_kube() { kube -n sigilo-postgres-test "$@"; }
install_sigilo() {
  helm upgrade --install sigilo "${package[0]}" --kubeconfig "$tmp/kubeconfig" --namespace sigilo-postgres-test \
    --create-namespace -f "$tmp/sigilo/values-kind.yaml" \
    --set "images.app.repository=$app_repository,images.app.digest=$app_digest" --wait --wait-for-jobs "$@"
}
show_install_state() {
  db_kube get pods,job
  db_kube logs -l app.kubernetes.io/component=db-init --all-containers --prefix --tail=30
  db_kube logs deploy/sigilo-core --all-containers --prefix --tail=10
}
query_database() {
  db_kube exec sigilo-postgres-0 -c postgres -- sh -ec '
    export PGPASSWORD="$POSTGRES_PASSWORD"
    psql "$1" -v ON_ERROR_STOP=1 -Atc "$2"
  ' sh "host=$database_host hostaddr=127.0.0.1 dbname=sigilo user=postgres connect_timeout=5 sslmode=$1 sslrootcert=/run/sigilo-postgres-tls/ca.crt" "$2"
}
if ! install_sigilo --timeout 5m; then show_install_state; exit 1; fi
test "$(query_database verify-full 'SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()')" = t
if query_database disable 'SELECT 1' >"$tmp/postgres-plaintext.log" 2>&1; then
  printf 'Bundled PostgreSQL accepted plaintext TCP\n' >&2
  exit 1
fi
grep -q 'no encryption' "$tmp/postgres-plaintext.log"
generation=$(query_database verify-full 'SELECT generation FROM control.system_state')
credentials=$(db_kube get secret sigilo-postgres-auth sigilo-dev-provider-encryption -o jsonpath='{.items[*].data}' | shasum -a 256)
query_database verify-full 'CREATE TABLE chart_test (id integer PRIMARY KEY); INSERT INTO chart_test VALUES (1);'
if ! install_sigilo --timeout 5m; then show_install_state; exit 1; fi
test "$(query_database verify-full 'SELECT generation FROM control.system_state')" = "$generation"
test "$(db_kube get secret sigilo-postgres-auth sigilo-dev-provider-encryption -o jsonpath='{.items[*].data}' | shasum -a 256)" = "$credentials"
test "$(query_database verify-full 'SELECT count(*) FROM chart_test')" = 1

lease_name=sigilo-db-lease
lease_start() {
  db_kube get configmap "$lease_name" -o 'jsonpath={.data.lease\.json}' |
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("primary_started_at", ""))'
}
wait_for_new_lease() {
  local previous=$1 observed
  for _ in {1..70}; do
    observed=$(lease_start)
    if [[ -n "$observed" && "$observed" != "$previous" ]]; then return 0; fi
    sleep 2
  done
  db_kube logs -l app.kubernetes.io/component=lease --all-containers --prefix --tail=10 >&2
  return 1
}
wait_for_apps() {
  db_kube wait --for=condition=available deploy/sigilo-core deploy/sigilo-gateway --timeout=120s
}
audit_row() {
  query_database verify-full "SELECT count(*) FROM audit.auth_events WHERE provider_id='chart-lease-test'"
}
query_database verify-full "INSERT INTO audit.auth_events(provider_id,event_type) VALUES ('chart-lease-test','auth.login_denied')"
# Wait for the independent checkpoint to contain the committed audit row.
for _ in {1..45}; do
  anchors=$(db_kube get configmap "$lease_name" -o 'jsonpath={.data.checkpoint}' |
    python3 -c 'import json,sys; print(sum(a["stream"]=="auth" for a in json.load(sys.stdin)["anchors"]))')
  [[ "$anchors" == 1 ]] && break
  sleep 2
done
test "$anchors" = 1

previous=$(lease_start)
claim_uid=$(db_kube get pvc postgres-data-sigilo-postgres-0 -o 'jsonpath={.metadata.uid}')
start=$SECONDS
db_kube delete pod sigilo-postgres-0 --wait
db_kube rollout status statefulset/sigilo-postgres --timeout=120s
wait_for_new_lease "$previous"
wait_for_apps
test "$(db_kube get pvc postgres-data-sigilo-postgres-0 -o 'jsonpath={.metadata.uid}')" = "$claim_uid"
test "$(audit_row)" = 1
printf 'Kind: reinício aprovado automaticamente em %ss.\n' "$((SECONDS-start))"

# Restore a real logical backup into the test database under the operator hold.
db_kube exec sigilo-postgres-0 -c postgres -- sh -ec '
  PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -Fc -U postgres -d sigilo
' > "$tmp/database.dump"
db_kube patch configmap "$lease_name" --type=merge -p '{"data":{"hold":"true","lease.json":"{}"}}'
for deployment in sigilo-core sigilo-gateway; do
  db_kube wait --for=condition=available=false "deploy/$deployment" --timeout=120s
done
query_database verify-full 'DELETE FROM audit.auth_events; DELETE FROM chart_test;'
test "$(audit_row)" = 0
db_kube exec -i sigilo-postgres-0 -c postgres -- sh -ec '
  PGPASSWORD="$POSTGRES_PASSWORD" pg_restore --clean --if-exists --single-transaction --exit-on-error -U postgres -d sigilo
' < "$tmp/database.dump"
test "$(audit_row)" = 1
test "$(query_database verify-full 'SELECT count(*) FROM chart_test')" = 1
db_kube delete pod sigilo-postgres-0 --wait
db_kube rollout status statefulset/sigilo-postgres --timeout=120s
hold_job="sigilo-restore-hold-$SECONDS"
db_kube create job --from=cronjob/sigilo-lease "$hold_job"
db_kube wait --for=condition=failed "job/$hold_job" --timeout=75s
db_kube logs "job/$hold_job" -c snapshot | grep -F 'manual restore hold'
test "$(lease_start)" = ""
test "$(db_kube get deploy sigilo-gateway -o 'jsonpath={.status.conditions[?(@.type=="Available")].status}')" = False
# Clearing the hold alone must not issue a lease, even with a matching checkpoint.
db_kube patch configmap "$lease_name" --type=merge -p '{"data":{"hold":"false"}}'
unapproved_job="sigilo-restore-unapproved-$SECONDS"
db_kube create job --from=cronjob/sigilo-lease "$unapproved_job"
db_kube wait --for=condition=failed "job/$unapproved_job" --timeout=75s
db_kube logs "job/$unapproved_job" -c publish | grep -F 'requires fresh approval'
test "$(lease_start)" = ""

primary=$(query_database verify-full 'SELECT pg_postmaster_start_time()')
approval=$(python3 -c 'import json,sys; print(json.dumps({"data":{"hold":"false","approved-started":sys.argv[1]}}))' "$primary")
db_kube patch configmap "$lease_name" --type=merge -p "$approval"
wait_for_new_lease ""
wait_for_apps
test -z "$(db_kube get configmap "$lease_name" -o 'jsonpath={.data.approved-started}')"
test "$(audit_row)" = 1
db_kube get secret sigilo-gateway-files -o jsonpath='{.data.core-ca\.crt}' | base64 -d > "$tmp/accounts-ca.crt"
db_kube port-forward --address 127.0.0.1 service/sigilo-gateway :setup :https > "$tmp/accounts-forward.log" 2>&1 &
account_forward_pid=$!
for _ in {1..30}; do
  accounts_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) -> 8443$/\1/p' "$tmp/accounts-forward.log")
  setup_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) -> 9444$/\1/p' "$tmp/accounts-forward.log")
  if [[ -n "$accounts_port" && -n "$setup_port" ]] && curl --silent --fail --cacert "$tmp/accounts-ca.crt" \
      --connect-to "localhost:9444:127.0.0.1:$setup_port" https://localhost:9444/ >/dev/null; then break; fi
  sleep 1
done
if [[ -z "$accounts_port" || -z "$setup_port" ]]; then cat "$tmp/accounts-forward.log" >&2; exit 1; fi
python3 "$root/tests/local/local-accounts.py" "$tmp/accounts-ca.crt" "$accounts_port" "$setup_port"
helm uninstall sigilo --kubeconfig "$tmp/kubeconfig" --namespace sigilo-postgres-test
db_kube get pvc postgres-data-sigilo-postgres-0
printf 'Instalação e upgrade num comando, TLS verificado e primário recuperado com fencing.\n'
