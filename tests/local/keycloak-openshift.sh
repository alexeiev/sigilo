# Optional transport for the synthetic Keycloak fixture. The app and its stores
# still run on the test host when the transport is used through make test-keycloak.
oc_keycloak() {
  oc --context "$SIGILO_TEST_KEYCLOAK_CONTEXT" --server "$SIGILO_TEST_KEYCLOAK_API" \
    --request-timeout=25s "$@"
}

prepare_openshift_keycloak() {
  local configured_api suffix
  configured_api=$(oc config view --context "$SIGILO_TEST_KEYCLOAK_CONTEXT" --minify \
    -o jsonpath='{.clusters[0].cluster.server}')
  if [[ "${SIGILO_TEST_KEYCLOAK_API:-}" != https://* || "$configured_api" != "$SIGILO_TEST_KEYCLOAK_API" ]]; then
    printf 'OpenShift Keycloak fixture requires an explicit matching API and context.\n' >&2
    return 1
  fi
  if [[ "$(oc config view --context "$SIGILO_TEST_KEYCLOAK_CONTEXT" --minify \
    -o jsonpath='{.clusters[0].cluster.insecure-skip-tls-verify}')" == true ]]; then
    printf 'OpenShift Keycloak fixture requires API TLS verification.\n' >&2
    return 1
  fi
  suffix=$(printf '%s' "${tmp##*.}" | tr '[:upper:]' '[:lower:]')
  oc_keycloak create namespace "sigilo-kc-fixture-$suffix" >/dev/null
  keycloak_namespace="sigilo-kc-fixture-$suffix"
  oc_keycloak -n "$keycloak_namespace" create -f - >/dev/null <<'YAML'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: keycloak-fixture-deny
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
YAML
  oc_keycloak -n "$keycloak_namespace" create secret generic keycloak-fixture \
    --from-file=server.crt="$keycloak_directory/server.crt" \
    --from-file=server.key="$keycloak_directory/server.key" \
    --from-file=sigilo-local-realm.json="$keycloak_directory/sigilo-local-realm.json" >/dev/null
}

start_openshift_keycloak() {
  oc_keycloak -n "$keycloak_namespace" create -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: keycloak-fixture
  labels: {app.kubernetes.io/name: sigilo-keycloak-fixture}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    seccompProfile: {type: RuntimeDefault}
  initContainers:
    - name: prepare-home
      image: $keycloak_image
      command: [/bin/bash, -ec, 'mkdir /work/keycloak && cp -R /opt/keycloak/. /work/keycloak/ && chmod -R u+rwX /work/keycloak']
      securityContext: &restricted
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
      volumeMounts:
        - {name: home, mountPath: /work}
      resources:
        requests: {cpu: 100m, memory: 256Mi}
        limits: {cpu: "1", memory: 700Mi}
  containers:
    - name: keycloak
      image: $keycloak_image
      command: [/work/keycloak/bin/kc.sh]
      args:
        - start-dev
        - --import-realm
        - --hostname=$keycloak_origin
        - --http-enabled=false
        - --https-certificate-file=/fixture/server.crt
        - --https-certificate-key-file=/fixture/server.key
      ports: [{name: https, containerPort: 8443}]
      startupProbe:
        tcpSocket: {port: https}
        periodSeconds: 2
        failureThreshold: 40
      securityContext: *restricted
      volumeMounts:
        - {name: home, mountPath: /work}
        - {name: scratch, mountPath: /tmp}
        - {name: fixture, mountPath: /fixture, readOnly: true}
        - {name: realm, mountPath: /work/keycloak/data/import, readOnly: true}
      resources:
        requests: {cpu: 250m, memory: 640Mi}
        limits: {cpu: "2", memory: 1600Mi}
  volumes:
    - name: home
      emptyDir: {medium: Memory, sizeLimit: 384Mi}
    - name: scratch
      emptyDir: {medium: Memory, sizeLimit: 128Mi}
    - name: fixture
      secret:
        secretName: ${keycloak_tls_secret:-keycloak-fixture}
        defaultMode: 0440
        items:
          - {key: ${keycloak_tls_cert_key:-server.crt}, path: server.crt}
          - {key: ${keycloak_tls_private_key:-server.key}, path: server.key}
    - name: realm
      secret:
        secretName: keycloak-fixture
        defaultMode: 0440
        items: [{key: ${keycloak_realm_file:-sigilo-local-realm.json}, path: ${keycloak_realm_file:-sigilo-local-realm.json}}]
YAML
  if ! oc_keycloak -n "$keycloak_namespace" --request-timeout=110s \
    wait --for=condition=Ready pod/keycloak-fixture --timeout=100s >/dev/null; then
    oc_keycloak -n "$keycloak_namespace" get pod keycloak-fixture \
      -o jsonpath='{.status.phase}{" "}{.status.initContainerStatuses[*].state.terminated.reason}{" "}{.status.containerStatuses[*].state.waiting.reason}{" "}{.status.containerStatuses[*].state.terminated.reason}{"\n"}' >&2
    return 1
  fi
  local scc
  scc=$(oc_keycloak -n "$keycloak_namespace" get pod keycloak-fixture \
    -o jsonpath='{.metadata.annotations.openshift\.io/scc}')
  case "$scc" in
    restricted-v2|restricted-v3) ;;
    *) printf 'Unexpected SCC for Keycloak fixture: %s\n' "$scc" >&2; return 1 ;;
  esac
  printf 'OpenShift Keycloak fixture: SCC %s.\n' "$scc"
  if [[ "${keycloak_skip_port_forward:-no}" != yes ]]; then
    oc --context "$SIGILO_TEST_KEYCLOAK_CONTEXT" --server "$SIGILO_TEST_KEYCLOAK_API" \
      -n "$keycloak_namespace" --request-timeout=0 port-forward --address 127.0.0.1 \
      pod/keycloak-fixture "$keycloak_port:8443" >"$tmp/keycloak-port-forward.log" 2>&1 &
    keycloak_forward_pid=$!
  fi
}

stop_openshift_keycloak() {
  if [[ -n "${keycloak_forward_pid:-}" ]]; then
    kill "$keycloak_forward_pid" 2>/dev/null || true
    wait "$keycloak_forward_pid" 2>/dev/null || true
    keycloak_forward_pid=
  fi
  oc_keycloak -n "$keycloak_namespace" --request-timeout=55s delete pod keycloak-fixture \
    --wait=true --timeout=45s >/dev/null
}

cleanup_openshift_keycloak() {
  if [[ -n "${keycloak_forward_pid:-}" ]]; then
    kill "$keycloak_forward_pid" 2>/dev/null || true
    wait "$keycloak_forward_pid" 2>/dev/null || true
  fi
  if [[ -n "${keycloak_namespace:-}" ]]; then
    oc_keycloak --request-timeout=65s delete namespace "$keycloak_namespace" \
      --ignore-not-found --wait=true --timeout=55s >/dev/null ||
      printf 'OpenShift fixture cleanup requires verification for %s.\n' "$keycloak_namespace" >&2
  fi
}
