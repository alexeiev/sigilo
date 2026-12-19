{{- define "sigilo.selector" -}}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .name }}
{{- end -}}

{{- define "sigilo.podSecurity" -}}
runAsNonRoot: true
{{- if eq .Values.global.platform "kubernetes" }}
fsGroup: {{ .Values.security.fsGroup }}
{{- end }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "sigilo.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "sigilo.exposure" -}}
{{- $type := .Values.exposure.type -}}
{{- if eq $type "auto" -}}
  {{- if eq .Values.global.platform "openshift" -}}
    {{- $type = "route" -}}
  {{- else -}}
    {{- $type = ternary "ingress" "none" (ne .Values.exposure.ingress.className "") -}}
  {{- end -}}
{{- end -}}
{{- if and (eq $type "route") (ne .Values.global.platform "openshift") -}}
  {{- fail "exposure.type=route requires global.platform=openshift" -}}
{{- end -}}
{{- $type -}}
{{- end -}}

{{- define "sigilo.setupSecret" -}}
{{- printf "%s-admin-setup" .Release.Name -}}
{{- end -}}

{{- define "sigilo.host" -}}
{{- $host := .Values.global.host -}}
{{- if eq .Values.global.platform "openshift" -}}
  {{- if not (contains "." $host) -}}
    {{- $domain := .Values.global.appsDomain -}}
    {{- if not $domain -}}
      {{- $ingress := lookup "config.openshift.io/v1" "Ingress" "" "cluster" -}}
      {{- if $ingress -}}
        {{- $domain = default $ingress.spec.domain $ingress.spec.appsDomain -}}
      {{- end -}}
    {{- end -}}
    {{- $domain = required "OpenShift: set global.appsDomain or global.host (FQDN) for offline rendering or grant the installer get on ingresses.config.openshift.io/cluster" $domain -}}
    {{- $host = printf "%s.%s" (default .Release.Name $host) $domain -}}
  {{- end -}}
{{- else if .Values.global.appsDomain -}}
  {{- fail "global.appsDomain is only supported on OpenShift" -}}
{{- else if and (not $host) (eq (include "sigilo.exposure" .) "none") -}}
  {{- $host = printf "%s-gateway.%s.svc" .Release.Name .Release.Namespace -}}
{{- end -}}
{{- if or (gt (len $host) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$" $host)) -}}
  {{- fail "global.host must resolve to a valid DNS FQDN without scheme, path or port" -}}
{{- end -}}
{{- $host -}}
{{- end -}}

{{- define "sigilo.postgresName" -}}
{{- required "set postgres.fullnameOverride for the bundled database Service" .Values.postgres.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "sigilo.postgresSelector" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/name: {{ default "postgres" .Values.postgres.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "sigilo.postgresHost" -}}
{{- printf "%s.%s.svc" (include "sigilo.postgresName" .) .Release.Namespace -}}
{{- end -}}

{{- define "sigilo.postgresImage" -}}
{{- printf "%s/%s:%s" .Values.postgres.image.registry .Values.postgres.image.repository .Values.postgres.image.tag -}}
{{- end -}}

{{- define "sigilo.postgresCA" -}}
{{- if eq .Values.global.platform "openshift" -}}
configMap:
  name: {{ .Release.Name }}-postgres-ca
  items: [{key: service-ca.crt, path: ca.crt}]
{{- else -}}
secret:
  secretName: {{ (first .Values.postgres.extraSecrets).name }}
  items: [{key: ca.crt, path: ca.crt}]
{{- end -}}
{{- end -}}

{{- define "sigilo.dbDSN" -}}
{{- printf "host=%s port=5432 dbname=sigilo user=%s password=%s sslmode=verify-full sslrootcert=/run/sigilo-postgres-ca/ca.crt connect_timeout=3" (include "sigilo.postgresHost" .root) .user .password -}}
{{- end -}}

{{- define "sigilo.postgresClaim" -}}
{{- default (printf "%s-%s-0" .Values.postgres.storage.volumeName (include "sigilo.postgresName" .)) .Values.postgres.storage.persistentVolumeClaimName -}}
{{- end -}}

{{- define "sigilo.leaseClient" -}}
- name: {{ .action }}
  image: {{ .root.Values.bootstrap.leaseClientImage | quote }}
  command: ["node", "/run/sigilo-bootstrap/lease-publisher.mjs", {{ .action | quote }}]
  securityContext:
    {{- include "sigilo.containerSecurity" .root | nindent 4 }}
    {{- if eq .root.Values.global.platform "kubernetes" }}
    runAsUser: 1001
    {{- end }}
  env:
    - {name: LEASE_CONFIGMAP, value: {{ .witness | quote }}}
    - {name: POSTGRES_CLAIM, value: {{ .claim | quote }}}
  volumeMounts:
    - {name: bootstrap, mountPath: /run/sigilo-bootstrap, readOnly: true}
    - {name: work, mountPath: /run/lease-work}
    - {name: api, mountPath: /var/run/secrets/kubernetes.io/serviceaccount, readOnly: true}
{{- end -}}
