{{- define "sigilo.expose" -}}
{{- $name := printf "%s-gateway" .root.Release.Name }}
{{- $cfg := .root.Values.exposure }}
{{- if eq .type "route" }}
---
apiVersion: route.openshift.io/v1
kind: Route
metadata:
  name: {{ $name }}
spec:
  host: {{ .host | quote }}
  to:
    kind: Service
    name: {{ $name }}
  port:
    targetPort: https
  tls:
    termination: {{ $cfg.route.termination }}
    {{- if eq $cfg.route.termination "reencrypt" }}
    destinationCACertificate: |-
      {{- required "reencrypt requires exposure.route.destinationCA" (trim $cfg.route.destinationCA) | nindent 6 }}
    {{- else if $cfg.route.destinationCA }}
      {{- fail "destinationCA requires exposure.route.termination=reencrypt" }}
    {{- end }}
    insecureEdgeTerminationPolicy: Redirect
{{- else if eq .type "ingress" }}
{{- $traefik := eq $cfg.ingress.controller "traefik" }}
{{- if and (not $traefik) (or $cfg.ingress.tlsSecretName $cfg.ingress.serversTransport) }}
  {{- fail "HAProxy passthrough uses the certificate of the Sigilo gateway" }}
{{- end }}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ $name }}
  annotations:
    {{- if $traefik }}
    traefik.ingress.kubernetes.io/router.tls: "true"
    {{- else }}
    haproxy.org/ssl-passthrough: "true"
    {{- end }}
spec:
  ingressClassName: {{ required "set exposure.ingress.className" $cfg.ingress.className | quote }}
  tls:
    - hosts: [{{ .host | quote }}]
      {{- if $traefik }}
      secretName: {{ required "Traefik requires exposure.ingress.tlsSecretName" $cfg.ingress.tlsSecretName | quote }}
      {{- end }}
  rules:
    - host: {{ .host | quote }}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: {{ $name }}
                port: {number: 8443}
{{- else if eq .type "gateway" }}
---
apiVersion: gateway.networking.k8s.io/v1
kind: TLSRoute
metadata:
  name: {{ $name }}
spec:
  parentRefs:
    - name: {{ required "set exposure.gateway.name" $cfg.gateway.name | quote }}
      namespace: {{ default .root.Release.Namespace $cfg.gateway.namespace | quote }}
      sectionName: {{ required "set exposure.gateway.sectionName to the TLS passthrough listener" $cfg.gateway.sectionName | quote }}
  hostnames: [{{ .host | quote }}]
  rules:
    - backendRefs:
        - name: {{ $name }}
          port: 8443
{{- end }}
{{- end }}
