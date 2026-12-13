# Sigilo

Compartilhamento de segredos de uso único com cifra no cliente. O chart 0.2.0 instala a aplicação 1.0.0 para Linux AMD64 em Kubernetes ou OpenShift. Os dois Valkeys guardam dados somente em memória. O PostgreSQL externo mantém metadados e estados de autorização.

## Antes de instalar

Use um namespace dedicado. O chart aplica uma NetworkPolicy de negação padrão ao namespace inteiro. O CNI deve aplicar políticas de entrada e saída. Prepare o PostgreSQL primário com migrações e papéis separados, o provedor de identidade, os certificados e a autoridade externa que mantém `lease.json` no ConfigMap `sigilo-active-lease`. O chart não cria essas dependências.

Provisione fora do Helm quatro Secrets distintos. Os arquivos são montados em `/run/sigilo`.

| Secret | Arquivos |
| --- | --- |
| `sigilo-gateway-files` | `server.crt`, `server.key`, `core-ca.crt`, `core-client.crt`, `core-client.key`, `auth.json` e arquivos referenciados pelo provedor |
| `sigilo-core-files` | `server.crt`, `server.key`, `gateway-ca.crt`, `core.dsn`, CA do banco, `cache-password`, `cache-ca.crt`, `cache-client.crt`, `cache-client.key` |
| `sigilo-payload-files` e `sigilo-sessions-files` | `server.crt`, `server.key`, `client-ca.crt` e `users.acl` distintos para cada serviço |

O certificado do Gateway deve cobrir o nome público em passthrough. Para a release `sigilo` no namespace `sigilo`, o certificado do núcleo deve cobrir `sigilo-core.sigilo.svc` e o certificado cliente do Gateway deve incluir `spiffe://sigilo.test/gateway`. Configure DNS, seletores do PostgreSQL e saída HTTPS para o IdP. Mantenha certificados validados e credenciais fora dos valores.

## Instalação por OCI

Após a publicação, confira a assinatura do digest OCI com Cosign 3. Use o digest e a versão indicados pelo job de publicação. Defina `CHART_DIGEST` no formato `sha256:…`.

```bash
repo=ghcr.io/alexeiev/charts/sigilo
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/chart-v0.2.0 \
  "$repo@${CHART_DIGEST:?}"
```

Após validar a assinatura e preparar os serviços externos, use um único arquivo local com os ajustes do ambiente. O chart contém apenas um `values.yaml`.

```bash
helm upgrade --install sigilo "oci://$repo@$CHART_DIGEST" -n sigilo \
  -f "$HOME/sigilo.yaml" --reset-values --wait --timeout 10m
```

## OpenShift

```yaml
global:
  platform: openshift
  host: sigilo
```

O nome curto usa o domínio de aplicações do cluster. Se `host` ficar vazio, o prefixo será o nome da release. O instalador precisa de `get` sobre `ingresses.config.openshift.io/cluster`. O Helm consulta primeiro `spec.appsDomain` e depois `spec.domain`. Com `apps.example.org`, a Route e a origem pública usam `sigilo.apps.example.org`. Não é adicionado um sufixo de namespace. Use um nome exclusivo por ambiente.

Para GitOps, renderização local ou falta dessa permissão, informe `global.appsDomain` junto ao nome curto ou informe um FQDN em `global.host`. O FQDN explícito tem precedência. Sem um domínio válido, a instalação falha. A Route usa passthrough por padrão. Para reencrypt, forneça `exposure.route.termination: reencrypt` e a CA de destino em `exposure.route.destinationCA`.

## Kubernetes

Sem ajustes, o chart cria serviços internos sem entrada externa e usa a origem do Service do Gateway. Para publicar, escolha um dos exemplos. Ajuste o namespace e os seletores aos pods que efetivamente encaminham o tráfego.

**Ingress com HAProxy Technologies e TLS passthrough**

```yaml
global:
  platform: kubernetes
  host: sigilo.example.org
exposure:
  type: ingress
  ingress:
    className: haproxy
    controller: haproxy
network:
  ingress:
    namespace: haproxy-controller
```

**Ingress com Traefik e HTTPS até o Gateway**

```yaml
global:
  host: sigilo.example.org
exposure:
  type: ingress
  ingress:
    className: traefik
    controller: traefik
    tlsSecretName: sigilo-edge-tls
    serversTransport: sigilo-verified@kubernetescrd
network:
  ingress:
    namespace: traefik
```

Prepare o Secret TLS da borda e o ServersTransport com SNI correto, CA confiável e validação TLS ativa. O exemplo referencia o recurso `verified` no namespace `sigilo`. Restrinja o acesso a HTTPS no controlador.

**Gateway API com TLSRoute v1**

```yaml
global:
  host: sigilo.example.org
exposure:
  type: gateway
  gateway:
    name: edge
    namespace: infrastructure
    sectionName: sigilo-tls
network:
  ingress:
    namespace: gateway-system
```

Requer Gateway API 1.5 ou compatível, suporte a TLSRoute v1 e um listener TLS em passthrough que permita rotas do namespace da aplicação. Confira `Accepted` e `ResolvedRefs`. O namespace dos pods do controlador pode diferir do namespace do Gateway.

## Migração de 0.1.4

Use `--reset-values` e um arquivo revisado. O schema rejeita chaves antigas. Se você já usa OpenShift, defina explicitamente `global.platform: openshift` e preserve o FQDN existente. Confira o diff antes da atualização.

| Propriedade anterior | Propriedade atual |
| --- | --- |
| `originHost` | `global.host` |
| `appImage`, `storeImage` | `images.app`, `images.valkey` |
| `replicas`, `pdb` | `application.replicas`, `application.pdb` |
| `route.enabled` | `exposure.type` com `route` ou `none` |
| `route.routerNamespace`, `route.destinationCA` | `network.ingress.namespace`, `exposure.route.destinationCA` com terminação explícita |
| `postgres`, `dns`, `identityEgressCIDRs` | `postgresql`, `network.dns`, `network.identityEgressCIDRs` |
| `credentials`, `leaseConfigMap` | `security.secrets`, `security.leaseConfigMap` |
| `devIdentityAdministration` | `development.identityAdministration` apenas em laboratório |
| `values-sno.yaml` | `application.pdb.enabled: false` no OpenShift de nó único |

Ajuste recursos em `application.resources`, os limites dos stores em `valkey.payload.maxMemoryMi` e `valkey.sessions.maxMemoryMi` e as regras de monitoramento em `observability.enabled`. A substituição de um Valkey perde os dados voláteis. A estratégia `OnDelete` exige uma janela controlada. Não restaure conteúdo nem reative links antigos.

Licença GPL-3.0.
