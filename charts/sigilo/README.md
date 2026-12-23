# Sigilo

O Sigilo permite enviar uma senha, um token ou outra credencial sem deixar o seu conteúdo no histórico do e-mail ou do chat. Envie um link temporário. O destinatário pode revelar o segredo uma vez, com autenticação quando o remetente a exigir. O navegador ou o `sigiloctl` cifra o conteúdo antes de o enviar ao servidor.

O chart instala a aplicação e um PostgreSQL dedicado no mesmo namespace. O PostgreSQL guarda o estado dos links e a auditoria. Dois Valkeys mantêm em memória os segredos cifrados e as sessões, separadamente. Também pode usar um [PostgreSQL externo](#usar-um-postgresql-externo).

## Instalação

Escolha o ficheiro de `values` para o seu ambiente.

| Plataforma | Ficheiro | Acesso |
| --- | --- | --- |
| [kind para testes](#kind-para-testes) | [values-kind.yaml](values-kind.yaml) | Port-forward do Service do Gateway |
| [OpenShift](#openshift) | [values-openshift.yaml](values-openshift.yaml) | Route com redirecionamento de HTTP para HTTPS |
| [Kubernetes](#kubernetes) | [values-kubernetes.yaml](values-kubernetes.yaml) | Ingress HTTPS ou port-forward sem Ingress |

Use Helm, `kubectl` ou `oc` e nós **Linux AMD64** com acesso ao Docker Hub. Por padrão, o chart usa NetworkPolicies com negação de tráfego em todo o namespace. Use um namespace dedicado e um CNI que aplique essas políticas. Se gerir as políticas fora do chart, configure `networkPolicy.enabled: false`. No contexto do cluster escolhido, confirme se existe uma StorageClass com espaço para o PostgreSQL.

```bash
kubectl get storageclass
```

Por padrão, o PVC pede **10 GiB** e usa a StorageClass padrão. Para selecionar outra classe ou ajustar o tamanho, edite `postgres.storage.className` e `postgres.storage.requestedSize` no ficheiro da plataforma. Se o PVC ficar em `Pending`, consulte os seus eventos com `kubectl -n sigilo describe pvc postgres-data-sigilo-postgres-0`.

### Obter o chart e os ficheiros de values

Os três ficheiros vêm no pacote Helm a partir da versão **0.3.1**. Descompacte o chart do GHCR e execute os exemplos a partir da pasta que contém `sigilo/`. [Comando helm pull](https://helm.sh/docs/helm/helm_pull/)

```bash
helm pull oci://ghcr.io/alexeiev/charts/sigilo --version 0.3.2 --untar
```

Se já tem o repositório, execute os exemplos a partir da pasta `charts/` do checkout. Em ambos os casos, use o ficheiro `./sigilo/values-*.yaml` correspondente. Os exemplos usam `sigilo` como nome da release e do namespace.

O `helm upgrade --install` instala o PostgreSQL integrado, cria as credenciais e os certificados internos e prepara o banco. Execute o Helm ligado ao cluster para que possa preservar o material de bootstrap nos upgrades. Use `--wait --wait-for-jobs` para aguardar a preparação e a prontidão dos serviços.

### kind para testes

Crie um cluster descartável numa máquina ou VM que execute nós kind Linux AMD64. O perfil usa uma réplica por Deployment e os Services internos. Resolva `sigilo.test` para `127.0.0.1` na máquina do navegador. Se mudar o nome em `global.host`, ajuste também a resolução local.

```bash
kind create cluster --name sigilo-lab
helm upgrade --install sigilo ./sigilo --kube-context kind-sigilo-lab \
  --namespace sigilo --create-namespace -f ./sigilo/values-kind.yaml \
  --wait --wait-for-jobs --timeout 15m
```

Depois da instalação, siga o [primeiro acesso por port-forward](#com-port-forward-do-service). Use dados fictícios. [Guia do kind](https://kind.sigs.k8s.io/docs/user/quick-start/)

### OpenShift

Confirme o contexto e ajuste `global.appsDomain` em `values-openshift.yaml` para o domínio de aplicações do cluster. Use `global.host` para escolher o nome curto da Route ou informar o FQDN completo. O perfil já deixa a SCC `restricted-v2` atribuir o UID e o grupo do PostgreSQL. Em **Single Node OpenShift**, acrescente `--set application.pdb.enabled=false` ao comando.

```bash
oc whoami --show-server
helm upgrade --install sigilo ./sigilo --namespace sigilo --create-namespace \
  -f ./sigilo/values-openshift.yaml --wait --wait-for-jobs --timeout 15m
oc -n sigilo get route sigilo-gateway
```

Se usar um nome curto e deixar `global.appsDomain` vazio, o Helm pode descobrir o domínio no recurso `ingresses.config.openshift.io/cluster`. Isso exige uma instalação conectada e permissão para ler o recurso. Para renderizar offline, informe o domínio ou o FQDN. A Route redireciona HTTP para HTTPS e usa TLS passthrough. Para usar um certificado confiável pelo navegador, configure `bootstrap.gatewayTLSSecret`. [API Ingress do OpenShift](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/html/config_apis/ingress-config-openshift-io-v1)

Abra o host da Route pelo procedimento de [primeiro acesso por HTTPS](#com-route-ingress-ou-gateway-api).

### Kubernetes

Confirme o contexto. Em `values-kubernetes.yaml`, defina `global.host` com o DNS que aponta para o Ingress, `exposure.ingress.className` com a classe instalada e `network.ingress.namespace` com o namespace dos pods do controlador. O perfil usa HAProxy Technologies com TLS passthrough habilitado. Se tiver um certificado para o domínio da aplicação, indique o Secret TLS em `bootstrap.gatewayTLSSecret`.

```bash
kubectl config current-context
helm upgrade --install sigilo ./sigilo --namespace sigilo --create-namespace \
  -f ./sigilo/values-kubernetes.yaml --wait --wait-for-jobs --timeout 15m
```

- **Sem Ingress**. Use `exposure.type: none` e um nome local em `global.host`, como `sigilo.test`. Resolva esse nome para `127.0.0.1` na máquina do navegador. Execute o mesmo `helm upgrade --install` e siga o [primeiro acesso por port-forward](#com-port-forward-do-service).
- **Traefik**. Use `exposure.ingress.controller: traefik`, a classe instalada, `tlsSecretName` com o certificado da borda e `serversTransport` com uma referência como `sigilo-verified@kubernetescrd`. Configure o ServersTransport para validar a CA e o SNI do Gateway.
- **Gateway API**. Use `exposure.type: gateway`, configure `exposure.gateway` com o nome, o namespace e o listener, e indique o namespace dos pods do controlador em `network.ingress.namespace`. O controlador deve suportar `TLSRoute` v1 e o listener deve aceitar TLS passthrough e rotas do namespace `sigilo`. Confira `Accepted` e `ResolvedRefs`.

Confira o Ingress com `kubectl -n sigilo get ingress sigilo-gateway`. Com Ingress ou Gateway API, siga o [primeiro acesso por HTTPS](#com-route-ingress-ou-gateway-api).

## Primeiro acesso

Depois de o Helm terminar, confirme a prontidão dos componentes.

```bash
kubectl -n sigilo get pods
```

Se o Gateway ou o núcleo ainda estiver a aguardar, consulte os eventos e os logs do Job `sigilo-db-init-<revisão>` e do CronJob `sigilo-lease`.

As etapas abaixo destinam-se a instalações com PostgreSQL integrado. Se o navegador precisar de confiar na CA do Gateway gerada pelo chart, importe o certificado abaixo. Se usar um certificado confiável na borda ou no Gateway, abra diretamente a URL HTTPS correspondente.

```bash
kubectl -n sigilo get secret sigilo-gateway-files -o jsonpath='{.data.core-ca\.crt}' | base64 -d > sigilo-ca.crt
```

### Com Route, Ingress ou Gateway API

Abra o endereço HTTPS da aplicação e, em **Bem-vindo ao Sigilo**, introduza a chave de instalação e escolha e confirme a senha de `admin`. Obtenha a chave com uma conta autorizada a ler o Secret. Em OpenShift, pode usar `oc` no mesmo comando.

```bash
kubectl -n sigilo get secret sigilo-admin-setup -o jsonpath='{.data.key}' | base64 -d
```

### Com port-forward do Service

Encaminhe as portas de configuração e da aplicação a partir do Service do Gateway. Use o contexto escolhido na instalação. Para o exemplo de kind, acrescente `--context kind-sigilo-lab`.

```bash
kubectl -n sigilo port-forward --address 127.0.0.1 service/sigilo-gateway 443:https 9444:setup
```

Abra `https://localhost:9444` para escolher e confirmar a senha inicial de `admin`. O acesso de configuração via port-forward dispensa a chave de instalação. Depois, entre no endereço definido em `global.host`, por exemplo `https://sigilo.test`. A porta local 443 mantém a mesma origem configurada no chart. Se estiver ocupada ou indisponível, liberte-a ou use um Ingress HTTPS. [Referência de port-forward](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_port-forward/)

Após criar a primeira conta, entre no Sigilo e use **Utilizadores** para gerir contas locais. Atribua **User** para criar e gerir os próprios links, **Auditor** para consultar o histórico global e os indicadores, ou **Admin** para gerir também contas e provedores. Um provedor externo é opcional. Para conferir a instalação, crie um segredo fictício e confirme que o mesmo link só pode ser revelado uma vez.

## Values do chart

Consulte o [`values.yaml` comentado](values.yaml) ou execute `helm show values ./sigilo`. Os ficheiros por plataforma aplicam apenas os ajustes de cada ambiente.

### Plataforma, imagens e recursos

| Chave | Padrão | Quando ajustar |
| --- | --- | --- |
| `global.platform` | `kubernetes` | Use `openshift` para defaults de DNS, Route e segurança do OpenShift. kind usa `kubernetes`. |
| `global.host` | `""` | FQDN público, sem esquema, porta ou caminho. OpenShift aceita nome curto e usa o nome da release se vazio. Kubernetes sem exposição usa `<release>-gateway.<namespace>.svc` quando vazio. |
| `global.appsDomain` | `""` | Só no OpenShift. Define o domínio para nomes curtos e evita a consulta ao cluster. Um FQDN em `global.host` tem precedência. |
| `images.app.repository` | `docker.io/ceievfa/sigilo` | Repositório da imagem do Gateway e do núcleo. |
| `images.app.digest` | Definido no `values.yaml` | Digest assinado da imagem Sigilo para Linux AMD64. Use digest completo ao apontar para outra imagem aprovada. |
| `images.valkey.repository` | `docker.io/ceievfa/sigilo-valkey` | Repositório da imagem dos dois Valkeys. |
| `images.valkey.digest` | Definido no `values.yaml` | Digest assinado da imagem Valkey desta versão. |
| `application.replicas` | `2` | Número de réplicas **por** Deployment do Gateway e do núcleo. Para teste em kind, pode usar `1`. Cada Valkey tem uma réplica fixa. |
| `application.pdb.enabled` | `true` | Cria um PDB por Deployment quando há mais de uma réplica, com `minAvailable: 1`. Use `false` em Single Node OpenShift. |
| `application.resources.requests.cpu` | `100m` | CPU reservada por contêiner do Gateway e do núcleo. |
| `application.resources.requests.memory` | `64Mi` | Memória reservada por contêiner do Gateway e do núcleo. |
| `application.resources.limits.cpu` | `"1"` | Limite de CPU por contêiner do Gateway e do núcleo. Use uma string no YAML. |
| `application.resources.limits.memory` | `256Mi` | Limite de memória por contêiner do Gateway e do núcleo. |
| `valkey.payload.maxMemoryMi` | `512` | Limite de memória do Valkey de envelopes, de 1 a 512 MiB. |
| `valkey.sessions.maxMemoryMi` | `64` | Limite de memória do Valkey de sessões, de 1 a 64 MiB. |

Os limites do Valkey configuram `maxmemory`. Os recursos do pod são fixos no chart. Quando um pod do Valkey é substituído, o conteúdo em memória perde-se. Para aplicar alterações de configuração ou imagem do Valkey, planeie a substituição controlada dos seus pods. A estratégia `OnDelete` mantém os pods existentes até serem substituídos.

### Exposição HTTPS

| Chave | Padrão | Quando ajustar |
| --- | --- | --- |
| `exposure.type` | `auto` | No OpenShift, `auto` cria Route. Em Kubernetes, cria Ingress se `exposure.ingress.className` estiver definido, ou mantém só Services internos. Selecione `none`, `route`, `ingress` ou `gateway` explicitamente quando necessário. |
| `exposure.route.termination` | `passthrough` | Em Route, use `reencrypt` para terminação no router com uma segunda ligação TLS ao Gateway. |
| `exposure.route.destinationCA` | `""` | CA PEM do Gateway, obrigatória com `reencrypt`. Deixe vazia com `passthrough`. |
| `exposure.ingress.className` | `""` | Classe do controlador instalado. Obrigatória com `exposure.type: ingress`. |
| `exposure.ingress.controller` | `haproxy` | `haproxy` usa passthrough. `traefik` termina TLS na borda e usa HTTPS validado até o Gateway. |
| `exposure.ingress.tlsSecretName` | `""` | Secret TLS da borda no namespace da release. Obrigatório com Traefik e incompatível com HAProxy passthrough. |
| `exposure.ingress.serversTransport` | `""` | Referência do transporte HTTPS no Traefik, no formato `nome@kubernetescrd` ou `nome@file`. Obrigatória com Traefik e incompatível com HAProxy passthrough. |
| `exposure.gateway.name` | `""` | Nome do Gateway já provisionado. Obrigatório com `exposure.type: gateway`. |
| `exposure.gateway.namespace` | `""` | Namespace do recurso Gateway. Vazio usa o namespace da release. |
| `exposure.gateway.sectionName` | `""` | Nome do listener TLS passthrough. Obrigatório com `exposure.type: gateway`. |

### PostgreSQL integrado

| Chave | Padrão | Quando ajustar |
| --- | --- | --- |
| `postgres.enabled` | `true` | Use `false` para ligar ao PostgreSQL externo. |
| `postgres.fullnameOverride` | `sigilo-postgres` | Nome do Service e do StatefulSet. Atualize os DSNs e o SAN do certificado ao alterar o nome. |
| `postgres.settings.existingSecret` | `sigilo-postgres-auth` | Nome do Secret gerado com a senha do administrador do PostgreSQL. |
| `postgres.extraSecrets[0].name` | `sigilo-postgres-tls` | Nome do Secret TLS gerado para o PostgreSQL. No OpenShift, sincronize-o com a anotação em `postgres.service.annotations`. |
| `postgres.storage.requestedSize` | `10Gi` | Capacidade inicial do PVC. |
| `postgres.storage.className` | `""` | Vazio usa a StorageClass padrão. |
| `postgres.storage.persistentVolumeClaimName` | `""` | Opcionalmente, indique um PVC já provisionado no namespace da release. |
| `postgres.podSecurityContext.fsGroup` | `999` | Em OpenShift, use `null` para deixar a SCC atribuir o grupo. |
| `postgres.securityContext.runAsUser` e `runAsGroup` | `999` | UID e GID dos contêineres do PostgreSQL. Em OpenShift, use `null` em ambos. |
| `postgres.resources` | `{}` | Pedidos e limites de CPU e memória do PostgreSQL. Dimensione conforme o número de ligações, a carga e o armazenamento. |
| `bootstrap.gatewayTLSSecret` | `""` | Secret TLS opcional com o certificado confiável da origem pública. Vazio usa a CA interna do chart. |
| `bootstrap.leaseClientImage` | Node.js 26.14.0 fixado por digest | Executa o cliente da API no CronJob de renovação. Ajuste para um espelho interno com o mesmo digest. |
| `bootstrap.leaseAPICIDRs` | `[]` | Destinos HTTPS da API Kubernetes autorizados para o CronJob. O Helm conectado lê o Service `kubernetes` e os respetivos EndpointSlices no namespace `default`. Forneça os CIDRs se o instalador não puder consultar esses recursos ou se o CNI usar outros endereços. |

O chart retém o PVC criado pelo StatefulSet após a remoção da release. O banco integrado usa uma instância. Mantenha backups dos metadados e use um primário externo se a política do ambiente exigir uma operação independente.

### Banco externo, rede e segurança

| Chave | Padrão | Quando ajustar |
| --- | --- | --- |
| `postgresql.namespace` | `sigilo-data` | Namespace dos pods do PostgreSQL externo permitido pela NetworkPolicy. |
| `postgresql.podLabels` | `sigilo.io/postgres-primary: "true"` | Seletor dos pods do primário. Ao trocar de seletor, confirme que os valores efetivos incluem apenas os labels pretendidos. Configure também os hosts nos DSNs. |
| `postgresql.port` | `5432` | Porta TCP do destino autorizada na política de saída. |
| `network.dns.namespace` | `""` | Vazio seleciona `kube-system` em Kubernetes e `openshift-dns` em OpenShift. |
| `network.dns.podLabels` | `{}` | Vazio seleciona `k8s-app: kube-dns` em Kubernetes e `dns.operator.openshift.io/daemonset-dns: default` em OpenShift. |
| `network.dns.ports` | `[]` | Vazio permite 53 em Kubernetes e 53 e 5353 em OpenShift, por UDP e TCP. |
| `networkPolicy.enabled` | `true` | Gera todas as NetworkPolicies do chart, incluindo a do PostgreSQL integrado. Use `false` para gerir essas políticas externamente. |
| `network.ingress.namespace` | `""` | Para Routes, quando o namespace e os labels estão vazios, seleciona a origem pelo label `policy-group.network.openshift.io/ingress: ""`. Informe o namespace para usar um router customizado ou para expor por Ingress ou Gateway API com as policies habilitadas. |
| `network.ingress.podLabels` | `{}` | Restringe a origem aos pods do controlador no namespace selecionado. Para Routes com labels e sem namespace explícito, usa `openshift-ingress`. |
| `network.identityEgressCIDRs` | `[]` | CIDRs de destino para saída TCP 443 do Gateway até o IdP. Vazio não cria essa permissão. |
| `security.fsGroup` | `1001` | Grupo aplicado em Kubernetes para acesso aos volumes. Em OpenShift, o grupo é atribuído pela SCC. |
| `security.secrets.gateway` | `sigilo-gateway-files` | Nome do Secret do Gateway. |
| `security.secrets.core` | `sigilo-core-files` | Nome do Secret do núcleo. |
| `security.secrets.payload` | `sigilo-payload-files` | Nome do Secret do Valkey de envelopes. |
| `security.secrets.sessions` | `sigilo-sessions-files` | Nome do Secret do Valkey de sessões. |
| `security.leaseConfigMap` | `sigilo-active-lease` | Nome do ConfigMap com a chave `lease.json` no modo externo. |
| `observability.enabled` | `false` | Cria regras de disponibilidade com `PrometheusRule`. Requer a CRD, um Prometheus que selecione as regras e métricas do kube-state-metrics. |
| `development.identityAdministration.enabled` | `false` | O modo integrado já habilita o administrador local e a gestão de provedores. No modo externo, esta opção permite o mesmo fluxo com `auth-dev.json` e os dois Secrets abaixo. |
| `development.identityAdministration.bootstrapSecret` | `sigilo-dev-admin-bootstrap` | Secret com a chave `key` para o fluxo legado opcional do laboratório com banco externo. |
| `development.identityAdministration.providerSecret` | `sigilo-dev-provider-encryption` | Secret com a chave `key` usada pelo Gateway para cifrar credenciais dos provedores. Gerado no modo integrado. |

## Continuidade do banco integrado

O CronJob `sigilo-lease` verifica o PostgreSQL a cada minuto. O checkpoint fica no ConfigMap `sigilo-db-lease`, fora do volume do banco. Um reinício no mesmo volume é aceite quando a geração, a identidade do PostgreSQL, a timeline, o WAL e as referências de auditoria indicam continuidade. O Gateway e o núcleo retomam o serviço quando recebem a nova lease. A atualização do ConfigMap pelo kubelet e o arranque dos processos podem causar uma breve interrupção.

Antes de restaurar um backup ou snapshot, bloqueie a emissão e espere que o núcleo e o Gateway deixem de estar disponíveis. Proteja o ConfigMap de continuidade durante o restauro. Um snapshot que reproduza todos os pontos observados pode parecer um reinício. O bloqueio explícito também cobre esse caso.

```bash
kubectl -n sigilo patch configmap sigilo-db-lease --type=merge \
  -p '{"data":{"hold":"true","lease.json":"{}"}}'
kubectl -n sigilo wait --for=condition=available=false deploy/sigilo-core deploy/sigilo-gateway --timeout=3m
```

Depois do restauro, confira o banco, o volume e a auditoria. Para obter a hora exata de arranque, execute `SELECT pg_postmaster_start_time()` contra o primário recuperado. Substitua a hora de exemplo pelo valor obtido e aprove nesse mesmo ConfigMap. O CronJob consome a aprovação uma única vez.

```bash
kubectl -n sigilo patch configmap sigilo-db-lease --type=merge \
  -p '{"data":{"hold":"false","approved-started":"2026-12-18T19:00:00.123456Z"}}'
kubectl -n sigilo wait --for=condition=available deploy/sigilo-core deploy/sigilo-gateway --timeout=4m
```

O PVC, o Secret `00-<release>-bootstrap-material` e o ConfigMap `<release>-db-lease` são retidos ao remover a release. Preserve os três para reinstalar com o mesmo banco. Mantenha backups e proteja os Secrets do namespace e as revisões do Helm. Planeie a renovação dos certificados internos antes do vencimento.

## Usar um PostgreSQL externo

Defina `postgres.enabled: false`. O chart usa os Secrets e a lease da instalação externa e mantém a política de rede configurável em `postgresql.*`. Use um primário único com `fsync=on`, sem standbys síncronos configurados e com verificação TLS por `sslmode=verify-full`. Configure um Service que aponte apenas ao primário, como `postgres-primary.sigilo-data.svc`, e autorize o Gateway e o núcleo nas políticas de rede dos dois namespaces. Prepare os itens abaixo antes de executar o comando Helm da plataforma.

| Item | Como configurar |
| --- | --- |
| Esquema e contas | Execute `/opt/sigilo/bin/migrate` da imagem do Sigilo com `SIGILO_MIGRATION_DSN_FILE` a apontar para o DSN do proprietário do banco. Aplique os [grants do Gateway e do núcleo](https://github.com/alexeiev/sigilo/tree/v1.1.1/backend/db) a duas contas distintas. Os DSNs de execução usam essas contas com `sslmode=verify-full` e a CA montada nos Secrets. |
| Política e acessos | Inicialize a geração e a política ativa em `control.system_state`, `control.policy_versions` e `control.policy_current`. Cadastre os utilizadores autorizados pelo identificador do provedor, emissor e subject. Atribua as capacidades necessárias, como `create` e `recipient`. |
| Provedor de identidade | Configure um cliente dedicado por provedor. Para Keycloak, use OIDC Authorization Code com PKCE S256 e registe o callback exato `https://<host>/auth/callback/<id>`. |
| Lease operacional | Uma autoridade externa emite `lease.json` no ConfigMap `sigilo-active-lease`. Use a `generation` do banco, `primary_started_at` igual ao início do primário e `not_after` futuro, com validade de até 15 minutos. Sincronize os relógios e coordene a renovação com a substituição controlada dos pods do núcleo e do Gateway. |

O [ensaio local de referência](https://github.com/alexeiev/sigilo/blob/v1.1.1/tests/local/run-core.sh) mostra como inicializar a geração e a política num banco descartável.

### Secrets e certificados do modo externo

Crie quatro Secrets distintos no namespace da release. O Helm referencia os nomes em `security.secrets.*` e monta os arquivos em `/run/sigilo`.

| Secret padrão | Arquivos |
| --- | --- |
| `sigilo-gateway-files` | `server.crt`, `server.key`, `core-ca.crt`, `core-client.crt`, `core-client.key`, `auth.json`, DSN do Gateway e arquivos de TLS e credenciais do provedor e do Valkey de sessões. |
| `sigilo-core-files` | `server.crt`, `server.key`, `gateway-ca.crt`, `core.dsn`, CA do PostgreSQL, `cache-password`, `cache-ca.crt`, `cache-client.crt` e `cache-client.key`. A conta do Valkey de envelopes chama-se `lifecycle`. |
| `sigilo-payload-files` | `server.crt`, `server.key`, `client-ca.crt` e `users.acl` para o Valkey de envelopes. |
| `sigilo-sessions-files` | `server.crt`, `server.key`, `client-ca.crt` e `users.acl` para o Valkey de sessões, com credenciais próprias. |

Em passthrough, o certificado do Gateway cobre o host que os utilizadores abrem. Os certificados internos cobrem os nomes `sigilo-core.sigilo.svc`, `sigilo-payload.sigilo.svc` e `sigilo-sessions.sigilo.svc` para os nomes de exemplo. Inclua a URI `spiffe://sigilo.test/gateway` no certificado cliente que o Gateway usa para se ligar ao núcleo. Os dois Valkeys exigem TLS mútuo e senha. Use ACLs distintas e restritas a cada serviço. Os [testes do núcleo](https://github.com/alexeiev/sigilo/blob/v1.1.1/tests/local/smoke.sh) e de [autenticação](https://github.com/alexeiev/sigilo/blob/v1.1.1/tests/local/run-auth.sh) mostram as ACLs usadas em laboratório.

Exemplo de `auth.json` para Keycloak, com o callback `https://<host>/auth/callback/keycloak`.

```json
{
  "directory_dsn_file": "/run/sigilo/gateway.dsn",
  "payload_store_address": "sigilo-payload.sigilo.svc:6379",
  "session_store": {
    "address": "sigilo-sessions.sigilo.svc:6379",
    "user": "sessions",
    "password_file": "/run/sigilo/session-password",
    "ca_file": "/run/sigilo/sessions-ca.crt",
    "cert_file": "/run/sigilo/sessions-client.crt",
    "key_file": "/run/sigilo/sessions-client.key"
  },
  "providers": [
    {
      "id": "keycloak",
      "kind": "keycloak",
      "issuer": "https://sso.example.org/realms/sigilo",
      "allowed_origins": ["https://sso.example.org"],
      "client_id": "sigilo",
      "client_secret_file": "/run/sigilo/keycloak-client-secret",
      "ca_file": "/run/sigilo/keycloak-ca.crt"
    }
  ]
}
```

Ajuste os endereços e prepare todos os arquivos referenciados, incluindo a CA usada nos DSNs. Autorize os destinos HTTPS do provedor com `network.identityEgressCIDRs`. Mantenha senhas, chaves e DSNs nos Secrets, fora do arquivo de valores.

Com o contexto do cluster selecionado e o namespace `sigilo` criado, carregue os arquivos a partir de quatro diretórios privados. Cada arquivo deve ter o nome esperado no volume.

```bash
kubectl -n sigilo create secret generic sigilo-gateway-files --from-file=./sigilo-tls/gateway/
kubectl -n sigilo create secret generic sigilo-core-files --from-file=./sigilo-tls/core/
kubectl -n sigilo create secret generic sigilo-payload-files --from-file=./sigilo-tls/payload/
kubectl -n sigilo create secret generic sigilo-sessions-files --from-file=./sigilo-tls/sessions/
```

## Verificar a assinatura do pacote

Use Cosign 3 e o digest publicado para o chart no GHCR. Defina `CHART_DIGEST` com o digest da publicação, no formato `sha256:…`.

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/chart-v0.3.2 \
  "ghcr.io/alexeiev/charts/sigilo@${CHART_DIGEST:?}"
```

Para instalar o mesmo pacote verificado, use a referência OCI com `@sha256:…` no `helm pull`, sem a opção `--version`. [Pacote no GHCR](https://github.com/alexeiev/sigilo/pkgs/container/charts%2Fsigilo) · [Artifact Hub](https://artifacthub.io/packages/helm/sigilo/sigilo).

Licença GPL-3.0.
