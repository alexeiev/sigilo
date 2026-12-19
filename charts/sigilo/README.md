# Sigilo

O Sigilo partilha segredos por links temporários de uso único. O navegador ou o `sigiloctl` cifra o conteúdo. Quem recebe o link pode revelar o segredo uma vez, com autenticação quando exigida pelo remetente.

O chart **0.3.0** instala a aplicação **1.1.0** em nós **Linux AMD64**. Inclui a interface web e a API no Gateway, o serviço de segredos e dois Valkeys isolados, um para envelopes cifrados e outro para sessões. Os Valkeys usam memória. O PostgreSQL guarda metadados, estados e auditoria. O chart pode instalar um PostgreSQL dedicado ou ligar-se a um primário existente.

Escolha [kind para testes](#kind-para-testes), [OpenShift](#openshift) ou [Kubernetes](#kubernetes). Os exemplos usam a release e o namespace `sigilo`. Para instalar a partir deste checkout, substitua `oci://ghcr.io/alexeiev/charts/sigilo --version 0.3.0` nos comandos por `./charts/sigilo` e execute-os na raiz do repositório. Guarde o YAML da plataforma com o nome indicado e acrescente apenas os ajustes do seu ambiente. Consulte os [valores do chart](#valores-do-chart) para escolher esses ajustes.

## Instalar com o PostgreSQL integrado

Use Helm, `kubectl` ou `oc`, nós Linux AMD64 com acesso ao Docker Hub, um CNI com NetworkPolicies e uma StorageClass. Reserve um namespace para o Sigilo. O chart aplica uma política de negação padrão a todos os pods desse namespace.

O padrão, `postgres.enabled: true`, instala o [chart groundhog2k/postgres 1.6.10](https://artifacthub.io/packages/helm/groundhog2k/postgres/1.6.10) na mesma release e no mesmo namespace. O PostgreSQL 19.0 usa um Service interno e um PVC de 10 GiB. Uma instalação nova prepara as credenciais, o esquema, a política inicial e os certificados do Gateway, do núcleo e dos dois Valkeys. O OpenShift fornece o certificado do PostgreSQL pela CA de serviços. Em Kubernetes e kind o chart emite o certificado para o DNS interno do PostgreSQL. Os clientes validam a CA e o nome do servidor.

Use um único comando Helm da plataforma com `--wait --wait-for-jobs`. O Job de preparação aguarda o banco e aplica a configuração antes de o Sigilo ficar pronto. O Helm consulta o Secret de bootstrap no cluster para preservar credenciais e dados nos upgrades. Use Helm ligado ao cluster para instalar este perfil. A renderização offline serve para inspeção e gera material temporário a cada execução. Use `bootstrap.gatewayTLSSecret` se a URL pública já tiver um certificado confiável. Por padrão, o Gateway usa a CA interna do chart.

### Primeiro acesso

**Com exposição HTTPS.** Abra o endereço do Sigilo. Na tela **Bem-vindo ao Sigilo**, introduza a chave de instalação e escolha e confirme a senha de `admin`. Obtenha a chave com uma conta autorizada a ler o Secret da release. No OpenShift, pode usar `oc` no mesmo comando.

```bash
kubectl -n sigilo get secret sigilo-admin-setup -o jsonpath='{.data.key}' | base64 -d
```

**Sem exposição (`exposure.type: none`).** Encaminhe a porta de configuração pelo Service do Gateway. Abra `https://localhost:9444`, escolha e confirme a senha de `admin` e siga o link para entrar no Sigilo. O listener de configuração aceita ligações apenas pelo loopback do pod e dispensa a chave de instalação.

```bash
kubectl -n sigilo port-forward --address 127.0.0.1 service/sigilo-gateway 9444:setup
```

A configuração inicial é encerrada após a criação da primeira conta. Em **Utilizadores**, o administrador pode criar contas locais com os papéis **Admin**, **User** ou **Auditor**. Um provedor externo é opcional.

Ao criar ou editar uma conta local, preencha a senha e confirme-a. **User** pode criar e gerir os próprios links. **Auditor** pode consultar o histórico global e os indicadores. **Admin** também pode gerir contas e provedores. Desativar, remover ou editar uma conta invalida suas sessões e seus tokens de API. Ao remover uma conta, o histórico de links e de auditoria é preservado.

Para confiar na CA do listener local e, quando aplicável, na CA da URL pública, importe o certificado no navegador:

```bash
kubectl -n sigilo get secret sigilo-gateway-files -o jsonpath='{.data.core-ca\.crt}' | base64 -d > sigilo-ca.crt
```

### Continuidade do banco integrado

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

O PVC, o Secret `00-<release>-bootstrap-material` e o ConfigMap `<release>-db-lease` são retidos ao remover a release. Preserve os três para reinstalar com o mesmo banco. Se atualizar a partir de uma instalação integrada anterior sem checkpoint, faça a primeira atualização numa janela de manutenção e aprove a hora do primário pelo procedimento acima. Mantenha backups e proteja os Secrets do namespace e as revisões do Helm. Planeie a renovação dos certificados internos antes do vencimento.

### Usar um PostgreSQL externo

Defina `postgres.enabled: false`. O chart usa os Secrets e a lease da instalação externa e mantém a política de rede configurável em `postgresql.*`. Use um primário único com `fsync=on`, sem standbys síncronos configurados e com verificação TLS por `sslmode=verify-full`. Configure um Service que aponte apenas ao primário, como `postgres-primary.sigilo-data.svc`, e autorize o Gateway e o núcleo nas políticas de rede dos dois namespaces. Prepare os itens abaixo antes de executar o comando Helm da plataforma.

| Item | Como configurar |
| --- | --- |
| Esquema e contas | Execute `/opt/sigilo/bin/migrate` da imagem do Sigilo com `SIGILO_MIGRATION_DSN_FILE` a apontar para o DSN do proprietário do banco. Aplique os [grants do Gateway e do núcleo](https://github.com/alexeiev/sigilo/tree/v1.1.0/backend/db) a duas contas distintas. Os DSNs de execução usam essas contas com `sslmode=verify-full` e a CA montada nos Secrets. |
| Política e acessos | Inicialize a geração e a política ativa em `control.system_state`, `control.policy_versions` e `control.policy_current`. Cadastre os utilizadores autorizados pelo identificador do provedor, emissor e subject. Atribua as capacidades necessárias, como `create` e `recipient`. |
| Provedor de identidade | Configure um cliente dedicado por provedor. Para Keycloak, use OIDC Authorization Code com PKCE S256 e registe o callback exato `https://<host>/auth/callback/<id>`. |
| Lease operacional | Uma autoridade externa emite `lease.json` no ConfigMap `sigilo-active-lease`. Use a `generation` do banco, `primary_started_at` igual ao início do primário e `not_after` futuro, com validade de até 15 minutos. Sincronize os relógios e coordene a renovação com a substituição controlada dos pods do núcleo e do Gateway. |

O [ensaio local de referência](https://github.com/alexeiev/sigilo/blob/v1.1.0/tests/local/run-core.sh) mostra como inicializar a geração e a política num banco descartável.

#### Secrets e certificados do modo externo

Crie quatro Secrets distintos no namespace da release. O Helm referencia os nomes em `security.secrets.*` e monta os arquivos em `/run/sigilo`.

| Secret padrão | Arquivos |
| --- | --- |
| `sigilo-gateway-files` | `server.crt`, `server.key`, `core-ca.crt`, `core-client.crt`, `core-client.key`, `auth.json`, DSN do Gateway e arquivos de TLS e credenciais do provedor e do Valkey de sessões. |
| `sigilo-core-files` | `server.crt`, `server.key`, `gateway-ca.crt`, `core.dsn`, CA do PostgreSQL, `cache-password`, `cache-ca.crt`, `cache-client.crt` e `cache-client.key`. A conta do Valkey de envelopes chama-se `lifecycle`. |
| `sigilo-payload-files` | `server.crt`, `server.key`, `client-ca.crt` e `users.acl` para o Valkey de envelopes. |
| `sigilo-sessions-files` | `server.crt`, `server.key`, `client-ca.crt` e `users.acl` para o Valkey de sessões, com credenciais próprias. |

Em passthrough, o certificado do Gateway cobre o host que os utilizadores abrem. Os certificados internos cobrem os nomes `sigilo-core.sigilo.svc`, `sigilo-payload.sigilo.svc` e `sigilo-sessions.sigilo.svc` para os nomes de exemplo. Inclua a URI `spiffe://sigilo.test/gateway` no certificado cliente que o Gateway usa para se ligar ao núcleo. Os dois Valkeys exigem TLS mútuo e senha. Use ACLs distintas e restritas a cada serviço. Os [testes do núcleo](https://github.com/alexeiev/sigilo/blob/v1.1.0/tests/local/smoke.sh) e de [autenticação](https://github.com/alexeiev/sigilo/blob/v1.1.0/tests/local/run-auth.sh) mostram as ACLs usadas em laboratório.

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

## kind para testes

Crie um cluster descartável numa máquina ou VM em que os nós do kind sejam Linux AMD64. Use dados de teste. O exemplo instala o PostgreSQL na mesma release e usa o administrador local para o primeiro acesso.

```bash
kind create cluster --name sigilo-lab
```

Para testar via túnel local, resolva `sigilo.test` para `127.0.0.1` na máquina do navegador, use a CA gerada pelo chart no navegador de teste. Guarde como `sigilo-kind.yaml`.

```yaml
global:
  platform: kubernetes
  host: sigilo.test
application:
  replicas: 1
exposure:
  type: none
```

```bash
helm upgrade --install sigilo oci://ghcr.io/alexeiev/charts/sigilo \
  --version 0.3.0 --kube-context kind-sigilo-lab --namespace sigilo \
  --create-namespace -f sigilo-kind.yaml --wait --wait-for-jobs --timeout 15m

kubectl --context kind-sigilo-lab --namespace sigilo \
  port-forward --address 127.0.0.1 service/sigilo-gateway 443:https 9444:setup
```

Abra `https://localhost:9444` para criar a conta inicial e entre em `https://sigilo.test` com a CA de teste confiável. O túnel usa a porta local 443 para corresponder à origem HTTPS configurada no chart. Se o sistema reservar essa porta ou exigir privilégios para a abrir, use um controlador de Ingress no kind e siga o exemplo de [Kubernetes](#kubernetes). Use dados fictícios. [Guia do kind](https://kind.sigs.k8s.io/docs/user/quick-start/) · [Referência de port-forward](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_port-forward/).

## OpenShift

Selecione o contexto do cluster. O Helm pode criar o namespace `sigilo` quando executado por uma conta com essa permissão.

```bash
oc whoami --show-server
```

Use uma SCC compatível com `restricted-v2`. Os valores `null` deixam a SCC atribuir o UID e o grupo ao banco. Guarde o exemplo como `sigilo-openshift.yaml` e substitua o domínio pelo do cluster.

```yaml
global:
  platform: openshift
  host: sigilo
  appsDomain: apps.example.org
exposure:
  type: route
postgres:
  podSecurityContext:
    fsGroup: null
  securityContext:
    runAsUser: null
    runAsGroup: null
```

A Route usa TLS passthrough e redireciona HTTP para HTTPS. Neste exemplo, o primeiro acesso é em `https://sigilo.apps.example.org`. Se deixar `appsDomain` vazio, uma instalação conectada pode ler `spec.appsDomain` ou `spec.domain` de `ingresses.config.openshift.io/cluster`. A descoberta exige permissão de leitura do recurso. Use o domínio explícito em GitOps ou informe o FQDN completo em `global.host`. Para Single Node OpenShift, acrescente `application.pdb.enabled: false`. [API Ingress do OpenShift](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/html/config_apis/ingress-config-openshift-io-v1).

```bash
helm upgrade --install sigilo oci://ghcr.io/alexeiev/charts/sigilo \
  --version 0.3.0 --namespace sigilo --create-namespace -f sigilo-openshift.yaml \
  --wait --wait-for-jobs --timeout 15m
oc -n sigilo get route sigilo-gateway
```

## Kubernetes

Selecione o contexto Kubernetes e verifique se a conta pode criar o namespace.

```bash
kubectl config current-context
```

Use um controlador de Ingress compatível para expor a aplicação. O exemplo usa HAProxy Technologies com TLS passthrough habilitado. Aponte o DNS do Sigilo para a entrada do controlador e use o mesmo nome no certificado do Gateway. Substitua a classe e o namespace pelos da sua instalação. Guarde como `sigilo-kubernetes.yaml`.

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

```bash
helm upgrade --install sigilo oci://ghcr.io/alexeiev/charts/sigilo \
  --version 0.3.0 --namespace sigilo --create-namespace -f sigilo-kubernetes.yaml \
  --wait --wait-for-jobs --timeout 15m
kubectl -n sigilo get ingress sigilo-gateway
```

Se o cluster não tiver um controlador para expor a aplicação, configure `exposure.type: none` e siga o exemplo de [port-forward do Service](#kind-para-testes).

Para **Traefik**, use `controller: traefik`, a classe instalada, `tlsSecretName` com o certificado da borda e `serversTransport` com uma referência como `sigilo-verified@kubernetescrd`. Configure o ServersTransport para validar a CA e o SNI do Gateway.

Para **Gateway API**, use `exposure.type: gateway`, o nome, namespace e listener em `exposure.gateway`, e o namespace real dos pods do controlador em `network.ingress.namespace`. O controlador deve suportar `TLSRoute` v1 e o listener deve aceitar TLS passthrough e rotas do namespace `sigilo`. Confira `Accepted` e `ResolvedRefs`.

## Conferir a instalação

```bash
helm status sigilo -n sigilo
kubectl -n sigilo get deploy,statefulset,pods -l app.kubernetes.io/instance=sigilo
```

Confirme a prontidão do Gateway, núcleo, Valkeys e PostgreSQL integrado e abra a URL HTTPS do ambiente. Autentique-se, crie um segredo fictício e confirme que o mesmo link só pode ser revelado uma vez. Se a instalação integrada se atrasar, consulte os eventos e os logs do Job `sigilo-db-init-<revisão>` e do CronJob `sigilo-lease`. Verifique se a StorageClass está disponível e se os pods conseguem chegar ao primário.

## Valores do chart

Consulte os defaults do pacote instalado com `helm show values oci://ghcr.io/alexeiev/charts/sigilo --version 0.3.0`. No seu YAML, inclua apenas o que precisa alterar. Os valores vazios `""`, `{}` e `[]` estão documentados abaixo.

### Plataforma, imagens e recursos

| Chave | Padrão | Quando ajustar |
| --- | --- | --- |
| `global.platform` | `kubernetes` | Use `openshift` para defaults de DNS, Route e segurança do OpenShift. kind usa `kubernetes`. |
| `global.host` | `""` | FQDN público, sem esquema, porta ou caminho. OpenShift aceita nome curto e usa o nome da release se vazio. Kubernetes sem exposição usa `<release>-gateway.<namespace>.svc` quando vazio. |
| `global.appsDomain` | `""` | Só no OpenShift. Define o domínio para nomes curtos e evita a consulta ao cluster. Um FQDN em `global.host` tem precedência. |
| `images.app.repository` | `docker.io/ceievfa/sigilo` | Repositório da imagem do Gateway e do núcleo. |
| `images.app.digest` | `sha256:4210a266c5646abf11be0cb00d31656dc05fa24287c0cd7a5730991114c44db7` | Digest assinado da imagem Sigilo 1.1.0 para Linux AMD64. Use digest completo ao apontar para outra imagem aprovada. |
| `images.valkey.repository` | `docker.io/ceievfa/sigilo-valkey` | Repositório da imagem dos dois Valkeys. |
| `images.valkey.digest` | `sha256:9fba95df7322a0066b5df1887055bf38423d392d0b2c4df5819ea87717de19ae` | Digest assinado da imagem Valkey incluída no release. |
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
| `network.ingress.namespace` | `""` | Com Route, vazio usa `openshift-ingress`. Com Ingress ou Gateway API, informe o namespace dos pods que encaminham a ligação. |
| `network.ingress.podLabels` | `{}` | Vazio permite entrada no Gateway a partir de todos os pods do namespace selecionado. Use labels para restringir aos pods do controlador. |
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

## Verificar a assinatura do pacote

Use Cosign 3 e o digest publicado para o chart no GHCR. Defina `CHART_DIGEST` com o digest da publicação, no formato `sha256:…`.

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/chart-v0.3.0 \
  "ghcr.io/alexeiev/charts/sigilo@${CHART_DIGEST:?}"
```

Para instalar o mesmo pacote verificado, substitua a referência do chart pelo digest e retire `--version`. [Pacote no GHCR](https://github.com/alexeiev/sigilo/pkgs/container/charts%2Fsigilo) · [Artifact Hub](https://artifacthub.io/packages/helm/sigilo/sigilo).

Licença GPL-3.0.
