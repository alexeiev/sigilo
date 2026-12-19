# Instalar o Sigilo no Kubernetes e OpenShift

O chart **0.3.0** usa as imagens Linux AMD64 da [release v1.1.0](https://github.com/alexeiev/sigilo/releases/tag/v1.1.0). Use o [manual do chart](../../charts/sigilo/README.md) para instalar em kind, OpenShift ou Kubernetes. Este guia complementa o manual com verificações da infraestrutura e das imagens.

## Conferir as imagens

Os [valores padrão](../../charts/sigilo/values.yaml) já fixam as referências abaixo. O Gateway inclui a interface web. O núcleo executa o serviço de segredos. Cada Valkey opera isoladamente em memória.

| Workloads | Imagem por digest |
| --- | --- |
| Gateway e núcleo | `docker.io/ceievfa/sigilo@sha256:4210a266c5646abf11be0cb00d31656dc05fa24287c0cd7a5730991114c44db7` |
| Envelopes e sessões | `docker.io/ceievfa/sigilo-valkey@sha256:9fba95df7322a0066b5df1887055bf38423d392d0b2c4df5819ea87717de19ae` |

Na raiz do projeto, use Bash, Helm e Cosign 3. A verificação abaixo renderiza com `postgres.enabled=false` para identificar as duas imagens Sigilo. Confira a versão do chart e verifique as duas referências renderizadas contra a identidade da release. Esta etapa é local e consulta os registros de imagens e assinaturas.

```bash
(
  set -euo pipefail
  helm show chart charts/sigilo
  helm lint --strict charts/sigilo
  imagens=$(helm template sigilo charts/sigilo --namespace sigilo --set postgres.enabled=false |
    awk '$1 == "image:" {gsub(/"/, "", $2); print $2}' | sort -u)
  test "$(wc -l <<< "$imagens")" -eq 2
  while read -r imagem; do
    echo "$imagem"
    cosign verify \
      --certificate-identity 'https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/v1.1.0' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "$imagem"
  done <<< "$imagens"
)
```

Compare o resultado com a tabela e as [notas da versão](DOCKER-HUB.md#verificar-as-imagens). Pare em caso de divergência. Em produção use digests assinados.

## Preparar o ambiente

- Use um namespace dedicado. A política de negação padrão abrange todo o namespace. Os pods exigem nós Linux AMD64 e acesso às imagens do Docker Hub. Confira se o CNI aplica NetworkPolicies de entrada e saída, com DNS e seletor de primário válidos. No Kubernetes, use Pod Security Restricted e valide `security.fsGroup` para ler os Secrets. No OpenShift, valide SCC `restricted-v2` com UID e grupo atribuídos pela plataforma.
- O padrão instala o PostgreSQL e prepara o banco automaticamente. No modo externo (`postgres.enabled=false`), execute as [migrações](../../backend/migrations) com uma conta dedicada e configure [permissões separadas](../../backend/db). Uma autoridade externa mantém a geração ativa em `lease.json` no ConfigMap `sigilo-active-lease`.
- No modo integrado, [crie a primeira conta de administrador](../../charts/sigilo/README.md#primeiro-acesso) na URL HTTPS da aplicação. Se a instalação não estiver exposta, use o encaminhamento de porta do Service do Gateway. Em **Utilizadores**, pode criar outras contas. Para federação, configure OAuth nativo do OpenShift ou Keycloak OIDC com mapeamentos explícitos.
- Confira os seletores de DNS, roteador e PostgreSQL, incluindo o ingresso no namespace de dados. Autorize em `network.identityEgressCIDRs` apenas os destinos aprovados do provedor em HTTPS. A lista vazia bloqueia essa saída.
- A Route padrão usa passthrough. O certificado do Gateway deve cobrir o DNS público e o do núcleo deve cobrir `sigilo-core.sigilo.svc` para a release e o namespace abaixo. O certificado cliente do Gateway deve incluir a URI `spiffe://sigilo.test/gateway`. Valide TLS em todas as conexões.
- Mantenha os Valkeys sem swap, dumps, volumes persistentes, AOF, RDB ou backups. A substituição dos pods pode invalidar links e sessões. Planeje a janela de atualização antes de trocar imagens.

No modo externo, provisione os quatro Secrets fora do Git e do Helm. Os [templates](../../charts/sigilo/templates) montam seus arquivos em `/run/sigilo`. Confira a leitura pelo usuário efetivo dos pods.

| Secret padrão | Arquivos |
| --- | --- |
| `sigilo-gateway-files` | `server.crt`, `server.key`, `core-ca.crt`, `core-client.crt`, `core-client.key`, `auth.json` e os arquivos referenciados na configuração de autenticação |
| `sigilo-core-files` | `server.crt`, `server.key`, `gateway-ca.crt`, `core.dsn`, CA do PostgreSQL, `cache-password`, `cache-ca.crt`, `cache-client.crt` e `cache-client.key` |
| `sigilo-payload-files` e `sigilo-sessions-files` | Em cada Secret, `server.crt`, `server.key`, `client-ca.crt` e `users.acl`. Use contas, certificados e ACLs distintos para cada serviço. |

## Escolher a plataforma

Use um único arquivo local `$HOME/sigilo.yaml` **sem credenciais** com os ajustes do ambiente. Os exemplos abaixo são alternativos. Em ambos revise `postgresql`, `network.dns`, `network.ingress` e `network.identityEgressCIDRs`. Mantenha o tráfego externo bloqueado até o aceite.

### OpenShift com descoberta do domínio

```yaml
global:
  platform: openshift
  host: sigilo
postgres:
  podSecurityContext:
    fsGroup: null
  securityContext:
    runAsUser: null
    runAsGroup: null
```

O prefixo é o nome curto informado ou o nome da release. Para `sigilo` e domínio `apps.example.org`, o resultado é `sigilo.apps.example.org`. Reserve um prefixo único no cluster. A Route e `SIGILO_PUBLIC_ORIGIN` são renderizados juntos. O instalador lê o recurso de cluster [Ingress da API de configuração do OpenShift](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/html/config_apis/ingress-config-openshift-io-v1). A aplicação continua sem token de ServiceAccount.

```bash
oc auth can-i get ingresses.config.openshift.io/cluster
oc get ingresses.config.openshift.io cluster -o jsonpath='{.spec.appsDomain}{"\n"}{.spec.domain}{"\n"}'
```

Use a primeira linha não vazia. Confirme previamente o SAN do certificado público e o callback do provedor. Para [lookup do Helm](https://helm.sh/docs/chart_template_guide/functions_and_pipelines/#using-the-lookup-function) use instalação conectada ou `--dry-run=server`. Para GitOps, lint, template offline ou sem acesso ao recurso, configure `global.appsDomain: apps.example.org` junto ao nome curto ou informe o FQDN em `global.host`. O FQDN tem prioridade. Para homologação em Single Node OpenShift, ajuste `application.pdb.enabled: false`.

### Kubernetes com Ingress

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

Este exemplo usa [HAProxy Technologies com TLS passthrough](https://www.haproxy.com/documentation/kubernetes-ingress/community/configuration-reference/ingress/). Confira a classe real, os pods de origem e o namespace do controlador. Para [Traefik](https://doc.traefik.io/traefik/reference/routing-configuration/kubernetes/ingress/) e [Gateway API](https://gateway-api.sigs.k8s.io/reference/api-types/tlsroute/), siga os [exemplos do chart](../../charts/sigilo/README.md#kubernetes). Sem exposição configurada, permanece o bloqueio de entrada externa. O DNS padrão seleciona CoreDNS em `kube-system`. Ajuste para o seu cluster se necessário.

## Validar e instalar

Confirme o contexto e o namespace existente. Use o mesmo nome de release em todos os comandos. Para renderizar offline no OpenShift, defina o domínio explicitamente.

```bash
kubectl config current-context
valores="$HOME/sigilo.yaml"
helm lint --strict charts/sigilo -f "$valores"
helm template sigilo charts/sigilo -n sigilo -f "$valores" |
  kubectl apply --dry-run=server -n sigilo -f -
```

Para validar com descoberta no OpenShift, substitua a renderização local por este comando.

```bash
helm upgrade --install sigilo charts/sigilo -n sigilo -f "$HOME/sigilo.yaml" \
  --reset-values --dry-run=server
```

Em um ambiente gerenciado por GitOps, verifique se o controlador pode executar o Helm conectado ao cluster para reutilizar o Secret de bootstrap. Para renderização somente offline, use o modo externo com recursos previamente preparados. Para uma instalação ou atualização manual aprovada, execute após a validação e com o tráfego externo bloqueado.

```bash
helm upgrade --install sigilo charts/sigilo -n sigilo -f "$HOME/sigilo.yaml" \
  --reset-values --wait --wait-for-jobs --timeout 15m
helm status sigilo -n sigilo
kubectl -n sigilo get deployments,statefulsets -o custom-columns='NOME:.metadata.name,IMAGEM:.spec.template.spec.containers[*].image'
# Apenas para o perfil Route no OpenShift
oc -n sigilo get route sigilo-gateway -o custom-columns='HOST:.spec.host,TLS:.spec.tls.termination'
```

Confira os workloads, os digests, a exposição selecionada e a prontidão dos pods. Homologue autenticação, consumo concorrente com dados fictícios, isolamento e recuperação antes de abrir o tráfego. Na perda da autoridade de estado, isole o primário antigo e os caches, interrompa as leases e mantenha o tráfego fechado. A recuperação exige nova geração, stores vazios e invalidação dos links e credenciais anteriores.
