# Instalar o Sigilo no Kubernetes e OpenShift

O chart **0.3.2** usa as imagens Linux AMD64 da [release v1.1.3](https://github.com/alexeiev/sigilo/releases/tag/v1.1.3). Use o [manual do chart](../../charts/sigilo/README.md) para instalar em kind, OpenShift ou Kubernetes. Este guia complementa o manual com verificações da infraestrutura e das imagens.

## Conferir as imagens

Os [valores padrão](../../charts/sigilo/values.yaml) já fixam as referências abaixo. O Gateway inclui a interface web. O núcleo executa o serviço de segredos. Cada Valkey opera isoladamente em memória.

| Workloads | Imagem por digest |
| --- | --- |
| Gateway e núcleo | `docker.io/ceievfa/sigilo@sha256:b073629af2cbccd64ff611c0bb56d3174ecc3a70447ed4d6ed0aef2a80bda1f8` |
| Envelopes e sessões | `docker.io/ceievfa/sigilo-valkey@sha256:4005808587187dbf983b14ed9dd070d024dee598e4b9db795c434f372db52e09` |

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
      --certificate-identity 'https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/v1.1.3' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "$imagem"
  done <<< "$imagens"
)
```

Compare o resultado com a tabela e as [notas da versão](DOCKER-HUB.md#verificar-as-imagens). Pare em caso de divergência. Em produção use digests assinados.

## Preparar o ambiente

- Use um namespace dedicado. A política de negação padrão abrange todo o namespace. Os pods exigem nós Linux AMD64 e acesso às imagens do Docker Hub. Confira se o CNI aplica NetworkPolicies de entrada e saída, com DNS e seletor de primário válidos. No Kubernetes, use Pod Security Restricted e valide `security.fsGroup` para ler os Secrets. No OpenShift, valide SCC `restricted-v2` com UID e grupo atribuídos pela plataforma.
- O padrão instala o PostgreSQL e prepara o banco automaticamente. No modo externo (`postgres.enabled=false`), execute as [migrações](../../backend/migrations) com uma conta dedicada e configure [permissões separadas](../../backend/db). Uma autoridade externa mantém a geração ativa em `lease.json` no ConfigMap `sigilo-active-lease`.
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

Use um dos [perfis do chart](../../charts/sigilo/README.md#instalação) como base. Em cada ambiente, defina o nome da aplicação e confirme a StorageClass. Para banco externo ou autenticação federada, ajuste também `postgresql.*` e `network.identityEgressCIDRs` conforme o ambiente.

- **OpenShift**. Use o [values-openshift.yaml](../../charts/sigilo/values-openshift.yaml). O exemplo do chart define o domínio explicitamente. Se optar pela descoberta, deixe `global.appsDomain` vazio e use um nome curto em `global.host`. O instalador precisa de ler o recurso de cluster `ingresses.config.openshift.io/cluster`. Use o domínio explícito ou o FQDN ao renderizar offline.
- **Kubernetes**. Use o [values-kubernetes.yaml](../../charts/sigilo/values-kubernetes.yaml). Ajuste o DNS, a classe e o namespace do controlador de Ingress. Para Traefik, Gateway API e acesso interno, consulte as [opções de exposição do chart](../../charts/sigilo/README.md#kubernetes).
- **kind**. Use o [values-kind.yaml](../../charts/sigilo/values-kind.yaml) e siga o [exemplo de instalação com port-forward](../../charts/sigilo/README.md#kind-para-testes).

## Validar e instalar

A partir da raiz do repositório, guarde o ficheiro ajustado como `sigilo.yaml`. Confirme o contexto e o namespace existente. Use o mesmo nome de release em todos os comandos. Para renderizar offline no OpenShift, defina o domínio explicitamente.

```bash
kubectl config current-context
valores=./sigilo.yaml
helm lint --strict charts/sigilo -f "$valores"
helm template sigilo charts/sigilo -n sigilo -f "$valores" |
  kubectl apply --dry-run=server -n sigilo -f -
```

Para validar com descoberta no OpenShift, substitua a renderização local por este comando.

```bash
helm upgrade --install sigilo charts/sigilo -n sigilo -f ./sigilo.yaml \
  --reset-values --dry-run=server
```

Em um ambiente gerenciado por GitOps, verifique se o controlador pode executar o Helm conectado ao cluster para reutilizar o Secret de bootstrap. Para renderização somente offline, use o modo externo com recursos previamente preparados. Para uma instalação ou atualização manual aprovada, execute após a validação e com o tráfego externo bloqueado.

```bash
helm upgrade --install sigilo charts/sigilo -n sigilo -f ./sigilo.yaml \
  --reset-values --wait --wait-for-jobs --timeout 15m
helm status sigilo -n sigilo
kubectl -n sigilo get deployments,statefulsets -o custom-columns='NOME:.metadata.name,IMAGEM:.spec.template.spec.containers[*].image'
# Apenas para o perfil Route no OpenShift
oc -n sigilo get route sigilo-gateway -o custom-columns='HOST:.spec.host,TLS:.spec.tls.termination'
```

Confira os workloads, os digests, a exposição selecionada e a prontidão dos pods. Com PostgreSQL integrado, siga o [primeiro acesso](../../charts/sigilo/README.md#primeiro-acesso) para criar o administrador. Homologue autenticação, consumo concorrente com dados fictícios, isolamento e recuperação antes de abrir o tráfego. Na perda da autoridade de estado, isole o primário antigo e os caches, interrompa as leases e mantenha o tráfego fechado. A recuperação exige nova geração, stores vazios e invalidação dos links e credenciais anteriores.
