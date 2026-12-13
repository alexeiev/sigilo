# Instalar o Sigilo no OpenShift

O chart **0.1.4** usa as imagens Linux AMD64 da [release v1.0.0](https://github.com/alexeiev/sigilo/releases/tag/v1.0.0). Use o diretório [charts/sigilo](../../charts/sigilo) desta revisão. O código-fonte da tag Git `v1.0.0` contém o chart anterior, que exigia os digests na linha de comando.

## Conferir as imagens

Os [valores padrão](../../charts/sigilo/values.yaml) já fixam as referências abaixo. O Gateway inclui a interface web. O núcleo executa o serviço de segredos. Cada Valkey opera isoladamente em memória.

| Workloads | Imagem por digest |
| --- | --- |
| Gateway e núcleo | `docker.io/ceievfa/sigilo@sha256:bf38cb20b528587f49537e365c1615d8fcff3ad8cdeaf770eb7a8a52917cad60` |
| Envelopes e sessões | `docker.io/ceievfa/sigilo-valkey@sha256:94f2e60aa4ad72a35a17a34e1cdb94bc05ae89573597736435bdf31ec1105de2` |

Na raiz do projeto, use Bash, Helm e Cosign 3. Confira a versão do chart e verifique as duas referências renderizadas contra a identidade da release. Esta etapa é local e consulta os registros de imagens e assinaturas.

```bash
(
  set -euo pipefail
  helm show chart charts/sigilo
  helm lint --strict charts/sigilo
  imagens=$(helm template sigilo charts/sigilo --namespace sigilo |
    awk '$1 == "image:" {gsub(/"/, "", $2); print $2}' | sort -u)
  test "$(wc -l <<< "$imagens")" -eq 2
  while read -r imagem; do
    echo "$imagem"
    cosign verify \
      --certificate-identity 'https://github.com/alexeiev/sigilo/.github/workflows/ci.yml@refs/tags/v1.0.0' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "$imagem"
  done <<< "$imagens"
)
```

Compare o resultado com a tabela e as [notas da versão](DOCKER-HUB.md#verificar-as-imagens). Pare em caso de divergência. Em produção use digests assinados. Ao atualizar uma instalação antiga, retire overrides de imagens desatualizados e evite `--reuse-values`.

## Preparar o ambiente

- Use um projeto dedicado, nós Linux AMD64, acesso ao Docker Hub e uma conta com as permissões necessárias no projeto. Em clusters mistos, restrinja o agendamento do projeto aos nós compatíveis. Verifique a SCC `restricted-v2`, UID arbitrário, filesystem raiz somente leitura e aplicação de NetworkPolicies.
- Provisione o primário externo de PostgreSQL, execute as [migrações](../../backend/migrations) com uma conta dedicada e configure [permissões separadas](../../backend/db) para os serviços. Uma autoridade externa deve manter a geração ativa em `lease.json` no ConfigMap `sigilo-active-lease`.
- Configure OAuth nativo do OpenShift ou Keycloak OIDC com mapeamentos explícitos. IBM IAM exige validação específica. Mantenha `devIdentityAdministration.enabled=false`.
- Confira os seletores de DNS, roteador e PostgreSQL, incluindo o ingresso no namespace de dados. Autorize em `identityEgressCIDRs` apenas os destinos aprovados do provedor em HTTPS. A lista vazia bloqueia essa saída.
- A Route padrão usa passthrough. O certificado do Gateway deve cobrir o DNS público e o do núcleo deve cobrir `sigilo-core.sigilo.svc` para a release e o namespace abaixo. O certificado cliente do Gateway deve incluir a URI `spiffe://sigilo.test/gateway`. Valide TLS em todas as conexões.
- Mantenha os Valkeys sem swap, dumps, volumes persistentes, AOF, RDB ou backups. A substituição dos pods pode invalidar links e sessões. Planeje a janela de atualização antes de trocar imagens.

Provisione os quatro Secrets fora do Git e do Helm. Os [templates](../../charts/sigilo/templates) montam seus arquivos em `/run/sigilo`. Confira a leitura pelo UID atribuído pela SCC.

| Secret padrão | Arquivos |
| --- | --- |
| `sigilo-gateway-files` | `server.crt`, `server.key`, `core-ca.crt`, `core-client.crt`, `core-client.key`, `auth.json` e os arquivos referenciados na configuração de autenticação |
| `sigilo-core-files` | `server.crt`, `server.key`, `gateway-ca.crt`, `core.dsn`, CA do PostgreSQL, `cache-password`, `cache-ca.crt`, `cache-client.crt` e `cache-client.key` |
| `sigilo-payload-files` e `sigilo-sessions-files` | Em cada Secret, `server.crt`, `server.key`, `client-ca.crt` e `users.acl`. Use contas, certificados e ACLs distintos para cada serviço. |

## Validar e instalar

Crie um arquivo local de valores **sem credenciais** fora do repositório, por exemplo `$HOME/sigilo-openshift.yaml`. Ajuste este trecho ao ambiente, inclusive os seletores mencionados acima. Substitua o host e a rede de exemplo pelos valores aprovados.

```yaml
originHost: sigilo.apps.example.org
identityEgressCIDRs:
  - 192.0.2.10/32
```

Com o `oc` autenticado, confirme o contexto e o projeto. Os comandos assumem o nome de release `sigilo` e o projeto existente `sigilo`. Para homologação em Single Node OpenShift, acrescente `-f charts/sigilo/values-sno.yaml` antes do arquivo local nos comandos Helm. Esse perfil desabilita os PodDisruptionBudgets.

```bash
oc whoami --show-server
oc project -q
valores="$HOME/sigilo-openshift.yaml"
helm lint --strict charts/sigilo -f "$valores"
helm template sigilo charts/sigilo -n sigilo -f "$valores" |
  oc apply --dry-run=server -n sigilo -f -
```

Em um ambiente gerenciado por GitOps, promova a revisão pelo controlador autorizado. Para uma instalação ou atualização manual aprovada, execute após a validação e com o tráfego externo bloqueado.

```bash
helm upgrade --install sigilo charts/sigilo -n sigilo -f "$valores" \
  --reset-values --wait --timeout 10m
helm status sigilo -n sigilo
oc -n sigilo get deployments,statefulsets -o custom-columns='NOME:.metadata.name,IMAGEM:.spec.template.spec.containers[*].image'
oc -n sigilo get route sigilo-gateway -o custom-columns='HOST:.spec.host,TLS:.spec.tls.termination'
```

Confira os quatro workloads, os dois digests, a Route e a prontidão dos pods. Homologue autenticação, consumo concorrente com dados fictícios, isolamento e recuperação antes de abrir o tráfego. Na perda da autoridade de estado, isole o primário antigo e os caches, interrompa as leases e mantenha o tráfego fechado. A recuperação exige nova geração, stores vazios e invalidação dos links e credenciais anteriores.
