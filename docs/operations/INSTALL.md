# Preparar o Sigilo para OpenShift

Para experimentar o fluxo em ambiente descartável, siga o [guia de contribuição](../../CONTRIBUTING.md) e execute `make test-browser`. Para instalar uma instância, comece pela validação abaixo. A publicação das imagens não implanta a aplicação.

## Componentes

| Componente | Responsabilidade |
| --- | --- |
| `sigilo` | A mesma imagem fornece Gateway, interface React, Secret Service, migrações e verificação de prontidão. O chart define os comandos de cada processo. |
| `sigilo-valkey` | Dois serviços isolados em memória, um para envelopes cifrados e outro para sessões e quotas. |
| PostgreSQL externo | Primário de metadados, autorização de consumo e auditoria. |
| Provedor de identidade | Configure o OAuth nativo do OpenShift ou Keycloak OIDC com mapeamentos explícitos. IBM IAM depende de validação específica. |

## Validar o chart sem instalar

Obtenha os dois digests de uma [publicação verificada](DOCKER-HUB.md). Defina `DOCKERHUB_NAMESPACE`, `APP_DIGEST` e `STORE_DIGEST` no terminal. Use o formato `sha256:` seguido de 64 dígitos hexadecimais para os digests.

```bash
imagens=(
  --set-string "appImage.repository=docker.io/${DOCKERHUB_NAMESPACE:?}/sigilo"
  --set-string "appImage.digest=${APP_DIGEST:?}"
  --set-string "storeImage.repository=docker.io/${DOCKERHUB_NAMESPACE:?}/sigilo-valkey"
  --set-string "storeImage.digest=${STORE_DIGEST:?}"
)
helm lint --strict charts/sigilo "${imagens[@]}"
helm template sigilo charts/sigilo --namespace sigilo "${imagens[@]}" \
  --set-string originHost=sigilo.example.org
```

## Pré-requisitos do ambiente

- Revise os [valores do chart](../../charts/sigilo/values.yaml). Configure a origem HTTPS, DNS, seletores de rede, saída para o provedor e Route passthrough. Valide o isolamento, a SCC `restricted-v2`, UID arbitrário e sistema de arquivos somente leitura.
- Prepare o primário e execute as [migrações](../../backend/migrations) com uma conta dedicada. Use [permissões separadas](../../backend/db) para os serviços. Configure uma autoridade externa para a geração ativa e o arquivo `lease.json` no ConfigMap referenciado por `leaseConfigMap`.
- Provisione fora do Git os Secrets referenciados em `credentials`. Confira os caminhos e certificados nos [templates](../../charts/sigilo/templates). O Gateway termina TLS, usa mTLS com o núcleo e carrega o catálogo de identidade em `auth.json`. O núcleo exige o certificado cliente com URI `spiffe://sigilo.test/gateway`. Valide os nomes DNS e as CAs de todos os serviços.
- Isole os dois Valkeys por rede, certificado e ACL. Desative swap, dumps, persistência e cópias de segurança de conteúdo. Mantenha `devIdentityAdministration.enabled=false` fora do laboratório.
- Homologue os fluxos de autenticação, concorrência, falha e recuperação antes de abrir o tráfego. Na perda da autoridade de estado, isole o primário antigo e os caches, interrompa as leases e mantenha o tráfego fechado. A recuperação exige nova geração, stores vazios e invalidação dos links e credenciais anteriores.
