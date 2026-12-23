# Publicar uma versão do Sigilo

O [workflow CI](../../.github/workflows/ci.yml) produz duas imagens Linux AMD64 para o Docker Hub e três binários do `sigiloctl` para o GitHub Releases. As versões estáveis também publicam a imagem da aplicação em `ghcr.io/alexeiev/sigilo`. O chart usa os repositórios `docker.io/ceievfa/sigilo` e `docker.io/ceievfa/sigilo-valkey` com digests distintos. A pipeline não executa deploy.

## Configurar uma vez

1. Crie os dois repositórios no Docker Hub. Reserve uma conta de automação e um [token de acesso do Docker Hub](https://docs.docker.com/security/access-tokens/) com validade definida e acesso de leitura e escrita aos destinos. Dispense a permissão de exclusão.
2. No GitHub, em **Settings → Environments**, crie o [ambiente protegido](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) `dockerhub`. Restrinja o acesso às tags `v*` e à referência de integração dos PRs autorizados. Configure revisão da publicação quando disponível e proteja a escrita na branch `dev` e nos workflows. Proteja também `main` e a criação, alteração e remoção das tags com regras do repositório.
3. Cadastre os valores abaixo **no ambiente**. Nunca coloque o token no código, em arquivos versionados, em argumentos de build ou em valores Helm.

| Tipo | Nome | Valor |
| --- | --- | --- |
| Environment secret | `DOCKERHUB_USERNAME` | Usuário da conta de automação |
| Environment secret | `DOCKERHUB_TOKEN` | Token de acesso da conta |
| Environment variable | `DOCKERHUB_NAMESPACE` | `ceievfa`, conferido antes do login |

O job final usa o `GITHUB_TOKEN` temporário com `contents: write` para criar a release no próprio repositório. As assinaturas usam OIDC. Não é necessário cadastrar um token pessoal do GitHub.

## Imagens de desenvolvimento

Ao abrir ou atualizar um PR interno de `dev` para `main`, a CI publica as duas imagens se o autor do PR e quem disparou a execução forem o proprietário de `alexeiev/sigilo`. A tag `dev-<SHA>` usa o SHA completo do commit de integração testado pelo GitHub. Consulte o resumo da execução para obter as referências por digest. Os repositórios de imagens são públicos. O ambiente `dockerhub` fica restrito ao job de publicação, sem checkout do código do PR.

A publicação exige os testes, a verificação de credenciais, a validação das imagens, os inventários e a análise de vulnerabilidades. Cada imagem recebe uma assinatura Cosign. Para verificar um build de PR, use a identidade do workflow com o sufixo `@refs/pull/NUMERO/merge`. A release de binários e as tags de versão continuam exclusivas do fluxo abaixo.

## Ciclo de uma versão

1. Pull requests e pushes em `main` executam a matriz de testes e o Gitleaks. Depois, o runner constrói as duas imagens. O ensaio de recuperação usa essas imagens com UID arbitrário. O Trivy gera SBOMs CycloneDX e bloqueia vulnerabilidades altas ou críticas.
2. Para publicar uma revisão aprovada já integrada a `main`, crie uma tag nova no formato `vX.Y.Z`. Exemplo de comandos para o responsável pela versão, após confirmar o commit e a disponibilidade do número.

   ```sh
   git fetch origin main --tags
   git tag -a v1.1.3 origin/main -m "Sigilo v1.1.3"
   git push origin refs/tags/v1.1.3
   ```

3. A CI verifica o formato da tag e se o commit pertence ao histórico de `origin/main`. Só uma nova tag de versão pode criar uma GitHub Release. A CI repete os testes e o build, extrai os binários da imagem testada e confere as plataformas, os hashes e a versão do executável Linux AMD64.
4. Revise os resultados e o artefato `sbom` antes de aprovar a publicação no ambiente `dockerhub`. Os artefatos intermediários ficam disponíveis por sete dias. O job de publicação carrega as imagens sem recompilar, assina o manifesto SHA-256 com [Cosign](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/), envia as duas imagens com a tag de versão e assina cada digest.
5. Depois de assinar as duas imagens, a CI compara a versão com as releases estáveis já publicadas. Para a versão mais recente, atualiza `latest` nos dois repositórios e confere se cada digest coincide com o da tag de versão. Builds de PR não alteram `latest`. Em produção, use sempre os digests assinados.
6. O job `mirror_app` copia a imagem da aplicação para o GHCR, confere o mesmo digest e assina a referência nesse registry. Usa o `GITHUB_TOKEN` com `packages: write`. No primeiro envio, o GHCR pode criar o pacote com visibilidade privada. [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)
7. O job `release` cria a [GitHub Release](https://cli.github.com/manual/gh_release_create) com notas automáticas, os digests das imagens e cinco anexos. São os executáveis para Linux AMD64, Linux ARM64 e macOS ARM64, o manifesto e a assinatura. A opção `--verify-tag` exige que a tag já exista.

Se alguma etapa falhar, confira o resumo da execução, os dois repositórios de imagens e eventuais rascunhos no GitHub. Não promova uma versão incompleta nem mova a tag. Investigue a causa antes de preparar uma nova versão.

## Verificar o sigiloctl

Na mesma pasta, guarde o executável da sua plataforma, `sigiloctl-sha256.txt` e `sigiloctl-sha256.sigstore.json` da mesma release. Use Cosign 3 e Bash. Substitua a versão e o nome do arquivo conforme necessário. Confira a identidade do repositório de origem antes de executar.

```bash
(
  set -euo pipefail
  repo=alexeiev/sigilo
  versao=v1.1.3
  arquivo=sigiloctl-linux-arm64
  cosign verify-blob --bundle sigiloctl-sha256.sigstore.json \
    --certificate-identity "https://github.com/$repo/.github/workflows/ci.yml@refs/tags/$versao" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    sigiloctl-sha256.txt
  esperado=$(awk -v nome="$arquivo" '$2 == nome {print $1}' sigiloctl-sha256.txt)
  [[ "$esperado" =~ ^[0-9a-f]{64}$ ]]
  if command -v sha256sum >/dev/null; then
    atual=$(sha256sum < "$arquivo")
  else
    atual=$(shasum -a 256 < "$arquivo")
  fi
  [[ "${atual%% *}" == "$esperado" ]]
  install -m 0755 "$arquivo" ./sigiloctl
  ./sigiloctl --version
)
```

## Verificar as imagens

Defina `GITHUB_REPOSITORY` como `conta/repositório`, `VERSION` como a tag e `IMAGE` como a referência completa com `@sha256:…`. Execute a [verificação do Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) para cada imagem, conferindo o repositório, a versão e o digest esperados.

```bash
cosign verify \
  --certificate-identity "https://github.com/${GITHUB_REPOSITORY:?}/.github/workflows/ci.yml@refs/tags/${VERSION:?}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "${IMAGE:?}"
```

A imagem serve o instalador em `/download/cli` sem autenticação. O build inclui os três executáveis, o manifesto SHA-256 e a assinatura SSH usada pelo instalador. Por padrão, a etapa `cli` gera um signatário efémero e inclui apenas a chave pública na imagem. Essa assinatura acompanha o build e pode variar entre builds do mesmo código. Para usar um signatário próprio, forneça a chave via `sigiloctl_signer` do BuildKit e, opcionalmente, a lista `sigiloctl_allowed_signers` com a identidade `sigiloctl`. Invalide o cache da etapa `cli` ao trocar ou remover o signatário. O GitHub Releases continua a publicar o manifesto com assinatura Cosign verificável separadamente.

Para validar uma CA privada fornecida pelo operador, use o mesmo certificado para o script e para as transferências que o script faz:

```bash
export SIGILO_CA_FILE=/caminho/sigilo-ca.crt
curl --cacert "$SIGILO_CA_FILE" -fsSL https://sigilo.example.org/download/cli | bash
```

O portal mostra o comando com `-k` para facilitar os testes com CA privada. Nesse modo, a origem do script e da chave que ele carrega depende da ligação inicial. Quando a CA está disponível, use o comando com `--cacert` acima para verificar essa ligação.

## Publicar o chart

O chart e a aplicação têm versões independentes. A tag da aplicação `v1.1.3` identifica as imagens já assinadas. A versão `0.3.2` do chart usa estas imagens, com a tag `chart-v0.3.2`. A tag do chart não atualiza as imagens no Docker Hub, a tag `latest` ou o GitHub Release da aplicação.

1. Em uma branch de trabalho, revise `Chart.yaml`, `values.yaml`, a anotação `artifacthub.io/images`, o README, a licença e as expectativas do teste de plataforma. Use os digests assinados do Sigilo e Valkey da versão declarada em `appVersion`. O PostgreSQL opcional usa uma imagem oficial fixada por digest. Confira a versão e o checksum do subchart no repositório de origem quando atualizar a dependência. Execute `make test-platform` e `ah lint --kind helm --path charts`. Promova por PR para `dev` e depois para `main`.
2. Confira o artefato `helm-chart` da CI, incluindo `SHA256SUMS`. Inspecione os arquivos do pacote, pois poderão ficar acessíveis sem autenticação. Verifique a permissão de escrita do workflow no pacote `alexeiev/charts/sigilo` se este já existir. A publicação usa o `GITHUB_TOKEN` temporário com `packages: write` somente no job de distribuição. A assinatura usa OIDC.
3. Após autorização de publicação e confirmação da CI da revisão em `origin/main`, crie a tag anotada. Exemplo para o chart 0.3.2.

   ```bash
   git fetch origin main --tags
   git tag -a chart-v0.3.2 origin/main -m "Sigilo Helm chart 0.3.2"
   git push origin refs/tags/chart-v0.3.2
   ```

4. A CI verifica a origem e a versão, executa a matriz, o Gitleaks e os testes das imagens. A suíte de plataforma testa o pacote e valida os metadados com a CLI do Artifact Hub. O job do GHCR verifica o checksum do pacote e as assinaturas das duas imagens Sigilo renderizadas com `postgres.enabled=false`. A suíte de plataforma testa os digests fixados do PostgreSQL e do cliente da API do renovador no perfil integrado. Publica o mesmo arquivo em `oci://ghcr.io/alexeiev/charts/sigilo`, lê por digest, compara os bytes e assina o manifesto OCI com Cosign. Confira o digest no resumo e siga o [guia de verificação do chart](../../charts/sigilo/README.md#verificar-a-assinatura-do-pacote).
5. Se o envio concluir e uma verificação posterior falhar, bloqueie o uso da versão até investigar o digest, o pacote e as assinaturas. A pipeline recusa substituir uma versão já publicada. Preserve as tags existentes e use nova versão para correções.

### Cadastro e indexação no Artifact Hub

O primeiro pacote de uma conta pessoal é privado por padrão. Com autorização específica do proprietário, altere a [visibilidade do pacote no GHCR](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility) para pública. Essa mudança é irreversível para o pacote. O repositório de código pode continuar privado. Valide o acesso anônimo ao chart antes do cadastro.

No painel do [Artifact Hub](https://artifacthub.io/docs/topics/repositories/helm-charts/), registre uma vez o repositório do tipo Helm com URL `oci://ghcr.io/alexeiev/charts/sigilo`. O catálogo indexa automaticamente as próximas versões SemVer. Para associar os metadados do repositório, configure no GitHub a variável de repositório opcional `ARTIFACTHUB_REPOSITORY_ID` com o UUID atribuído pelo catálogo. A próxima publicação envia `artifacthub-repo.yml` via ORAS com a tag especial `artifacthub.io`. O workflow não muda visibilidade nem cria uma conta no catálogo.
