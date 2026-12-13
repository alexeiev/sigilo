---
name: sigilo-update
description: Use em mudanças no repositório alexeiev/sigilo para escolher branches e commits semânticos, atualizar o Helm com imagens assinadas ou promover PRs pela dev permanente até main. Inclui verificações de release apenas quando solicitada.
---

# Atualizar o Sigilo

## Preparar a mudança

1. Leia as instruções do projeto e confira `git status -sb`, `git remote -v`, PRs abertos e a revisão publicada. Trabalhe no checkout de `alexeiev/sigilo`. Se a raiz for um projeto interno sem esse remote, localize a cópia de publicação e confira a origem antes de editar. Nunca envie o histórico interno.
2. Execute `git fetch origin --tags`. Preserve as branches permanentes `dev` e `main`. Crie **sempre uma branch nova** de `origin/dev` com `git switch --no-track -c tipo/descricao-curta origin/dev`. Use minúsculas e hífens. Ao retomar uma tarefa em andamento, continue na branch do respectivo PR.
3. Compare `origin/dev...origin/main`. Se houver mudanças da main ausentes em dev, incorpore-as na branch de trabalho e leve a sincronização pelo PR para dev. Pare diante de conflitos de intenção ou alterações alheias inesperadas. Nunca force push, recrie dev ou envie commits direto às branches permanentes.
4. Use a intenção predominante na branch e em cada commit o formato `tipo(escopo): descrição` ou `tipo: descrição`. Prefira inglês nos commits. Exemplo de branch `build/pin-helm-images` e commit `build(helm): pin signed release images`.

| Tipo | Quando usar |
| --- | --- |
| `feat` | Funcionalidade nova (MINOR) |
| `fix` | Correção de defeito (PATCH) |
| `docs` | Somente documentação |
| `test` | Somente testes |
| `build` | Build, dependências e imagens do chart |
| `perf` | Desempenho |
| `style` | Formatação ou lint sem mudança funcional |
| `refactor` | Reorganização sem mudar comportamento |
| `chore` | Manutenção administrativa e ferramentas |
| `ci` | Integração contínua |
| `raw` | Dados, parâmetros e arquivos de configuração |
| `cleanup` | Limpeza de trechos desnecessários |
| `remove` | Remoção de arquivos ou funcionalidades |
| `init` | Inicialização do projeto |
| `revert` | Reversão de commit |
| `security` | Correções de segurança e hardening |

## Atualizar imagens quando aplicável

- Identifique a tag estável solicitada e confira os dois digests nas notas de GitHub Releases e no Docker Hub para a plataforma alvo. Verifique com Cosign cada referência por digest e a identidade exata do workflow da tag conforme `docs/operations/DOCKER-HUB.md`. Interrompa se faltar evidência ou houver divergência.
- Atualize juntos `images.app` e `images.valkey` em `charts/sigilo/values.yaml`. Use `docker.io/ceievfa/sigilo` e `docker.io/ceievfa/sigilo-valkey` com seus respectivos SHA-256. Não use tags móveis. Atualize a versão do chart, appVersion, a anotação `artifacthub.io/images`, o README, o guia de instalação e as expectativas em `tests/local/platform.sh`.
- Execute `helm lint --strict` e `helm template` no Kubernetes e no OpenShift com `--set global.platform=openshift,global.appsDomain=apps.example.test`, também com `--set application.pdb.enabled=false` para SNO. Use um único `values.yaml`, sem substituir os digests. Rode `ah lint --kind helm --path charts`. Confira os quatro workloads e rode `make test-platform` em ambiente descartável. Registre o que exige homologação OpenShift.

## Integrar em duas etapas

1. Execute os testes pertinentes, revise o diff e confira que não há segredos. Confirme a autorização para publicar, abrir e integrar PRs. Envie só a branch de trabalho. Abra PR em rascunho para `dev`, com efeito, critérios de aceite e evidências dos testes.
2. Verifique os checks do SHA atual, a aprovação exigida e a árvore de integração. Corrija falhas na branch de trabalho. Com autorização e CI verde, marque como pronto e integre o PR em `dev`. Preserve a branch `dev` inclusive se o repositório apagar branches automaticamente após o merge.
3. Atualize as referências e confira a árvore realmente integrada em `origin/dev`. Valide esse conteúdo e os checks disponíveis antes de abrir o segundo PR, exclusivamente de `dev` para `main`. Se houver mudanças adicionais, valide o conjunto e confirme o escopo. O PR interno do proprietário pode publicar imagens públicas `dev-<SHA>`. Confira a autorização antes de dispará-lo.
4. Aguarde a CI do segundo PR. Confira novamente o SHA e os requisitos de revisão antes do merge. Preserve o histórico com merge commit e mantenha `dev`. Confirme a árvore de main, a CI final e a existência de dev. Em falha bloqueie a promoção e relate a etapa e o diagnóstico. Não contorne proteções.
5. Apenas com pedido explícito de release, crie nova tag anotada `vX.Y.Z` sobre o commit validado de `origin/main`. Nunca mova uma tag. Acompanhe a pipeline e verifique imagens, assinaturas, binários e checksums. Para uma publicação explicitamente autorizada do chart, use separadamente `chart-vX.Y.Z` com a versão de Chart.yaml. Confira os pré-requisitos em `docs/operations/DOCKER-HUB.md`, a assinatura OCI e a indexação. Não mude a visibilidade do pacote sem autorização. Autorização de merge ou release não autoriza deploy.
