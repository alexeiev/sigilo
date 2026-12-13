# Contribuir para o Sigilo

Para sugerir uma mudança, descreva o problema, o cenário de uso e o resultado esperado. Ao relatar um erro, inclua versões e passos reproduzíveis com entradas fictícias. Use o canal privado de segurança do repositório, se habilitado, ou contacte a manutenção em privado para relatar vulnerabilidades.

## Preparar o ambiente

Use Go 1.27.5, Node.js 26.14.0, npm 12.2.3 e Make. A verificação do contrato obtém o schema OpenAPI por HTTPS e confere o hash. Para usar uma cópia local do mesmo schema, defina `SIGILO_OAS_SCHEMA_FILE`.

```sh
git fetch origin
git switch --no-track -c docs/exemplo origin/dev
make deps
make verify
git diff --check
```

O build grava os executáveis em `.build/bin/` e a interface em `frontend/dist/`. O alvo `verify` compila a aplicação, executa `go vet`, testes Go com detecção de condições de corrida, vetores Web Crypto e validação OpenAPI. Preserve os lockfiles e use `gofmt` nos arquivos Go alterados.

## Testar uma mudança

Use Docker local com containers Linux, Bash, curl, OpenSSL 3 ou superior e Python 3 com suporte a TLS. Os alvos sobem e encerram ambientes temporários. Deixe `SIGILO_TEST_KEYCLOAK_CONTEXT` e `SIGILO_DEV_TEST_IDENTITIES` sem valor. Nunca aponte os testes para dados ou clusters em uso.

| Comando | Cobertura |
| --- | --- |
| `make smoke` | HTTPS, mTLS, migrações e armazenamento volátil |
| `make test-core` | Concorrência, consumo, revogação, expiração e falhas de confirmação |
| `make test-auth` e `make test-management` | Provedores simulados, sessões, papéis, políticas e tokens |
| `make test-keycloak` | Keycloak descartável, PKCE, escopos e rotação de chaves |
| `SIGILO_TEST_G4=1 make test-browser` | Firefox, login do destinatário e interoperabilidade CLI ↔ navegador |
| `make test-hardening` e `make test-load` | Quotas, retenção e carga sintética |
| `make test-recovery` e `make test-pitr` | Promoção de réplica e recuperação até um ponto no tempo |
| `make test-platform` | Helm, instalação e atualização em kind, descoberta OpenShift simulada, admissão e políticas de rede |

Para o navegador, instale Firefox, GeckoDriver e o `certutil` do NSS. Indique os executáveis por `SIGILO_FIREFOX`, `SIGILO_GECKODRIVER` e `SIGILO_CERTUTIL`. O teste de plataforma usa Helm, kind e kubectl. Para mudanças no chart, valide também com `ah lint --kind helm --path charts` e consulte a [publicação OCI](docs/operations/DOCKER-HUB.md#publicar-o-chart). A CI inclui os testes básicos de `smoke` e `test-auth` nos alvos de integração.

## Abrir um pull request

1. Crie uma nova branch `tipo/descricao-curta` a partir da `dev` atualizada. Em um fork, use a `dev` do projeto de origem como base. Mantenha cada mudança focada e documente as decisões de segurança.
2. Inclua um teste de regressão. Em mudanças de interface, confira PT e EN, teclado, carregamento e falhas. Atualize o [OpenAPI](api/openapi.yaml) se alterar a API.
3. Descreva o efeito para quem usa o Sigilo, os [critérios de aceitação](docs/quality/ACCEPTANCE.md) cobertos, os comandos executados e o que ficou por validar.
4. Revise o diff e os anexos. Mantenha chaves, credenciais, links, cookies e conteúdo fora do Git e dos logs. Os testes de pull request dispensam credenciais de publicação.
5. Use commits semânticos, por exemplo `docs(install): document OpenShift prerequisites`. Abra o primeiro PR para `dev`. Espere a CI e as revisões exigidas antes de integrar.
6. Valide o conteúdo integrado em `dev`. A manutenção abre o segundo PR de `dev` para `main` e aguarda a CI antes do merge. Mantenha `dev` permanentemente. Não faça push direto em nenhuma das duas branches. Releases partem de tags em commits validados da `main`.

A [skill sigilo-update](.agents/skills/sigilo-update/SKILL.md) detalha o fluxo e os tipos aceitos para branches e commits. Use `feat`, `fix`, `docs`, `test`, `build`, `perf`, `style`, `refactor`, `chore`, `ci`, `raw`, `cleanup`, `remove`, `init`, `revert` ou `security` conforme a intenção.

Mantenha a cifra no cliente, o consumo por ação explícita e a recusa de novas entregas após consumo, expiração ou revogação. Em caso de dúvida sobre uma operação, preserve o bloqueio de acesso.
