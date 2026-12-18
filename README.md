# <img src="frontend/src/sigilo-mark.png" width="56" height="56" align="center" alt=""> Sigilo

[![Versão](https://img.shields.io/badge/release-v1.1.0-blue)](https://github.com/alexeiev/sigilo/releases/tag/v1.1.0)
[![Licença GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-green)](LICENSE)
[![CI](https://github.com/alexeiev/sigilo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alexeiev/sigilo/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8)](go.mod)
[![API v1](https://img.shields.io/badge/API-v1-007ec6)](api/openapi.yaml)
[![Chart Helm](https://img.shields.io/badge/chart-0.3.0-0f1689)](charts/sigilo/Chart.yaml)
[![OpenShift](https://img.shields.io/badge/OpenShift-restricted--v2-cc0000)](docs/operations/INSTALL.md)

[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/sigilo)](https://artifacthub.io/packages/search?repo=sigilo)
[![Downloads do chart Helm no GHCR](https://img.shields.io/badge/dynamic/json?url=https://ghcr-badge.elias.eu.org/api/alexeiev/sigilo/charts%25252Fsigilo&query=downloadCountRaw&label=GHCR%20downloads&logo=helm&logoColor=white&color=0f1689)](https://github.com/alexeiev/sigilo/pkgs/container/charts%2Fsigilo)

[![Pulls do Sigilo no Docker Hub](https://img.shields.io/docker/pulls/ceievfa/sigilo?logo=docker&label=sigilo%20pulls)](https://hub.docker.com/r/ceievfa/sigilo)
[![Pulls do Sigilo Valkey no Docker Hub](https://img.shields.io/docker/pulls/ceievfa/sigilo-valkey?logo=docker&label=sigilo-valkey%20pulls)](https://hub.docker.com/r/ceievfa/sigilo-valkey)

**Segredos de visualização única** · Compartilhe uma senha ou um texto confidencial por um link temporário. O navegador ou o `sigiloctl` cifra o conteúdo antes de enviá-lo. Você pode revogar o link enquanto ele estiver ativo.

[Como usar](#como-usar) · [CLI](#sigiloctl) · [Instalação](docs/operations/INSTALL.md) · [Docker Hub](docs/operations/DOCKER-HUB.md) · [Contribuir](#como-contribuir)

## Como usar

1. **Crie o link.** Entre na sua instância do Sigilo e abra **Criar segredo**. Digite o conteúdo e escolha a validade permitida pela organização.
2. **Escolha quem pode revelar.** Prefira **Destinatário autenticado e autorizado**. Se a política permitir **Quem tiver o link**, qualquer pessoa com o link completo poderá usá-lo. Confira a seleção antes de criar.
3. **Copie e envie.** Compartilhe o link completo por um canal privado. Ele só aparece na criação. Em **Meus segredos**, consulte o estado e a validade ou use **Revogar link**.
4. **Para receber**, abra o link e selecione **Revelar segredo**. Se for solicitado um login, conclua-o na outra aba e volte à original. Use o conteúdo antes de sair da página.

> Abrir a página ou gerar uma prévia não consome o link. O servidor autoriza **no máximo uma entrega**. Se a conexão cair depois da autorização, o segredo pode se perder. Peça um novo link ao remetente. Nem o administrador consegue recuperar o conteúdo pelo painel.

## sigiloctl

Baixe o executável da sua plataforma em [GitHub Releases](https://github.com/alexeiev/sigilo/releases). Verifique a [assinatura e o SHA-256](docs/operations/DOCKER-HUB.md#verificar-o-sigiloctl) antes de executá-lo.

| Sistema | Arquitetura | Arquivo |
| --- | --- | --- |
| Linux | AMD64 (x86-64) | [`sigiloctl-linux-amd64`](https://github.com/alexeiev/sigilo/releases/latest/download/sigiloctl-linux-amd64) |
| Linux | ARM64 (AArch64) | [`sigiloctl-linux-arm64`](https://github.com/alexeiev/sigilo/releases/latest/download/sigiloctl-linux-arm64) |
| macOS | ARM64 (Apple Silicon) | [`sigiloctl-darwin-arm64`](https://github.com/alexeiev/sigilo/releases/latest/download/sigiloctl-darwin-arm64) |

Para compilar a CLI a partir do código-fonte, use Go 1.27.5 na raiz do repositório. Os exemplos usam Bash e uma instância HTTPS já configurada.

```bash
go build -mod=readonly -trimpath -o ./sigiloctl ./backend/cmd/sigiloctl
./sigiloctl help create
export SIGILO_ORIGIN=https://sigilo.example.org
```

Defina a URL HTTPS da instância, sem caminho nem barra final. Use `-u` ou `--url` depois do comando para substituir `SIGILO_ORIGIN` naquela execução. `--origin` continua a funcionar como alias. Se a instância usar uma CA privada, defina `SIGILO_CA_FILE` com o caminho do certificado PEM confiável.

No menu **Conta → Copiar token**, selecione apenas as permissões necessárias. Para criar, consultar e revogar seus links, os escopos são `secrets:create`, `secrets:read` e `secrets:revoke`. Em um terminal privado, leia o token sem eco e digite o segredo quando a CLI pedir.

```bash
read -rs -p 'Token do Sigilo > ' SIGILO_TOKEN && export SIGILO_TOKEN
printf '\n'
./sigiloctl create -e 30m --show-link --json
./sigiloctl summary
./sigiloctl list -S active
```

A criação devolve o link, o ID e a expiração. Use apenas o **ID** para consultar metadados ou revogar o link. A consulta não consome o segredo.

```bash
./sigiloctl get ID_DO_LINK
./sigiloctl revoke ID_DO_LINK
unset SIGILO_TOKEN
```

### Automação

Use `SIGILO_BEARER_FILE` com um arquivo privado de credencial, por exemplo com modo `0600`. Os nomes em maiúsculas abaixo representam programas do seu ambiente que leem ou recebem os dados por pipes protegidos. Desative o rastreamento de comandos e a captura de saída.

```bash
set -o pipefail
LER_SEGREDO | ./sigiloctl create --pipe-output | ENVIAR_LINK
LER_LINK | ./sigiloctl consume --pipe-output | USAR_SEGREDO
```

No Ansible, execute o `sigiloctl` no host que disponibiliza o binário e a CA, por exemplo no próprio Execution Environment com `connection: local`. Passe o segredo por `stdin` e obtenha o link em `sigilo_created.stdout`. Aplique `no_log: true` também à tarefa que recebe o link para envio.

```yaml
- name: Create a one-time Sigilo link
  ansible.builtin.command:
    argv: [sigiloctl, create, --url, "{{ sigilo_url }}", --expire, 30m, --pipe-output]
    stdin: "{{ sigilo_secret }}"
    stdin_add_newline: false
  environment:
    SIGILO_TOKEN: "{{ sigilo_token }}"
  register: sigilo_created
  no_log: true
```

Para destinatários sem conta, acrescente `--public` a `argv` se a instância permitir links públicos.

Execute cada linha no contexto da respectiva pessoa. A CLI cria links autenticados por padrão. O token pessoal de gestão (PAT) **não autoriza o consumo**. Um link autenticado exige um destinatário humano autorizado e um token de acesso do provedor para a API com `secrets:consume`, quando disponível. Para um link público, consuma sem credencial. Evite repetição automática de criação e consumo.

## Como funciona

- O cliente gera uma chave AES-256-GCM por segredo. A chave fica no fragmento do link. Proteja a URL inteira como protegeria o próprio segredo.
- O Valkey mantém o envelope cifrado em memória com prazo de expiração. O PostgreSQL confirma a transição de estado antes da entrega. A gestão e a auditoria trabalham com metadados.
- A interface em português e inglês e a API compartilham a mesma origem. O acesso depende do provedor habilitado e de permissões explícitas. O OAuth nativo do OpenShift e o OIDC do Keycloak têm configurações distintas.

Consulte o [contrato OpenAPI 3.1](api/openapi.yaml), o [protocolo criptográfico](docs/architecture/CRYPTO-PROTOCOL.md) e os [critérios de aceitação](docs/quality/ACCEPTANCE.md).

## Instalação e imagens

Consulte o [chart no Artifact Hub](https://artifacthub.io/packages/helm/sigilo/sigilo) e o [total de downloads do pacote no GHCR](https://github.com/alexeiev/sigilo/pkgs/container/charts%2Fsigilo).

O [chart Helm 0.3.0](charts/sigilo/README.md) instala as imagens assinadas da v1.1.0 em Kubernetes ou OpenShift com um único [values.yaml](charts/sigilo/values.yaml). Instala um PostgreSQL dedicado por padrão num único comando Helm e pode usar um primário externo. No OpenShift, o Helm pode completar o nome curto da aplicação com o domínio do cluster. Consulte o [guia de instalação](docs/operations/INSTALL.md) para preparar certificados, rede e serviços externos. O projeto está em validação. O uso em produção exige homologação do ambiente.

O [GitHub Actions](.github/workflows/ci.yml) executa os testes em pull requests, em `main` e nas tags de versão. Com os testes aprovados, constrói e verifica `sigilo` e `sigilo-valkey`. O PR interno autorizado de `dev` para `main` publica [sigilo](https://hub.docker.com/r/ceievfa/sigilo) e [sigilo-valkey](https://hub.docker.com/r/ceievfa/sigilo-valkey) com a tag `dev-<SHA>`. Uma nova tag `vX.Y.Z` em um commit integrado à `main` publica as imagens no Docker Hub e cria a GitHub Release com os binários do `sigiloctl`. A tag independente `chart-vX.Y.Z` publica o chart assinado no GHCR para indexação pelo [Artifact Hub](docs/operations/DOCKER-HUB.md#publicar-o-chart). Veja [configuração, assinatura e verificação](docs/operations/DOCKER-HUB.md).

## Como contribuir

Abra uma issue com o comportamento esperado e uma reprodução com dados fictícios. Para enviar código, crie uma branch `tipo/descricao` a partir de `dev`, inclua testes e documentação e abra um PR para `dev`. Após a validação, a promoção para `main` ocorre por um segundo PR. Para começar na raiz do projeto, use Go 1.27.5, Node.js 26.14.0, npm 12.2.3 e Make.

```sh
make deps
make verify
```

O [guia de contribuição](CONTRIBUTING.md) lista as integrações locais e as verificações de segurança. Relate vulnerabilidades em privado. Nunca publique links de consumo, credenciais, corpos de requisições ou capturas com dados pessoais.

## Licença

O Sigilo é distribuído sob a [GNU General Public License, versão 3 (GPL-3.0)](LICENSE).
