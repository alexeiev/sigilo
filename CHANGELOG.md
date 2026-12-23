# Changelog

## 1.1.3

### sigiloctl

- A ajuda do comando `create` e o guia web incluem um exemplo de Ansible para criar um link de uso único, registrar o resultado e enviá-lo por e-mail.

### Helm 0.3.2

- A política de entrada das Routes usa o seletor de ingress do OpenShift por padrão e aceita namespace e labels explícitos para routers customizados.
- A opção `networkPolicy.enabled` permite desativar as NetworkPolicies do chart, incluindo a do PostgreSQL integrado.

## 1.1.1

### Aplicação

- O primeiro acesso abre o formulário de criação do administrador no endereço HTTPS da aplicação quando esta é exposta. A chave de instalação protege a criação da primeira conta. Em instalações internas, a configuração continua disponível por port-forward do Service.

### Helm 0.3.1

- A Route do OpenShift redireciona HTTP para HTTPS.
- O pacote inclui `values-kind.yaml`, `values-openshift.yaml` e `values-kubernetes.yaml`. O guia apresenta a instalação por plataforma antes da configuração inicial.

## 1.1.0

### Aplicação

- Seletor PT/EN junto ao perfil. A interface muda na hora e guarda a preferência no navegador.
- Rodapé com a versão instalada e acesso ao projeto e ao perfil do autor.
- A configuração inicial permite criar o administrador local sem token no endpoint de setup restrito a localhost. O administrador pode criar, editar, desativar e remover contas locais e atribuir os papéis Admin, User e Auditor.
- Links indisponíveis mostram uma mensagem na página do destinatário. A opção de entrar continua disponível quando o destinatário ainda não está autenticado.

### sigiloctl

- `-u` e `--url` definem o endereço do Sigilo. `--origin` e `SIGILO_ORIGIN` continuam disponíveis.
- A ajuda apresenta os comandos, as opções curtas e longas e exemplos de utilização.
- O portal apresenta um comando de instalação para Linux AMD64, Linux ARM64 e macOS ARM64. O download é público e o instalador verifica a assinatura do manifesto e o checksum do binário.

### Helm 0.3.0

- Instalação com PostgreSQL no namespace por padrão, com opção de banco externo.
- Renovação automática da lease após reinício do PostgreSQL integrado, com bloqueio em caso de restauro. A documentação inclui a configuração para kind, OpenShift e Kubernetes.
