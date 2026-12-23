import {Button} from '@patternfly/react-core';
import {CopyIcon} from '@patternfly/react-icons';
import {useState, type ReactNode} from 'react';
import {useMessages, Status} from './shell';
import {useLanguage} from './language';
import './sigiloctl-guide.css';

const english = {
  install: 'Download sigiloctl',
  credentials: 'Set your token',
  tokenPrompt: 'Sigilo token',
  tokenHelp: 'Copy your token from the account menu and paste it at the hidden Bash prompt. Select the corresponding permission when creating the token. Listing and lookup use Consult own links.',
  ca: 'For a private CA, set SIGILO_CA_FILE.',
  create: 'Create a secret',
  createHelp: 'Type your secret at the hidden prompt. The command returns the link and its ID. Use -e 30m or --expire 2h to set its lifetime within server policy.',
  ansible: 'Create and send a link with Ansible',
  ansibleHelp: 'Install sigiloctl on the host that runs the command and make community.general available in Ansible. Supply the secret and token through Ansible Vault or your automation platform’s credentials. Set sigilo_ca_file to the trusted CA PEM on that host, or remove SIGILO_CA_FILE if the host already trusts the issuer.',
  ansibleCreate: 'Create a one-time Sigilo link',
  ansibleMail: 'Email the Sigilo link',
  ansibleSubject: 'One-time Sigilo link',
  list: 'List my links',
  active: 'List active links',
  viewed: 'List viewed links',
  get: 'Consult by ID',
  revoke: 'Revoke a secret',
  idHelp: 'Replace LINK_ID with the ID returned when creating or listing links.',
  id: 'LINK_ID',
  command: 'Copy command',
};
const portuguese = {
  install: 'Descarregar o sigiloctl',
  credentials: 'Configurar o token',
  tokenPrompt: 'Token do Sigilo',
  tokenHelp: 'Copie o token no menu da conta e cole-o no campo oculto do Bash. Ao gerar o token, selecione a permissão da operação. Para listar e consultar, marque «Consultar os próprios links».',
  ca: 'Para uma CA privada, defina SIGILO_CA_FILE.',
  create: 'Criar um segredo',
  createHelp: 'Escreva o segredo no campo oculto. O comando devolve o link e o respetivo ID. Use -e 30m ou --expire 2h para definir a validade dentro da política do servidor.',
  ansible: 'Criar e enviar um link com Ansible',
  ansibleHelp: 'Instale o sigiloctl no host que executa o comando e disponibilize community.general no Ansible. Forneça o segredo e o token pelo Ansible Vault ou pelas credenciais da plataforma de automação. Aponte sigilo_ca_file para o PEM da CA confiável nesse host ou remova SIGILO_CA_FILE se o host já confiar na CA emissora.',
  ansibleCreate: 'Criar um link Sigilo de uso único',
  ansibleMail: 'Enviar o link Sigilo por e-mail',
  ansibleSubject: 'Link Sigilo de uso único',
  list: 'Listar os meus links',
  active: 'Listar links ativos',
  viewed: 'Listar links visualizados',
  get: 'Consultar por ID',
  revoke: 'Revogar um segredo',
  idHelp: 'Troque ID_DO_LINK pelo ID devolvido na criação ou na listagem.',
  id: 'ID_DO_LINK',
  command: 'Copiar comando',
};

function Example({id, title, command, children}: {id: string; title: string; command: string; children?: ReactNode}) {
  const msg = useMessages();
  const copy = useLanguage().language === 'en' ? english : portuguese;
  const [notice, setNotice] = useState<'copied' | 'clipboardFailed'>();
  return <section className="sigilo-cli-example" aria-labelledby={id}>
    <h2 id={id}>{title}</h2>
    {children}
    <pre tabIndex={0}><code>{command}</code></pre>
    <div className="sigilo-cli-copy">
      <Button variant="secondary" icon={<CopyIcon />} aria-label={copy.command + ' · ' + title} onClick={() => {
        void navigator.clipboard.writeText(command).then(() => setNotice('copied'), () => setNotice('clipboardFailed'));
      }}>{copy.command}</Button>
      <Status message={notice ? msg[notice] : ''} error={notice === 'clipboardFailed'} />
    </div>
  </section>;
}

export function SigiloctlGuide() {
  const copy = useLanguage().language === 'en' ? english : portuguese;
  const origin = location.origin;
  const target = ' -u ' + origin;
  const ansible = `- name: ${copy.ansibleCreate}
  ansible.builtin.command:
    argv: [sigiloctl, create, --expire, 30m, --pipe-output]
    stdin: "{{ sigilo_secret }}"
    stdin_add_newline: false
  environment:
    SIGILO_ORIGIN: ${JSON.stringify(origin)}
    SIGILO_TOKEN: "{{ sigilo_token }}"
    SIGILO_CA_FILE: "{{ sigilo_ca_file }}"
  register: sigilo_created
  no_log: true

- name: ${copy.ansibleMail}
  community.general.mail:
    host: "{{ smtp_host }}"
    port: 587
    secure: starttls
    sender: "{{ smtp_sender }}"
    to: "{{ sigilo_recipient }}"
    subject: "${copy.ansibleSubject}"
    body: "{{ sigilo_created.stdout }}"
  no_log: true`;
  return <div className="sigilo-cli-guide">
    <Example id="cli-install" title={copy.install} command={'curl -kfsSL ' + origin + '/download/cli | bash'} />
    <Example id="cli-token" title={copy.credentials} command={"read -rs -p '" + copy.tokenPrompt + " > ' SIGILO_TOKEN && export SIGILO_TOKEN"}>
      <p>{copy.tokenHelp} {copy.ca}</p>
    </Example>
    <Example id="cli-create" title={copy.create} command={'./sigiloctl create' + target + ' -e 30m --show-link --json'}>
      <p>{copy.createHelp}</p>
    </Example>
    <Example id="cli-ansible" title={copy.ansible} command={ansible}>
      <p>{copy.ansibleHelp}</p>
    </Example>
    <Example id="cli-list" title={copy.list} command={'./sigiloctl list' + target} />
    <Example id="cli-active" title={copy.active} command={'./sigiloctl list' + target + ' -S active'} />
    <Example id="cli-viewed" title={copy.viewed} command={'./sigiloctl list' + target + ' --status consumed'} />
    <Example id="cli-get" title={copy.get} command={'./sigiloctl get' + target + ' ' + copy.id}>
      <p>{copy.idHelp}</p>
    </Example>
    <Example id="cli-revoke" title={copy.revoke} command={'./sigiloctl revoke' + target + ' ' + copy.id} />
  </div>;
}
