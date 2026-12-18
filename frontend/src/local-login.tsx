import {Button, Form, FormGroup, TextInput, Title} from '@patternfly/react-core';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, code, type Provider, type Principal} from './api';
import {useMessages, Status} from './shell';
import {useLanguage} from './language';

const english = {
  welcome: 'Welcome to Sigilo', start: 'Create a local administrator account to get started.',
  secureSetup: 'Open the setup page using the Kubernetes port forward shown by Helm.', openSetup: 'Open local setup',
  ready: 'Administrator account is ready', enter: 'Go to Sigilo',
  username: 'Username', password: 'Password', confirm: 'Confirm password', key: 'Installation key',
  create: 'Create administrator', minimum: 'Use at least 15 characters.',
  mismatch: 'The passwords do not match.', invalid: 'Could not sign in with those credentials.',
  setupFailed: 'Could not create the administrator. Check the password or reload if setup is already complete.',
};
const portuguese = {
  welcome: 'Bem-vindo ao Sigilo', start: 'Crie uma conta de administrador local para começar.',
  secureSetup: 'Abra a página de configuração pelo encaminhamento de porta do Kubernetes indicado pelo Helm.', openSetup: 'Abrir configuração local',
  ready: 'Conta de administrador pronta', enter: 'Abrir o Sigilo',
  username: 'Nome de utilizador', password: 'Senha', confirm: 'Confirmar senha', key: 'Chave de instalação',
  create: 'Criar administrador', minimum: 'Use pelo menos 15 caracteres.',
  mismatch: 'As senhas são diferentes.', invalid: 'Não foi possível entrar com essas credenciais.',
  setupFailed: 'Não foi possível criar o administrador. Confira a senha ou recarregue se a configuração já foi concluída.',
};

export function LocalLogin({provider, onSignedIn}: {provider: Provider; onSignedIn?: () => void}) {
  const msg = useMessages();
  const copy = useLanguage().language === 'en' ? english : portuguese;
  const bootstrap = Boolean(provider.bootstrap);
  const setupOrigin = provider.setup_url;
  const setupPage = setupOrigin === location.origin;
  const [expanded, setExpanded] = useState(bootstrap);
  const [finished, setFinished] = useState(!bootstrap && setupPage);
  const [problem, setProblem] = useState<'mismatch' | 'notAllowed' | 'unavailable' | 'setupFailed' | 'invalid'>();
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const password = useRef<HTMLInputElement>(null);
  const confirmation = useRef<HTMLInputElement>(null);
  const username = useRef<HTMLInputElement>(null);
  const key = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const clear = () => {
      for (const field of [password, confirmation, key]) if (field.current) field.current.value = '';
    };
    window.addEventListener('pagehide', clear);
    return () => window.removeEventListener('pagehide', clear);
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || !password.current) return;
    const value = password.current.value;
    if (bootstrap && value !== confirmation.current?.value) { setProblem('mismatch'); return; }
    const input = {
      username: bootstrap ? 'admin' : username.current?.value, password: value,
      ...(bootstrap && !setupPage ? {bootstrap_key: key.current?.value ?? ''} : {}),
    };
    password.current.value = '';
    if (confirmation.current) confirmation.current.value = '';
    if (key.current) key.current.value = '';
    pending.current = true;
    setBusy(true);
    setProblem(undefined);
    try {
      await api('/auth/local/' + (bootstrap ? 'bootstrap' : 'login'), {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(input),
      });
      if (setupPage) setFinished(true);
      else if (onSignedIn) {
        const account = await api<Principal>('/api/v1/me');
        if (account.recipient) onSignedIn();
        else setProblem('notAllowed');
      }
      else location.assign('/');
    } catch (error) {
      setProblem(code(error) === 429 || code(error) >= 500 ? 'unavailable' : bootstrap ? 'setupFailed' : 'invalid');
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  if (finished) return <>
    <Title id="access-title" headingLevel="h1" size="2xl">{copy.ready}</Title>
    <Button component="a" href={provider.workspace_url} variant="primary">{copy.enter}</Button>
  </>;

  if (bootstrap && setupOrigin && !setupPage) return <>
    <Title id="access-title" headingLevel="h1" size="2xl">{copy.welcome}</Title>
    <p>{copy.start} {copy.secureSetup}</p>
    <Button component="a" href={setupOrigin} variant="primary">{copy.openSetup}</Button>
  </>;

  return <div className="sigilo-local-signin">
    {bootstrap ? <>
      <Title id={setupPage ? 'access-title' : undefined} headingLevel={setupPage ? 'h1' : 'h2'} size="2xl">{copy.welcome}</Title>
      <p>{copy.start} {copy.minimum}</p>
    </> : <Button variant="secondary" aria-expanded={expanded} aria-controls={expanded ? 'local-signin' : undefined}
      onClick={() => {setExpanded(!expanded); setProblem(undefined);}}>{msg.localAdmin}</Button>}
    {expanded && <Form id="local-signin" onSubmit={event => void submit(event)}>
      <FormGroup label={copy.username} fieldId="local-username" isRequired>
        <TextInput id="local-username" ref={username} defaultValue={bootstrap ? 'admin' : undefined} autoComplete="username"
          readOnlyVariant={bootstrap ? 'default' : undefined} maxLength={64} isRequired isDisabled={busy} />
      </FormGroup>
      {bootstrap && !setupPage && <FormGroup label={copy.key} fieldId="installation-key" isRequired>
        <TextInput id="installation-key" ref={key} type="password" autoComplete="off" maxLength={128} isRequired isDisabled={busy} />
      </FormGroup>}
      <FormGroup label={copy.password} fieldId="local-password" isRequired>
        <TextInput id="local-password" ref={password} type="password" minLength={bootstrap ? 15 : undefined}
          autoComplete={bootstrap ? 'new-password' : 'current-password'} maxLength={1024} isRequired isDisabled={busy} />
      </FormGroup>
      {bootstrap && <FormGroup label={copy.confirm} fieldId="local-confirm" isRequired>
        <TextInput id="local-confirm" ref={confirmation} type="password" autoComplete="new-password" maxLength={1024} isRequired isDisabled={busy} />
      </FormGroup>}
      <Status message={problem === 'unavailable' || problem === 'notAllowed' ? msg[problem] : problem ? copy[problem] : ''} error />
      <Button type="submit" isDisabled={busy}>{busy ? msg.busy : bootstrap ? copy.create : msg.login}</Button>
    </Form>}
  </div>;
}
