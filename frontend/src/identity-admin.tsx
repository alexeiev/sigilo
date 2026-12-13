import {Button, Form, FormGroup, TextInput, Title} from '@patternfly/react-core';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, authenticatedRequest, code, type Provider} from './api';
import {PencilAltIcon, PlusIcon, TrashIcon} from '@patternfly/react-icons';
import {msg, providerName, Status} from './shell';
import './identity-admin.css';

const english = navigator.language.toLowerCase().startsWith('en');
const copy = english ? {
  bootstrap: 'Set up the local administrator',
  bootstrapKey: 'Installation key',
  bootstrapHint: 'Use the installation key supplied by the OpenShift operator and select a password of at least 15 characters.',
  password: 'Password', failed: 'Could not sign in with those credentials.',
  installFailed: 'Setup failed. Check the key and password, or reload if the account was already created.',
  help: 'Test and enable provider profiles prepared by the OpenShift operator.',
  empty: 'No federated providers have been prepared.',
  label: 'Sign-in label', issuer: 'Issuer', client: 'Client ID', callback: 'Callback URL',
  tested: 'Test passed', untested: 'Test required', blocked: 'Exact callback protection pending', visible: 'Enabled', hidden: 'Disabled',
  test: 'Test sign-in', enable: 'Enable', disable: 'Disable', save: 'Save label', saved: 'Provider updated.',
  testOK: 'Provider sign-in verified. You can now enable it.', testError: 'The provider sign-in test failed.',
  conflict: 'Test this provider with its current configuration before enabling it.',
} : {
  bootstrap: 'Configurar administrador local',
  bootstrapKey: 'Chave de instalação',
  bootstrapHint: 'Use a chave de instalação fornecida pelo operador do OpenShift e escolha uma senha de pelo menos 15 caracteres.',
  password: 'Senha', failed: 'Não foi possível entrar com essas credenciais.',
  installFailed: 'A configuração falhou. Confira a chave e a senha ou recarregue se a conta já tiver sido criada.',
  help: 'Teste e habilite os perfis preparados pelo operador do OpenShift.',
  empty: 'Nenhum provedor federado foi preparado.',
  label: 'Nome no login', issuer: 'Emissor', client: 'ID do cliente', callback: 'URL de callback',
  tested: 'Teste concluído', untested: 'Teste necessário', blocked: 'Proteção do callback exato pendente', visible: 'Habilitado', hidden: 'Desabilitado',
  test: 'Testar login', enable: 'Habilitar', disable: 'Desabilitar', save: 'Salvar nome', saved: 'Provedor atualizado.',
  testOK: 'Login verificado. O provedor pode ser habilitado.', testError: 'O teste de login do provedor falhou.',
  conflict: 'Teste o provedor com a configuração atual antes de habilitá-lo.',
};

export function LocalAdminLogin({bootstrap}: {bootstrap: boolean}) {
  const [expanded, setExpanded] = useState(false);
  const [problem, setProblem] = useState('');
  const [busy, setBusy] = useState(false);
  const password = useRef<HTMLInputElement>(null);
  const key = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const clear = () => {
      if (password.current) password.current.value = '';
      if (key.current) key.current.value = '';
    };
    addEventListener('pagehide', clear);
    return () => removeEventListener('pagehide', clear);
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !password.current) return;
    const input = {
      username: 'admin', password: password.current.value,
      ...(bootstrap ? {bootstrap_key: key.current?.value ?? ''} : {}),
    };
    password.current.value = '';
    if (key.current) key.current.value = '';
    setBusy(true);
    setProblem('');
    try {
      await api('/auth/local/' + (bootstrap ? 'bootstrap' : 'login'), {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(input),
      });
      location.assign(bootstrap ? '/admin/authentication' : '/');
    } catch (error) {
      setProblem(code(error) === 429 || code(error) >= 500 ? msg.unavailable : bootstrap ? copy.installFailed : copy.failed);
    } finally {
      setBusy(false);
    }
  }

  return <div className="sigilo-local-signin">
    <Button variant="secondary" aria-expanded={expanded} aria-controls={expanded ? 'local-signin' : undefined}
      onClick={() => {setExpanded(!expanded); setProblem('');}}>
      {bootstrap ? copy.bootstrap : msg.localAdmin}
    </Button>
    {expanded && <Form id="local-signin" onSubmit={event => void submit(event)}>
      {bootstrap && <p>{copy.bootstrapHint}</p>}
      <input type="hidden" name="username" value="admin" autoComplete="username" />
      {bootstrap && <FormGroup label={copy.bootstrapKey} fieldId="installation-key" isRequired>
        <TextInput id="installation-key" ref={key} type="password" autoComplete="off" maxLength={128} required isDisabled={busy} />
      </FormGroup>}
      <FormGroup label={copy.password} fieldId="admin-password" isRequired>
        <TextInput id="admin-password" ref={password} type="password" minLength={bootstrap ? 15 : undefined}
          autoComplete={bootstrap ? 'new-password' : 'current-password'} maxLength={1024} required isDisabled={busy} />
      </FormGroup>
      <Status message={problem} error />
      <Button type="submit" isDisabled={busy}>{busy ? msg.busy : bootstrap ? copy.bootstrap : msg.login}</Button>
    </Form>}
  </div>;
}

const route = '/api/v1/admin/authentication/providers';
type Profile = Provider & {
  enabled: boolean; tested: boolean; blocked: boolean;
  issuer: string; client_id: string; callback: string; source: string; ca_uploaded: boolean;
};
type Source = {
  id: string; kind: Provider['kind']; issuer: string; client_id: string; credential_editable: boolean;
};
type Editor = {profile?: Profile; remove?: boolean; message?: string};
type OIDCKind = 'keycloak' | 'oidc' | 'ibm';
const text = english ? {
  new: 'Add provider', edit: 'Edit', remove: 'Delete', type: 'Provider type', id: 'Profile identifier',
  existing: 'Use an existing issuer', ca: 'Private CA certificate (PEM)',
  caHint: 'Upload a CA certificate when the issuer uses private TLS. Otherwise the system trust store is used.',
  caStored: 'A private CA is configured. Upload a file to replace it.', caRemove: 'Use system trust',
  caError: 'Choose a PEM file of up to 16 KiB containing only CA certificates.',
  issuerHint: 'Enter the HTTPS issuer URL. For Keycloak, use the realm URL.',
  connection: 'Register this exact redirect URI in the provider’s client configuration.',
  testConnection: 'Could not verify the provider. Check the issuer URL, TLS certificate, and network access.',
  mapped: 'If this profile already has linked accounts, create a new profile to change its issuer.',
  clientSecret: 'Client secret', keycloakRedirect: 'Valid redirect URIs',
  secretHint: 'Paste the credential from the provider. Leave blank to keep the current credential for the same client.',
  secretRequired: 'Enter the Client secret for this Client ID.',
  rotateHint: 'Changing the credential disables sign-in until you test and enable this profile again.',
  save: 'Save', cancel: 'Cancel', confirm: 'Delete this provider?',
  deleteHint: 'It will disappear from sign-in and its sessions will be refused.',
  invalid: 'Check the connection, client ID and callback. Use this application’s HTTPS origin and /auth/callback/<identifier>.',
  stale: 'This profile or callback is reserved, already in use, or needs a successful sign-in test.',
} : {
  new: 'Adicionar provedor', edit: 'Editar', remove: 'Apagar', type: 'Tipo de provedor', id: 'Identificador do perfil',
  existing: 'Usar um emissor existente', ca: 'Certificado da CA privada (PEM)',
  caHint: 'Carregue a CA se o emissor usar TLS privado. Sem ficheiro, o Sigilo usa as CAs do sistema.',
  caStored: 'Uma CA privada está configurada. Carregue outro ficheiro para a substituir.', caRemove: 'Usar CAs do sistema',
  caError: 'Selecione um ficheiro PEM de até 16 KiB contendo apenas certificados de CA.',
  issuerHint: 'Introduza a URL HTTPS do emissor. No Keycloak, use a URL do realm.',
  connection: 'Registe este endereço exato nas URIs de redirecionamento do cliente no provedor.',
  testConnection: 'Não foi possível verificar o provedor. Confira o emissor, o certificado TLS e a conectividade.',
  mapped: 'Se este perfil já tiver contas vinculadas, crie outro perfil para mudar o emissor.',
  clientSecret: 'Client secret', keycloakRedirect: 'Valid redirect URIs',
  secretHint: 'Cole a credencial do provedor. Deixe em branco para manter a credencial do mesmo cliente.',
  secretRequired: 'Introduza o Client secret deste Client ID.',
  rotateHint: 'Ao alterar a credencial, teste o login e volte a habilitar o perfil.',
  save: 'Salvar', cancel: 'Cancelar', confirm: 'Apagar este provedor?',
  deleteHint: 'O provedor sairá do login e as suas sessões serão recusadas.',
  invalid: 'Confira o emissor, as credenciais do cliente e o callback. Use a origem HTTPS desta aplicação e /auth/callback/<identificador>.',
  stale: 'O perfil ou callback está reservado, em uso ou precisa de um teste de login válido.',
};

function ProfileDialog({editor, sources, onClose, onRefresh}: {
  editor: Editor; sources: Source[]; onClose: () => void; onRefresh: (message: string) => Promise<void>;
}) {
  const {profile, remove} = editor;
  const dialog = useRef<HTMLDialogElement>(null);
  const secretInput = useRef<HTMLInputElement>(null);
  const [hasSecret, setHasSecret] = useState(false);
  const [id, setID] = useState(profile?.id ?? '');
  const [issuer, setIssuer] = useState(profile?.issuer ?? '');
  const [source, setSource] = useState(profile?.source ?? '');
  const [kind, setKind] = useState<OIDCKind>(profile?.kind === 'oidc' || profile?.kind === 'ibm' ? profile.kind : 'keycloak');
  const [caFile, setCAFile] = useState<File>();
  const [clearCA, setClearCA] = useState(false);
  const [callback, setCallback] = useState(profile?.callback);
  const [client, setClient] = useState(profile?.client_id ?? '');
  const name = profile ? providerName(profile) : '';
  const [label, setLabel] = useState(name);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState(editor.message ?? '');
  const callbackValue = callback ?? (id ? location.origin + '/auth/callback/' + id : '');
  const chosen = sources.find(item => item.id === source);
  const registered = !source;
  const keycloak = (registered ? kind : chosen?.kind) === 'keycloak';
  const credentialEditable = registered || chosen?.credential_editable;
  const issuerChanged = !profile || profile.issuer !== issuer || profile.source !== source || (registered && profile.kind !== kind);
  const clientChanged = issuerChanged || profile?.client_id !== client;
  const unsaved = clientChanged || profile?.callback !== callbackValue || label !== name || hasSecret || Boolean(caFile || clearCA);
  const needsSecret = registered ? clientChanged : Boolean(credentialEditable && clientChanged && client !== chosen?.client_id);
  const path = route + '/' + encodeURIComponent(id);

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  async function submit(action: 'test' | 'toggle' | 'save' | 'remove') {
    if (busy) return;
    setBusy(true);
    setProblem('');
    try {
      if (action === 'test') {
        const response = await authenticatedRequest<{location: string}>(path + '/test', 'POST');
        if (new URL(response.location).protocol !== 'https:') throw new Error('Invalid origin');
        location.assign(response.location);
        return;
      }
      if (action === 'remove') {
        await authenticatedRequest(path, 'DELETE');
      } else if (action === 'toggle') {
        await authenticatedRequest(path, 'PUT', {label, enabled: !profile?.enabled});
      } else {
        if (caFile && caFile.size > 16384) {
          setProblem(text.caError);
          return;
        }
        const caPEM = caFile ? (await caFile.text()).trim() : clearCA ? '' : undefined;
        if (caFile && !caPEM?.startsWith('-----BEGIN CERTIFICATE-----')) {
          setProblem(text.caError);
          return;
        }
        const clientSecret = secretInput.current?.value;
        if (secretInput.current) secretInput.current.value = '';
        setHasSecret(false);
        await authenticatedRequest(path + (profile ? '/connection' : '/create'), profile ? 'PUT' : 'POST',
          {label, issuer, client_id: client, callback: callbackValue,
            ...(registered ? {kind, ...(caPEM !== undefined ? {ca_pem: caPEM} : {})} : {source}),
            ...(clientSecret ? {client_secret: clientSecret} : {})});
      }
      await onRefresh(copy.saved);
      onClose();
    } catch (error) {
      setProblem(code(error) === 400 ? (caFile ? text.caError + ' ' + text.invalid : text.invalid)
        : code(error) === 412 ? text.stale + (profile && issuerChanged ? ' ' + text.mapped : '')
        : action === 'test' ? text.testConnection : msg.unavailable);
    } finally {
      setBusy(false);
    }
  }

  return <dialog ref={dialog} className="sigilo-provider-dialog sigilo-panel" aria-labelledby="provider-dialog-title"
    onCancel={event => {event.preventDefault(); if (!busy) onClose();}}>
    <Title id="provider-dialog-title" headingLevel="h2" size="xl">
      {remove ? text.confirm : profile ? text.edit + ' · ' + name : text.new}
    </Title>
    <Status message={problem} error />
    {remove ? <>
      <p>{name}</p>
      <p>{text.deleteHint}</p>
      <div className="sigilo-actions">
        <Button variant="danger" isDisabled={busy} onClick={() => void submit('remove')}>{text.remove}</Button>
        <Button variant="secondary" isDisabled={busy} onClick={onClose}>{text.cancel}</Button>
      </div>
    </> : <Form className="sigilo-form" onSubmit={event => {event.preventDefault(); void submit('save');}}>
      {profile && <p>{profile.enabled ? copy.visible : copy.hidden} · {profile.blocked ? copy.blocked : profile.tested ? copy.tested : copy.untested}</p>}
      <FormGroup label={copy.label} fieldId="identity-label" isRequired>
        <TextInput id="identity-label" value={label} onChange={(_, value) => setLabel(value)} required maxLength={80}
          isDisabled={busy} />
      </FormGroup>
      {!profile && <FormGroup label={text.id} fieldId="identity-id" isRequired>
        <TextInput id="identity-id" value={id} onChange={(_, value) => setID(value)} required
          pattern="[a-z][a-z0-9\-]{0,31}" maxLength={32} isDisabled={busy} />
      </FormGroup>}
      {(!profile || registered) && <FormGroup label={text.type} fieldId="identity-source" isRequired>
        <select id="identity-source" className="sigilo-select" required value={source ? 'source:' + source : kind} disabled={busy}
          onChange={event => {
            const value = event.currentTarget.value;
            const next = sources.find(item => value === 'source:' + item.id);
            setSource(next?.id ?? '');
            if (next || !registered) {
              setIssuer(next?.issuer ?? '');
              setClient(next?.client_id ?? '');
            }
            if (value === 'keycloak' || value === 'oidc' || value === 'ibm') setKind(value);
            setCAFile(undefined);
            setClearCA(false);
            if (secretInput.current) secretInput.current.value = '';
            setHasSecret(false);
          }}>
          <option value="keycloak">Keycloak</option>
          <option value="oidc">OpenID Connect (OIDC)</option>
          <option value="ibm">IBM IAM (OIDC)</option>
          {!profile && sources.some(item => item.credential_editable) && <optgroup label={text.existing}>
            {sources.filter(item => item.credential_editable).map(item =>
              <option key={item.id} value={'source:' + item.id}>{item.issuer}</option>)}
          </optgroup>}
        </select>
      </FormGroup>}
      <FormGroup label={copy.issuer} fieldId="identity-issuer" isRequired>
        <TextInput id="identity-issuer" type="url" required maxLength={1024} value={issuer}
          onChange={(_, value) => setIssuer(value)} readOnly={!registered} isDisabled={busy}
          aria-describedby={registered ? 'identity-issuer-hint' : undefined} />
        {registered && <p id="identity-issuer-hint" className="sigilo-provider-hint">{text.issuerHint}</p>}
      </FormGroup>
      {registered && <FormGroup label={text.ca} fieldId="identity-ca">
        <input id="identity-ca" className="sigilo-provider-file" type="file" accept=".pem,.crt,.cer"
          aria-describedby="identity-ca-hint" disabled={busy}
          onChange={event => {setCAFile(event.currentTarget.files?.[0]); setClearCA(false);}} />
        <p id="identity-ca-hint" className="sigilo-provider-hint">{profile?.ca_uploaded ? text.caStored : text.caHint}</p>
        {profile?.ca_uploaded && <label className="sigilo-provider-ca-choice">
          <input type="checkbox" checked={clearCA} disabled={busy || Boolean(caFile)}
            onChange={event => setClearCA(event.currentTarget.checked)} />
          {text.caRemove}
        </label>}
      </FormGroup>}
      <FormGroup label={keycloak ? 'Client ID' : copy.client} fieldId="identity-client" isRequired>
        <TextInput id="identity-client" required maxLength={256} value={client}
          onChange={(_, value) => setClient(value)} isDisabled={busy || chosen?.kind === 'openshift'} />
      </FormGroup>
      {credentialEditable && <FormGroup label={text.clientSecret} fieldId="identity-client-secret" isRequired={needsSecret}>
        <TextInput id="identity-client-secret" ref={secretInput} type="password" autoComplete="new-password"
          maxLength={2048} required={needsSecret} isDisabled={busy} aria-describedby="identity-secret-hint"
          onChange={(_, value) => setHasSecret(value.length > 0)} />
        <p id="identity-secret-hint" className="sigilo-provider-hint">
          {needsSecret ? text.secretRequired : text.secretHint} {text.rotateHint}
        </p>
      </FormGroup>}
      <FormGroup label={keycloak ? text.keycloakRedirect : copy.callback} fieldId="identity-callback" isRequired>
        <TextInput id="identity-callback" type="url" required maxLength={1024} value={callbackValue}
          onChange={(_, value) => setCallback(value)} isDisabled={busy || chosen?.kind === 'openshift'} />
      </FormGroup>
      <p className="sigilo-provider-hint">{text.connection}</p>
      <div className="sigilo-actions">
        <Button type="submit" className="sigilo-provider-submit" isDisabled={busy}>{text.save}</Button>
        {profile && <>
          <Button type="button" variant="secondary" isDisabled={busy || profile.blocked || unsaved}
            onClick={() => void submit('test')}>{copy.test}</Button>
          <Button type="button" variant="secondary" isDisabled={busy || unsaved || (!profile.enabled && (!profile.tested || profile.blocked))}
            onClick={() => void submit('toggle')}>{profile.enabled ? copy.disable : copy.enable}</Button>
        </>}
        <Button type="button" variant="secondary" isDisabled={busy} onClick={onClose}>{text.cancel}</Button>
      </div>
    </Form>}
  </dialog>;
}

export function IdentityAdmin() {
  const [profiles, setProfiles] = useState<Profile[] | null>(null);
  const [sources, setSources] = useState<Source[]>([]);
  const [editor, setEditor] = useState<Editor>();
  const [problem, setProblem] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams(location.search);
    const result = params.get('test');
    const id = params.get('provider');
    if (result !== null) {
      history.replaceState(null, '', location.pathname);
      if (result === 'success') setNotice(copy.testOK);
      if (result === 'failed') setProblem(copy.testError);
    }
    const init = {signal: controller.signal};
    void Promise.all([api<Profile[]>(route, init), api<Source[]>(route + '/sources', init)]).then(([items, connections]) => {
      setProfiles(items);
      setSources(connections);
      const profile = items.find(item => item.id === id);
      if (profile) setEditor({profile, message: result === 'failed' ? copy.testError : undefined});
    }).catch(() => { if (!controller.signal.aborted) setProblem(msg.unavailable); });
    return () => controller.abort();
  }, []);

  async function refresh(message: string) {
    setProfiles(await api<Profile[]>(route));
    setNotice(message);
    setProblem('');
  }

  return <section className="sigilo-provider-list sigilo-panel" aria-label={msg.identityAdmin}>
    <div className="sigilo-provider-list-header">
      <Title headingLevel="h2" size="xl">{msg.login}</Title>
      <Button variant="secondary" icon={<PlusIcon />} isDisabled={!profiles}
        onClick={() => setEditor({})}>{text.new}</Button>
    </div>
    <Status message={problem} error />
    <Status message={notice} />
    {!profiles && !problem && <Status message={msg.busy} />}
    {profiles?.length === 0 && <Status message={copy.empty} />}
    {profiles && profiles.length > 0 && <ul className="sigilo-provider-rows" role="list">
      {profiles.map(profile => {
        const label = providerName(profile);
        return <li key={profile.id}>
          <span>{label}</span>
          <div className="sigilo-provider-row-actions">
            <Button variant="plain" icon={<PencilAltIcon />} title={text.edit} aria-label={text.edit + ' ' + label}
              onClick={() => setEditor({profile})} />
            <Button variant="plain" icon={<TrashIcon />} title={text.remove} aria-label={text.remove + ' ' + label}
              onClick={() => setEditor({profile, remove: true})} />
          </div>
        </li>;
      })}
    </ul>}
    {editor && <ProfileDialog editor={editor} sources={sources} onClose={() => setEditor(undefined)} onRefresh={refresh} />}
  </section>;
}
