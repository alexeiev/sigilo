import {Button, Form, FormGroup, TextInput, Title} from '@patternfly/react-core';
import {BanIcon, CheckCircleIcon, PencilAltIcon, PlusIcon, TrashIcon} from '@patternfly/react-icons';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, authenticatedRequest, code, type Provider} from './api';
import {useMessages, providerName, Status} from './shell';
import {useLanguage} from './language';
import './secret-list.css';
import './user-admin.css';

type User = Readonly<{
  id: string;
  display_name: string;
  provider: string;
  username?: string;
  enabled: boolean;
  roles: readonly string[];
}>;
type Page = Readonly<{items: readonly User[]; next_cursor?: string}>;

const english = {
  entries: 'Accounts registered in Sigilo', search: 'Search by name, provider ID or account ID', searchAction: 'Search',
  person: 'User', provider: 'Provider', status: 'Status', enabled: 'Enabled', disabled: 'Disabled',
  roles: 'Roles', action: 'Actions', grant: 'Assign Auditor', revoke: 'Remove Auditor',
  confirmGrant: 'Assign the Auditor role to this account?',
  confirmRevoke: 'Remove the Auditor role from this account?',
  grantDescription: 'Auditors can see link history for all creators and usage statistics.',
  revokeDescription: 'Access through the Auditor role ends on the next request.',
  confirm: 'Confirm', cancel: 'Cancel', saved: 'Auditor role updated.',
  empty: 'No accounts match your search.', noRoles: 'None', nameUnavailable: 'Name unavailable',
};
const portuguese = {
  entries: 'Contas vinculadas ao Sigilo', search: 'Pesquisar por nome, ID do provedor ou da conta', searchAction: 'Pesquisar',
  person: 'Utilizador', provider: 'Provedor', status: 'Estado', enabled: 'Ativa', disabled: 'Desativada',
  roles: 'Papéis', action: 'Ações', grant: 'Atribuir Auditor', revoke: 'Retirar Auditor',
  confirmGrant: 'Atribuir o papel Auditor a esta conta?',
  confirmRevoke: 'Retirar o papel Auditor desta conta?',
  grantDescription: 'Auditores podem ver o histórico de links de todos os criadores e os indicadores de uso.',
  revokeDescription: 'O acesso concedido pelo papel Auditor termina na próxima requisição.',
  confirm: 'Confirmar', cancel: 'Cancelar', saved: 'Papel Auditor atualizado.',
  empty: 'Nenhuma conta corresponde à pesquisa.', noRoles: 'Nenhum', nameUnavailable: 'Nome indisponível',
};

const path = '/api/v1/admin/users';
const localPath = path + '/local';
const englishLocal = {
  add: 'Create local user', edit: 'Edit', enable: 'Enable', disable: 'Disable', remove: 'Remove', save: 'Save',
  username: 'Username', displayName: 'Display name', role: 'Role', password: 'Password', reset: 'New password',
  confirmation: 'Confirm password', mismatch: 'The passwords do not match.',
  usernameHelp: 'Use 3–64 lowercase letters, digits, dots, underscores or hyphens. Start with a letter or digit.',
  passwordHelp: 'Use at least 15 characters. A password or role change ends current sessions and revokes API tokens.',
  enableHelp: 'The account can sign in again with its password.',
  disableHelp: 'Sign-in stops and current sessions and API tokens lose access.',
  removeHelp: 'The account loses access permanently. Existing link and audit history are retained.',
  conflict: 'This username is already in use, or the change would remove administrative access.',
  invalid: 'Check the name, role and password requirements.', saved: 'Local account updated.',
};
const portugueseLocal = {
  add: 'Criar utilizador local', edit: 'Editar', enable: 'Ativar', disable: 'Desativar', remove: 'Remover', save: 'Salvar',
  username: 'Nome de utilizador', displayName: 'Nome de apresentação', role: 'Papel', password: 'Senha', reset: 'Nova senha',
  confirmation: 'Confirmar senha', mismatch: 'As senhas são diferentes.',
  usernameHelp: 'Use de 3 a 64 letras minúsculas, números, pontos, sublinhados ou hífen. Comece com uma letra ou número.',
  passwordHelp: 'Use pelo menos 15 caracteres. Alterar a senha ou o papel encerra as sessões e revoga os tokens de API.',
  enableHelp: 'A conta poderá entrar novamente com a sua senha.',
  disableHelp: 'A conta perde acesso e as sessões e tokens de API são invalidados.',
  removeHelp: 'A conta perde o acesso permanentemente. O histórico de links e de auditoria é preservado.',
  conflict: 'O nome já está em uso ou a alteração retiraria o acesso administrativo.',
  invalid: 'Confira os requisitos de nome, papel e senha.', saved: 'Conta local atualizada.',
};

type LocalEditor = {action: 'add' | 'edit' | 'enable' | 'disable' | 'remove'; user?: User};

function LocalAccountDialog({editor, currentUser, onClose, onSaved}: {
  editor: LocalEditor; currentUser: string; onClose: () => void; onSaved: () => void;
}) {
  const {language} = useLanguage();
  const msg = useMessages();
  const copy = language === 'en' ? english : portuguese;
  const localCopy = language === 'en' ? englishLocal : portugueseLocal;
  const {action, user} = editor;
  const formFields = action === 'add' || action === 'edit';
  const dialog = useRef<HTMLDialogElement>(null);
  const password = useRef<HTMLInputElement>(null);
  const confirmation = useRef<HTMLInputElement>(null);
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const accountPath = user ? `${localPath}/${encodeURIComponent(user.id)}` : localPath;

  useEffect(() => {
    dialog.current?.showModal();
    const clear = () => {
      if (password.current) password.current.value = '';
      if (confirmation.current) confirmation.current.value = '';
    };
    addEventListener('pagehide', clear);
    return () => removeEventListener('pagehide', clear);
  }, []);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const fields = new FormData(event.currentTarget);
    const newPassword = password.current?.value;
    if (formFields && (!newPassword || newPassword !== confirmation.current?.value)) {
      setProblem(localCopy.mismatch);
      return;
    }
    pending.current = true;
    setBusy(true);
    setProblem('');
    try {
      if (formFields) {
        if (password.current) password.current.value = '';
        if (confirmation.current) confirmation.current.value = '';
        const payload = {display_name: fields.get('display_name'), role: user?.id === currentUser ? 'Admin' : fields.get('role'),
          ...(action === 'add' ? {username: fields.get('username')} : {}), password: newPassword};
        await authenticatedRequest(accountPath, action === 'add' ? 'POST' : 'PUT', payload);
      } else if (action === 'remove') {
        await authenticatedRequest(accountPath, 'DELETE');
      } else {
        await authenticatedRequest(accountPath + '/status', 'PUT', {enabled: action === 'enable'});
      }
      if (action === 'edit' && user?.id === currentUser) {
        window.location.assign('/');
        return;
      }
      onSaved();
    } catch (error) {
      const status = code(error);
      setProblem(status === 409 ? localCopy.conflict : status === 400 ? localCopy.invalid : status === 403 ? msg.notAllowed : msg.unavailable);
    } finally {
      setBusy(false);
      pending.current = false;
    }
  }

  return <dialog ref={dialog} className="sigilo-user-dialog sigilo-panel" aria-labelledby="sigilo-user-dialog-title"
    onCancel={event => {event.preventDefault(); if (!pending.current) onClose();}}>
    <Title id="sigilo-user-dialog-title" headingLevel="h2" size="xl">{localCopy[action]}{user ? ` · ${userName(user, copy.nameUnavailable)}` : ''}</Title>
    {!formFields && <p>{action === 'enable' ? localCopy.enableHelp : action === 'disable' ? localCopy.disableHelp : localCopy.removeHelp}</p>}
    <Form className="sigilo-user-fields" onSubmit={event => void save(event)}>
      {formFields && <>
        <FormGroup label={localCopy.username} fieldId="sigilo-local-user-id" isRequired={action === 'add'}>
          <TextInput id="sigilo-local-user-id" name="username" defaultValue={user?.username} maxLength={64}
            pattern={'[a-z0-9][a-z0-9._\\-]{2,63}'} autoComplete="off" isRequired={action === 'add'} isDisabled={busy}
            aria-describedby={user ? undefined : 'sigilo-user-id-help'} readOnlyVariant={user ? 'default' : undefined} />
          {!user && <small id="sigilo-user-id-help">{localCopy.usernameHelp}</small>}
        </FormGroup>
        <FormGroup label={localCopy.displayName} fieldId="sigilo-local-user-name" isRequired>
          <TextInput id="sigilo-local-user-name" name="display_name" defaultValue={user?.display_name} maxLength={100} isDisabled={busy} isRequired />
        </FormGroup>
        <FormGroup label={localCopy.role} fieldId="sigilo-local-user-role" isRequired>
          <select id="sigilo-local-user-role" className="sigilo-select" name="role" disabled={busy || user?.id === currentUser}
            defaultValue={user?.roles.includes('Admin') ? 'Admin' : user?.roles[0] ?? 'User'} required>
            <option>Admin</option><option>User</option><option>Auditor</option>
          </select>
        </FormGroup>
        <FormGroup label={user ? localCopy.reset : localCopy.password} fieldId="sigilo-local-user-password" isRequired>
          <TextInput id="sigilo-local-user-password" ref={password} type="password" autoComplete="new-password"
            minLength={15} maxLength={1024} isRequired isDisabled={busy} aria-describedby="sigilo-user-password-help" />
          <small id="sigilo-user-password-help">{localCopy.passwordHelp}</small>
        </FormGroup>
        <FormGroup label={localCopy.confirmation} fieldId="sigilo-local-user-confirmation" isRequired>
          <TextInput id="sigilo-local-user-confirmation" ref={confirmation} type="password" autoComplete="new-password"
            maxLength={1024} isRequired isDisabled={busy} />
        </FormGroup>
      </>}
      <Status message={problem} error />
      <div className="sigilo-actions">
        <Button type="submit" variant={action === 'remove' || action === 'disable' ? 'danger' : 'primary'} isDisabled={busy}>
          {busy ? msg.busy : action === 'edit' ? localCopy.save : localCopy[action]}
        </Button>
        <Button variant="secondary" type="button" isDisabled={busy} onClick={onClose}>{copy.cancel}</Button>
      </div>
    </Form>
  </dialog>;
}

function loadPage(search: string, signal: AbortSignal, cursor?: string) {
  const values = new URLSearchParams({limit: '25'});
  if (search) values.set('search', search);
  if (cursor) values.set('cursor', cursor);
  return api<Page>(path + '?' + values, {signal});
}

function userName(user: User, fallback: string) {
  return user.display_name || fallback;
}

function AuditorDialog({user, provider, onClose, onSaved}: {
  user: User; provider: string; onClose: () => void; onSaved: () => void;
}) {
  const {language} = useLanguage();
  const msg = useMessages();
  const copy = language === 'en' ? english : portuguese;
  const dialog = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const pending = useRef(false);
  const granted = !user.roles.includes('Auditor');

  useEffect(() => {dialog.current?.showModal();}, []);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setProblem('');
    try {
      await authenticatedRequest(path + '/' + encodeURIComponent(user.id) + '/auditor', 'PUT', {granted});
      onSaved();
    } catch (error) {
      setProblem(code(error) === 403 ? msg.notAllowed : msg.unavailable);
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return <dialog ref={dialog} className="sigilo-user-dialog sigilo-panel" aria-labelledby="sigilo-user-dialog-title"
    onCancel={event => {event.preventDefault(); if (!pending.current) onClose();}}>
    <Title id="sigilo-user-dialog-title" headingLevel="h2" size="xl">{granted ? copy.confirmGrant : copy.confirmRevoke}</Title>
    <p><strong>{userName(user, copy.nameUnavailable)}</strong><br />{provider} · {user.id}</p>
    <p>{granted ? copy.grantDescription : copy.revokeDescription}</p>
    <Status message={problem} error />
    <Form onSubmit={event => void save(event)}>
      <div className="sigilo-actions">
        <Button type="submit" variant={granted ? 'primary' : 'danger'} isDisabled={busy}>{copy.confirm}</Button>
        <Button type="button" variant="secondary" isDisabled={busy} onClick={onClose}>{copy.cancel}</Button>
      </div>
    </Form>
  </dialog>;
}

export function UserAdmin({providers, currentUser}: {providers: readonly Provider[]; currentUser: string}) {
  const {language} = useLanguage();
  const msg = useMessages();
  const copy = language === 'en' ? english : portuguese;
  const localCopy = language === 'en' ? englishLocal : portugueseLocal;
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [items, setItems] = useState<readonly User[] | null>(null);
  const [cursor, setCursor] = useState<string>();
  const [problem, setProblem] = useState<'notAllowed' | 'unavailable'>();
  const [notice, setNotice] = useState<'local' | 'auditor'>();
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const [editor, setEditor] = useState<User>();
  const [localEditor, setLocalEditor] = useState<LocalEditor>();
  const request = useRef<AbortController>(null);
  const searchField = useRef<HTMLInputElement>(null);
  const pending = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    pending.current = false;
    setItems(null);
    setCursor(undefined);
    setBusy(false);
    setProblem(undefined);
    void loadPage(search, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      setItems(result.items);
      setCursor(result.next_cursor);
    }).catch(error => {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? 'notAllowed' : 'unavailable');
    });
    return () => controller.abort();
  }, [search, version]);

  async function next() {
    const controller = request.current;
    if (!controller || controller.signal.aborted || !cursor || pending.current) return;
    pending.current = true;
    setBusy(true);
    setProblem(undefined);
    try {
      const result = await loadPage(search, controller.signal, cursor);
      if (controller.signal.aborted) return;
      setItems(current => [...(current ?? []), ...result.items]);
      setCursor(result.next_cursor);
    } catch (error) {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? 'notAllowed' : 'unavailable');
    } finally {
      if (!controller.signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function providerLabel(id: string) {
    const provider = providers.find(option => option.id === id);
    return provider ? providerName(provider, msg) : id;
  }

  return <section className="sigilo-panel sigilo-secret-list sigilo-users" aria-labelledby="sigilo-users-title">
    <div className="sigilo-user-heading">
      <Title id="sigilo-users-title" headingLevel="h2" size="xl">{copy.entries}</Title>
      <Button icon={<PlusIcon />} onClick={() => setLocalEditor({action:'add'})}>{localCopy.add}</Button>
    </div>
    <Form className="sigilo-user-search" onSubmit={event => {
      event.preventDefault();
      setNotice(undefined);
      setSearch(draft.trim());
    }}>
      <label htmlFor="sigilo-user-search">{copy.search}</label>
      <div className="sigilo-actions">
        <TextInput id="sigilo-user-search" ref={searchField} type="search" value={draft} maxLength={160}
          onChange={(_, value) => setDraft(value)} />
        <Button variant="secondary" type="submit">{copy.searchAction}</Button>
      </div>
    </Form>
    <Status message={notice === 'local' ? localCopy.saved : notice === 'auditor' ? copy.saved : ''} />
    <Status message={problem ? msg[problem] : items === null ? msg.busy : ''} error={Boolean(problem)} />
    {items?.length === 0 && <p>{copy.empty}</p>}
    {items && items.length > 0 && <div className="sigilo-table-scroll" role="region" aria-labelledby="sigilo-users-title" tabIndex={0}>
      <table className="sigilo-secret-table">
        <thead><tr>
          <th scope="col">{copy.person}</th><th scope="col">{copy.provider}</th><th scope="col">{copy.status}</th>
          <th scope="col">{copy.roles}</th><th scope="col">{copy.action}</th>
        </tr></thead>
        <tbody>{items.map(user => {
          const auditor = user.roles.includes('Auditor');
          const action = auditor ? copy.revoke : copy.grant;
          return <tr key={user.id}>
            <td><span className="sigilo-link-creator"><strong>{userName(user, copy.nameUnavailable)}</strong><small>{user.username ?? user.id}</small></span></td>
            <td>{providerLabel(user.provider)}</td>
            <td>{user.enabled ? copy.enabled : copy.disabled}</td>
            <td>{user.roles.join(', ') || copy.noRoles}</td>
            <td>{user.username ? <div className="sigilo-user-actions">
              <Button variant="plain" icon={<PencilAltIcon />} title={localCopy.edit} aria-label={`${localCopy.edit} · ${userName(user, copy.nameUnavailable)}`}
                onClick={() => setLocalEditor({action:'edit', user})} />
              <Button variant="plain" icon={user.enabled ? <BanIcon /> : <CheckCircleIcon />}
                title={user.enabled ? localCopy.disable : localCopy.enable}
                aria-label={`${user.enabled ? localCopy.disable : localCopy.enable} · ${userName(user, copy.nameUnavailable)}`} isDisabled={user.id === currentUser}
                onClick={() => setLocalEditor({action:user.enabled ? 'disable' : 'enable', user})} />
              <Button variant="plain" icon={<TrashIcon />} title={localCopy.remove} aria-label={`${localCopy.remove} · ${userName(user, copy.nameUnavailable)}`}
                isDisabled={user.id === currentUser} onClick={() => setLocalEditor({action:'remove', user})} />
            </div> : <Button variant="secondary" aria-label={`${action} · ${userName(user, copy.nameUnavailable)} · ${user.id}`}
              isDisabled={!auditor && !user.enabled} onClick={() => setEditor(user)}>{action}</Button>}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>}
    {cursor && <Button variant="secondary" isDisabled={busy} onClick={() => void next()}>
      {busy ? msg.busy : msg.nextPage}
    </Button>}
    {localEditor && <LocalAccountDialog editor={localEditor} currentUser={currentUser}
      onClose={() => setLocalEditor(undefined)} onSaved={() => {
        setLocalEditor(undefined);
        setNotice('local');
        setVersion(value => value + 1);
        searchField.current?.focus();
      }} />}
    {editor && <AuditorDialog user={editor} provider={providerLabel(editor.provider)}
      onClose={() => setEditor(undefined)} onSaved={() => {
        setEditor(undefined);
        setNotice('auditor');
        setVersion(value => value + 1);
        searchField.current?.focus();
      }} />}
  </section>;
}
