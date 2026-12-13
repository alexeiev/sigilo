import {Button, Form, TextInput, Title} from '@patternfly/react-core';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, authenticatedRequest, code, type Provider} from './api';
import {msg, providerName, Status} from './shell';
import './secret-list.css';
import './user-admin.css';

type User = Readonly<{
  id: string;
  display_name: string;
  provider: string;
  enabled: boolean;
  roles: readonly string[];
}>;
type Page = Readonly<{items: readonly User[]; next_cursor?: string}>;

const english = navigator.language.toLowerCase().startsWith('en');
const copy = english ? {
  entries: 'Accounts registered in Sigilo', search: 'Search by name, provider ID or account ID', searchAction: 'Search',
  person: 'User', provider: 'Provider', status: 'Status', enabled: 'Enabled', disabled: 'Disabled',
  roles: 'Roles', action: 'Actions', grant: 'Assign Auditor', revoke: 'Remove Auditor',
  confirmGrant: 'Assign the Auditor role to this account?',
  confirmRevoke: 'Remove the Auditor role from this account?',
  grantDescription: 'Auditors can see link history for all creators and usage statistics.',
  revokeDescription: 'Access through the Auditor role ends on the next request.',
  confirm: 'Confirm', cancel: 'Cancel', saved: 'Auditor role updated.',
  empty: 'No accounts match your search.', noRoles: 'None', nameUnavailable: 'Name unavailable',
} : {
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

function loadPage(search: string, signal: AbortSignal, cursor?: string) {
  const values = new URLSearchParams({limit: '25'});
  if (search) values.set('search', search);
  if (cursor) values.set('cursor', cursor);
  return api<Page>(path + '?' + values, {signal});
}

function userName(user: User) {
  return user.display_name || copy.nameUnavailable;
}

function AuditorDialog({user, provider, onClose, onSaved}: {
  user: User; provider: string; onClose: () => void; onSaved: () => void;
}) {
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
    <p><strong>{userName(user)}</strong><br />{provider} · {user.id}</p>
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

export function UserAdmin({providers}: {providers: readonly Provider[]}) {
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [items, setItems] = useState<readonly User[] | null>(null);
  const [cursor, setCursor] = useState<string>();
  const [problem, setProblem] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const [editor, setEditor] = useState<User>();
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
    setProblem('');
    void loadPage(search, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      setItems(result.items);
      setCursor(result.next_cursor);
    }).catch(error => {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? msg.notAllowed : msg.unavailable);
    });
    return () => controller.abort();
  }, [search, version]);

  async function next() {
    const controller = request.current;
    if (!controller || controller.signal.aborted || !cursor || pending.current) return;
    pending.current = true;
    setBusy(true);
    setProblem('');
    try {
      const result = await loadPage(search, controller.signal, cursor);
      if (controller.signal.aborted) return;
      setItems(current => [...(current ?? []), ...result.items]);
      setCursor(result.next_cursor);
    } catch (error) {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? msg.notAllowed : msg.unavailable);
    } finally {
      if (!controller.signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function providerLabel(id: string) {
    const provider = providers.find(option => option.id === id);
    return provider ? providerName(provider) : id;
  }

  return <section className="sigilo-panel sigilo-secret-list sigilo-users" aria-labelledby="sigilo-users-title">
    <Title id="sigilo-users-title" headingLevel="h2" size="xl">{copy.entries}</Title>
    <Form className="sigilo-user-search" onSubmit={event => {
      event.preventDefault();
      setNotice('');
      setSearch(draft.trim());
    }}>
      <label htmlFor="sigilo-user-search">{copy.search}</label>
      <div className="sigilo-actions">
        <TextInput id="sigilo-user-search" ref={searchField} type="search" value={draft} maxLength={160}
          onChange={(_, value) => setDraft(value)} />
        <Button variant="secondary" type="submit">{copy.searchAction}</Button>
      </div>
    </Form>
    <Status message={notice} />
    <Status message={problem || (items === null ? msg.busy : '')} error={Boolean(problem)} />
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
            <td><span className="sigilo-link-creator"><strong>{userName(user)}</strong><small>{user.id}</small></span></td>
            <td>{providerLabel(user.provider)}</td>
            <td>{user.enabled ? copy.enabled : copy.disabled}</td>
            <td>{user.roles.join(', ') || copy.noRoles}</td>
            <td><Button variant="secondary" aria-label={`${action} · ${userName(user)} · ${user.id}`}
              isDisabled={!auditor && !user.enabled} onClick={() => setEditor(user)}>{action}</Button></td>
          </tr>;
        })}</tbody>
      </table>
    </div>}
    {cursor && <Button variant="secondary" isDisabled={busy} onClick={() => void next()}>
      {busy ? msg.busy : msg.nextPage}
    </Button>}
    {editor && <AuditorDialog user={editor} provider={providerLabel(editor.provider)}
      onClose={() => setEditor(undefined)} onSaved={() => {
        setEditor(undefined);
        setNotice(copy.saved);
        setVersion(value => value + 1);
        searchField.current?.focus();
      }} />}
  </section>;
}
