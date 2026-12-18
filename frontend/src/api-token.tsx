import {Button, Form, TextInput, Title} from '@patternfly/react-core';
import {KeyIcon} from '@patternfly/react-icons';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, authenticatedRequest, code} from './api';
import {useMessages, Status} from './shell';
import {useLanguage} from './language';
import './api-token.css';

type Scope = 'secrets:read' | 'secrets:create' | 'secrets:revoke';
type Options = Readonly<{scopes: readonly Scope[]; max_ttl_seconds: number}>;
type Token = Readonly<{id: string; scopes: readonly Scope[]; expires_at: string; revoked_at?: string}>;
type Issued = Readonly<{metadata: Token; pat: string}>;
type Page = Readonly<{items: readonly Token[]; next_cursor?: string}>;

const endpoint = '/api/v1/tokens';
const day = 86400;
const english = {
  title: 'API token', token: 'Bearer token', issue: 'Generate token', copy: 'Copy token', close: 'Close',
  scopes: 'Permissions', validity: 'Validity', year: '1 year (365 days)', month: '30 days',
  expires: 'Expires on', issued: 'Copy the token before closing this window. It is shown only once.',
  unavailable: 'Token issuance is unavailable for this account or disabled by policy.',
  authorize: 'Use the token in the Authorization header with the Bearer scheme.',
  issuedTokens: 'Manage issued tokens', noTokens: 'No active tokens on this page.',
  revoke: 'Revoke', confirm: 'Revoke this token?', cancel: 'Cancel', revoked: 'Token revoked.',
  permissions: {'secrets:read': 'Read your links', 'secrets:create': 'Create links', 'secrets:revoke': 'Revoke your links'},
};
const portuguese = {
  title: 'Token de API', token: 'Token Bearer', issue: 'Gerar token', copy: 'Copiar token', close: 'Fechar',
  scopes: 'Permissões', validity: 'Validade', year: '1 ano (365 dias)', month: '30 dias',
  expires: 'Expira em', issued: 'Copie o token antes de fechar esta janela. Ele é exibido uma única vez.',
  unavailable: 'A emissão está indisponível para esta conta ou desativada pela política.',
  authorize: 'Use o token no cabeçalho Authorization com o esquema Bearer.',
  issuedTokens: 'Gerir tokens emitidos', noTokens: 'Nenhum token ativo nesta página.',
  revoke: 'Revogar', confirm: 'Revogar este token?', cancel: 'Cancelar', revoked: 'Token revogado.',
  permissions: {'secrets:read': 'Consultar os próprios links', 'secrets:create': 'Criar links', 'secrets:revoke': 'Revogar os próprios links'},
};

function TokenList({onProblem}: {onProblem: (message: string) => void}) {
  const {language} = useLanguage();
  const msg = useMessages();
  const copy = language === 'en' ? english : portuguese;
  const [page, setPage] = useState<Page>();
  const [cursor, setCursor] = useState('');
  const [confirm, setConfirm] = useState<string>();
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController>(null);
  const lock = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    setPage(undefined);
    const parameters = new URLSearchParams({limit: '25'});
    if (cursor) parameters.set('cursor', cursor);
    void api<Page>(endpoint + '?' + parameters, {signal: controller.signal}).then(result => {
      if (!controller.signal.aborted) setPage(result);
    }).catch(() => {if (!controller.signal.aborted) onProblem(msg.unavailable);});
    return () => controller.abort();
  }, [cursor, onProblem, msg.unavailable]);

  async function revoke(id: string) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    onProblem('');
    setNotice('');
    const controller = request.current;
    try {
      await authenticatedRequest(endpoint + '/' + encodeURIComponent(id), 'DELETE');
      if (controller?.signal.aborted) return;
      setPage(current => current && {...current, items: current.items.filter(item => item.id !== id)});
      setNotice(copy.revoked);
      setConfirm(undefined);
    } catch (error) {
      if (!controller?.signal.aborted) onProblem(code(error) === 403 ? msg.notAllowed : msg.unavailable);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }

  const active = page?.items.filter(item => !item.revoked_at && Date.parse(item.expires_at) > Date.now());
  const formatter = new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short'});
  return <section className="sigilo-token-list" aria-label={copy.issuedTokens}>
    <Status message={notice} />
    {active?.length === 0 && <p>{copy.noTokens}</p>}
    {active && active.length > 0 && <ul role="list">
      {active.map(item => <li key={item.id}>
        <div>
          <strong>{item.scopes.map(scope => copy.permissions[scope]).join(' · ')}</strong>
          <span>{copy.expires} <time dateTime={item.expires_at}>{formatter.format(Date.parse(item.expires_at))}</time></span>
          <small>{item.id}</small>
        </div>
        {confirm === item.id ? <div className="sigilo-actions">
          <span>{copy.confirm}</span>
          <Button variant="danger" isDisabled={busy} onClick={() => void revoke(item.id)}>{copy.revoke}</Button>
          <Button variant="secondary" isDisabled={busy} onClick={() => setConfirm(undefined)}>{copy.cancel}</Button>
        </div> : <Button variant="secondary" isDisabled={busy} onClick={() => setConfirm(item.id)}>{copy.revoke}</Button>}
      </li>)}
    </ul>}
    {page?.next_cursor && <Button variant="secondary" isDisabled={busy} onClick={() => setCursor(page.next_cursor ?? '')}>
      {msg.nextPage}
    </Button>}
  </section>;
}

export function APITokenDialog({onClose}: {onClose: () => void}) {
  const {language} = useLanguage();
  const msg = useMessages();
  const copy = language === 'en' ? english : portuguese;
  const dialog = useRef<HTMLDialogElement>(null);
  const alive = useRef(false);
  const pending = useRef(false);
  const [options, setOptions] = useState<Options>();
  const [scopes, setScopes] = useState<readonly Scope[]>([]);
  const [issued, setIssued] = useState<Issued>();
  const [problem, setProblem] = useState('');
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [showList, setShowList] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    alive.current = true;
    dialog.current?.showModal();
    void api<Options>(endpoint + '/options', {signal: controller.signal}).then(result => {
      if (controller.signal.aborted) return;
      setOptions(result);
      setScopes(result.scopes.includes('secrets:read') ? ['secrets:read'] : result.scopes.slice(0, 1));
    }).catch(() => {if (!controller.signal.aborted) setProblem(msg.unavailable);});
    const clear = () => {alive.current = false; setIssued(undefined);};
    window.addEventListener('pagehide', clear);
    return () => {
      alive.current = false;
      controller.abort();
      window.removeEventListener('pagehide', clear);
    };
  }, []);

  async function issue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || issued || !options || scopes.length === 0) return;
    pending.current = true;
    setBusy(true);
    setProblem('');
    try {
      const result = await authenticatedRequest<Issued>(endpoint, 'POST', {scopes, ttl_seconds: options.max_ttl_seconds});
      if (alive.current) setIssued(result);
    } catch (error) {
      if (alive.current) setProblem(code(error) === 403 ? copy.unavailable : msg.unavailable);
    } finally {
      pending.current = false;
      if (alive.current) setBusy(false);
    }
  }

  async function copyToken(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setProblem('');
    } catch {
      setProblem(msg.clipboardFailed);
    }
  }

  const formatter = new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short'});
  return <dialog ref={dialog} className="sigilo-panel sigilo-token-dialog" aria-labelledby="token-dialog-title"
    onCancel={event => {event.preventDefault(); if (!pending.current) onClose();}}>
    <header className="sigilo-token-heading">
      <span className="sigilo-token-icon"><KeyIcon aria-hidden="true" /></span>
      <Title id="token-dialog-title" headingLevel="h2" size="xl">{copy.title}</Title>
    </header>
    <Status message={problem} error />
    {!options && !problem && <Status message={msg.busy} />}
    {options && <p className="sigilo-token-validity"><span>{copy.validity}</span>
      <strong>{options.max_ttl_seconds === 365 * day ? copy.year : copy.month}</strong>
    </p>}
    {issued ? <div className="sigilo-token-form">
      <p>{copy.issued}</p>
      <label htmlFor="issued-api-token">{copy.token}</label>
      <TextInput id="issued-api-token" value={issued.pat} readOnly autoComplete="off" spellCheck={false} />
      <p>{copy.expires} <time dateTime={issued.metadata.expires_at}>{formatter.format(Date.parse(issued.metadata.expires_at))}</time></p>
      <p>{copy.authorize}</p>
      <Status message={copied ? msg.copied : ''} />
      <div className="sigilo-actions">
        <Button className="sigilo-token-primary" onClick={() => void copyToken(issued.pat)}>{copy.copy}</Button>
        <Button variant="secondary" onClick={onClose}>{copy.close}</Button>
      </div>
    </div> : <>
      {options && options.scopes.length === 0 && <p>{copy.unavailable}</p>}
      <Form className="sigilo-token-form" onSubmit={event => void issue(event)}>
        {options && options.scopes.length > 0 && <fieldset disabled={busy}>
          <legend>{copy.scopes}</legend>
          {options.scopes.map(scope => <label key={scope}>
            <input type="checkbox" checked={scopes.includes(scope)}
              onChange={event => setScopes(event.currentTarget.checked ? [...scopes, scope] : scopes.filter(value => value !== scope))} />
            {copy.permissions[scope]}
          </label>)}
        </fieldset>}
        <div className="sigilo-actions">
          {options && options.scopes.length > 0 && <Button className="sigilo-token-primary" type="submit" isDisabled={busy || scopes.length === 0}>
            {busy ? msg.busy : copy.issue}
          </Button>}
          <Button type="button" variant="secondary" isDisabled={busy} onClick={onClose}>{copy.close}</Button>
        </div>
      </Form>
      <details onToggle={event => setShowList(event.currentTarget.open)}>
        <summary>{copy.issuedTokens}</summary>
        {showList && <TokenList onProblem={setProblem} />}
      </details>
    </>}
  </dialog>;
}
