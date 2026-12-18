import {Button, Content, Form, FormGroup, TextArea, TextInput, Title} from '@patternfly/react-core';
import {useEffect, useRef, useState, type FormEvent} from 'react';
import {api, authenticatedRequest, code, type Policy, type Principal, type Provider} from './api';
import {seal} from './crypto/v1';
import {createLink} from './link';
import {Status, Workspace, mount, useMessages, providerName, workspacePath, type Message, type Notification, type WorkspacePath} from './shell';
import {SecretList} from './secret-list';
import {useConsumptionNotices} from './consumption-notices';
import {StatisticsPanel} from './statistics';
import {Dashboard, type LinkStatus} from './dashboard';
import {IdentityAdmin} from './identity-admin';
import {LocalLogin} from './local-login';
import {UserAdmin} from './user-admin';
import {APITokenDialog} from './api-token';
import {SigiloctlGuide} from './sigiloctl-guide';
import {SignIn} from './sign-in';
import './send-secret.css';

type Created = Readonly<{id: string; url: string; consumption_token: string}>;
type Share = Readonly<{link: string; id: string}>;

function readFilter(): LinkStatus | undefined {
  const status = new URLSearchParams(location.search).get('status');
  return status === 'active' || status === 'consumed' || status === 'expired' || status === 'revoked' ? status : undefined;
}

function Home() {
  const msg = useMessages();
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [providers, setProviders] = useState<Provider[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<Message>();
  const [notice, setNotice] = useState<Message>();
  const [tokenOpen, setTokenOpen] = useState(false);
  const [path, setPath] = useState(workspacePath);
  const [filter, setFilter] = useState<LinkStatus | undefined>(readFilter);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const notificationID = useRef(0);
  const received = useConsumptionNotices(principal?.id);
  const [share, setShare] = useState<Share | null>(null);
  const [listVersion, setListVersion] = useState(0);
  const pending = useRef(false);
  const leaving = useRef(false);
  const viewVersion = useRef(0);
  const secretField = useRef<HTMLTextAreaElement>(null);
  const shareField = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    const init = {signal: controller.signal};
    if (new URL(location.href).searchParams.get('login') === 'failed') {
      setProblem('loginFailed');
      history.replaceState(null, '', location.pathname);
    }
    void api<Provider[]>('/api/v1/auth/providers', init)
      .then(setProviders)
      .catch(() => {
        if (controller.signal.aborted) return;
        setProviders([]);
        setProblem('unavailable');
      });
    void api<Principal>('/api/v1/me', init)
      .then(async user => {
        setPrincipal(user);
        try {
          setPolicy(await api<Policy>('/api/v1/policies', init));
        } catch (error) {
          if (code(error) !== 403) throw error;
        }
      })
      .catch(err => {
        if (controller.signal.aborted || code(err) === 401) return;
        setProblem(code(err) === 403 ? 'notAllowed' : 'unavailable');
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    const clear = () => {
      leaving.current = true;
      setTokenOpen(false);
      if (secretField.current) secretField.current.value = '';
      if (shareField.current) shareField.current.value = '';
      setShare(null);
    };
    const restorePath = () => {
      viewVersion.current++;
      clear();
      leaving.current = false;
      setProblem(undefined);
      setNotice(undefined);
      setPath(workspacePath());
      setFilter(readFilter());
    };
    addEventListener('popstate', restorePath);
    addEventListener('pagehide', clear);
    const restore = (event: PageTransitionEvent) => { if (event.persisted) window.location.reload(); };
    addEventListener('pageshow', restore);
    return () => {
      controller.abort();
      removeEventListener('popstate', restorePath);
      removeEventListener('pagehide', clear);
      removeEventListener('pageshow', restore);
    };
  }, []);

  function notify(message: Message, kind: Notification['kind'] = 'success') {
    const item = {id: ++notificationID.current, message, kind, time: new Date()};
    setNotifications(previous => [item, ...previous].slice(0, 10));
  }

  function navigate(target: WorkspacePath, status?: LinkStatus) {
    const url = target === '/secrets' && status ? `${target}?status=${status}` : target;
    if (location.pathname + location.search === url) return;
    viewVersion.current++;
    if (secretField.current) secretField.current.value = '';
    if (shareField.current) shareField.current.value = '';
    setShare(null);
    setProblem(undefined);
    setNotice(undefined);
    history.pushState(null, '', url);
    setPath(target);
    setFilter(status);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current || !policy || !secretField.current) return;
    pending.current = true;
    setLoading(true);
    setProblem(undefined);
    setNotice(undefined);
    setShare(null);
    const view = viewVersion.current;
    const form = event.currentTarget;
    const secret = secretField.current.value;
    const minutes = (form.elements.namedItem('ttl') as HTMLInputElement | null)?.value;
    const access = (form.elements.namedItem('access') as HTMLSelectElement).value;
    secretField.current.value = '';
    try {
      const sealed = await seal(secret);
      if (leaving.current || viewVersion.current !== view) return;
      const request = {...sealed.envelope, access_policy: access};
      const created = await authenticatedRequest<Created>('/api/v1/secrets', 'POST',
        minutes ? {...request, ttl_seconds: Number(minutes) * 60} : request);
      const link = createLink(created.url, location.origin, created.consumption_token, sealed.key);
      if (!leaving.current && viewVersion.current === view) {
        notify('createdNotice');
        setShare({link, id: created.id});
        setListVersion(value => value + 1);
      }
    } catch (err) {
      if (!leaving.current && viewVersion.current === view) {
        const message = code(err) === 401 ? 'loginFailed' : 'createFailed';
        setProblem(message);
        notify(message, 'error');
      }
    } finally {
      pending.current = false;
      setLoading(false);
    }
  }

  async function logout() {
    try {
      await authenticatedRequest('/auth/logout', 'POST');
      location.assign('/');
    } catch {
      setProblem('unavailable');
    } finally {
      setShare(null);
      if (secretField.current) secretField.current.value = '';
    }
  }

  async function revoke() {
    if (!share || pending.current) return;
    pending.current = true;
    setLoading(true);
    try {
      await authenticatedRequest('/api/v1/secrets/' + encodeURIComponent(share.id), 'DELETE');
      setShare(null);
      setNotice('revoked');
      notify('revoked');
      setListVersion(value => value + 1);
    } catch {
      setProblem('unavailable');
    } finally {
      pending.current = false;
      setLoading(false);
    }
  }

  if (!principal) {
    const local = loading ? undefined : providers?.find(provider => provider.kind === 'local');
    if (local?.setup_url && (local.bootstrap || location.origin === local.setup_url)) {
      return <SignIn providers={[]} problem={problem ? msg[problem] : ''} setup={<LocalLogin provider={local} />} />;
    }
    return <SignIn providers={loading ? null : providers} problem={problem ? msg[problem] : ''}
      local={local ? <LocalLogin provider={local} /> : undefined} />;
  }

  const canViewStatistics = principal.roles.some(role => role === 'Admin' || role === 'Auditor');
  const canManageIdentity = Boolean(providers?.some(provider => provider.kind === 'local') && principal.roles.includes('Admin'));

  const inbox: Notification[] = [
    ...received.consumptions.map<Notification>(item => ({
      id: item.id, message: 'linkConsumedNotice', kind: 'success', time: new Date(item.consumed_at),
    })),
    ...notifications,
  ].sort((a, b) => b.time.getTime() - a.time.getTime()).slice(0, 10);
  const profile = providers?.find(provider => provider.id === principal.provider);
  return <Workspace path={path} onNavigate={navigate} account={principal.display_name || msg.identity}
    accountProvider={profile ? providerName(profile, msg) : principal.provider}
    onLogout={() => void logout()} canCreate={policy !== null} onOpenToken={() => setTokenOpen(true)}
    canViewStatistics={canViewStatistics} canManageIdentity={canManageIdentity} notifications={inbox} onClearNotifications={() => {received.clear(); setNotifications([]);}}>
    <Status message={problem ? msg[problem] : ''} error />
    <Status message={notice ? msg[notice] : ''} />
    {tokenOpen && <APITokenDialog onClose={() => setTokenOpen(false)} />}
    {path === '/' && <Dashboard onFilter={status => navigate('/secrets', status)} key={listVersion} />}
    {path === '/secrets' && <SecretList status={filter} version={listVersion}
      onFilter={status => navigate('/secrets', status)} onSwitchAccount={() => void logout()} />}
    {path === '/secrets/all' && (canViewStatistics ? <SecretList audit version={listVersion}
      onSwitchAccount={() => void logout()} /> : <Status message={msg.noListAccess} />)}
    {path === '/statistics' && (canViewStatistics ? <StatisticsPanel /> : <Status message={msg.noDashboardAccess} />)}
    {path === '/docs/api' && <SigiloctlGuide />}
    {path === '/admin/users' && (canManageIdentity ? <UserAdmin providers={providers ?? []} currentUser={principal.id} /> : <Status message={msg.notAllowed} />)}
    {path === '/admin/authentication' && (canManageIdentity ? <IdentityAdmin /> : <Status message={msg.noDashboardAccess} />)}
    {path === '/secrets/new' && !loading && !policy && <Status message={msg.notAllowed} />}
    {path === '/secrets/new' && policy && <div className="sigilo-send">
      <Form className="sigilo-form sigilo-send-card" id="create-secret" aria-labelledby="create-secret-title"
        onSubmit={(event) => void submit(event)}>
        <div className="sigilo-send-heading">
          <span className="sigilo-seal" aria-hidden="true">S</span>
          <div>
            <Title headingLevel="h2" size="xl" id="create-secret-title">{msg.sendContent}</Title>
            <Content component="p">{msg.sendEncryption}</Content>
          </div>
        </div>
        <FormGroup label={msg.secret} fieldId="secret" isRequired>
          <TextArea ref={secretField} id="secret" name="secret" required rows={6}
            maxLength={policy.max_plaintext_bytes} isDisabled={loading}
            autoComplete="off" spellCheck={false} autoCorrect="off" autoCapitalize="off" />
        </FormGroup>
        <div className="sigilo-send-settings">
          <FormGroup label={msg.audience} fieldId="access">
            <select className="sigilo-select" id="access" name="access" defaultValue={policy.access_policies.includes('public') ? 'public' : 'authenticated'} disabled={loading}>
              {policy.access_policies.map(mode => <option key={mode} value={mode}>{msg[mode]}</option>)}
            </select>
          </FormGroup>
          {policy.custom_ttl_enabled && (
            <FormGroup label={msg.validity} fieldId="ttl">
              <TextInput id="ttl" name="ttl" type="number" step={1}
                min={Math.ceil(policy.ttl_min_seconds / 60)} max={Math.floor(policy.ttl_max_seconds / 60)}
                placeholder={String(policy.ttl_default_seconds / 60)} isDisabled={loading} />
            </FormGroup>
          )}
        </div>
        <Button className="sigilo-send-primary" type="submit" isDisabled={loading}>
          {loading ? msg.busy : msg.newSecret}
        </Button>
      </Form>
      {share && (
        <section className="sigilo-form sigilo-send-card sigilo-send-result" aria-labelledby="share-title">
          <div>
            <Title headingLevel="h2" size="xl" id="share-title">{msg.shareReady}</Title>
            <Content component="p">{msg.shareHint}</Content>
          </div>
          <TextInput ref={shareField} aria-label={msg.share} value={share.link} readOnlyVariant="default" />
          <div className="sigilo-actions">
            <Button className="sigilo-send-primary" onClick={() => { void navigator.clipboard.writeText(share.link)
              .then(() => setNotice('copied'))
            .catch(() => setProblem('clipboardFailed')); }}>{msg.copy}</Button>
            <Button variant="danger" isDisabled={loading} onClick={() => void revoke()}>{msg.revoke}</Button>
          </div>
        </section>
      )}
    </div>}
  </Workspace>;
}

function RecipientLoginComplete() {
  const msg = useMessages();
  return <main className="sigilo-shell sigilo-recipient"><Status message={msg.recipientClose} /></main>;
}

if (location.pathname === '/recipient-login-complete') {
  mount(<RecipientLoginComplete />);
  window.close();
} else {
  mount(<Home />);
}
