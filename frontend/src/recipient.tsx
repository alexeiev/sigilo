import {Button, Content, TextArea, Title} from '@patternfly/react-core';
import {useCallback, useEffect, useRef, useState} from 'react';
import {api, code, type Principal, type Provider} from './api';
import {open, type Envelope} from './crypto/v1';
import {parseFragment} from './link';
import {Status, mount, useMessages, type Message} from './shell';
import {SignIn} from './sign-in';
import {LocalLogin} from './local-login';
import './recipient.css';

let pendingLink = parseFragment(window.location.hash);
window.history.replaceState(null, '', '/s');

function Recipient() {
  const msg = useMessages();
  const credential = useRef(pendingLink);
  pendingLink = null;
  const initialPresent = useRef(credential.current !== null);
  const [signIn, setSignIn] = useState(false);
  const [blocked, setBlocked] = useState<'anonymous' | 'unavailable'>();
  const [providers, setProviders] = useState<Provider[] | null>(null);
  const [selectedProvider, setSelectedProvider] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [problem, setProblem] = useState<Message>();
  const [notice, setNotice] = useState<Message>();
  const running = useRef(false);
  const leaving = useRef(false);
  const revealedField = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const discard = () => {
      leaving.current = true;
      initialPresent.current = false;
      credential.current = null;
      setSelectedProvider(undefined);
      setSignIn(false);
      setBlocked(undefined);
      if (revealedField.current) revealedField.current.value = '';
      setRevealed(null);
      setProblem(undefined);
      setNotice(undefined);
    };
    addEventListener('pagehide', discard);
    const newLink = () => { if (location.hash) window.location.reload(); };
    addEventListener('hashchange', newLink);
    const restore = (event: PageTransitionEvent) => { if (event.persisted) window.location.reload(); };
    addEventListener('pageshow', restore);
    return () => {
      removeEventListener('pagehide', discard);
      removeEventListener('hashchange', newLink);
      removeEventListener('pageshow', restore);
    };
  }, []);

  const reveal = useCallback(async (resume: boolean) => {
    const link = credential.current;
    if (!link || running.current) return;
    running.current = true;
    setBusy(true);
    setProblem(undefined);
    setNotice(undefined);
    let anonymous = false;
    try {
      const headers = new Headers({'Content-Type': 'application/json'});
      try {
        const {csrf_token} = await api<{csrf_token: string}>('/api/v1/csrf');
        headers.set('X-CSRF-Token', csrf_token);
      } catch (err) {
        if (code(err) !== 401 || resume) throw err;
        anonymous = true;
      }
      if (leaving.current) return;
      const envelope = await api<Envelope>('/api/v1/secrets/consume', {
        method: 'POST', headers, body: JSON.stringify({consumption_token: link.token}),
      });
      credential.current = null;
      const plaintext = await open(envelope, link.key);
      if (!leaving.current) setRevealed(plaintext);
    } catch (err) {
      if (leaving.current) return;
      if (code(err) === 404) {
        // The API deliberately returns the same 404 for an anonymous protected link
        // and for an unavailable link. Let the recipient decide whether to sign in.
        const canSignIn = anonymous && !resume;
        if (!canSignIn) credential.current = null;
        setBlocked(canSignIn ? 'anonymous' : 'unavailable');
      } else {
        credential.current = null;
        setBlocked(undefined);
        setProblem('revealFailed');
      }
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!signIn) return;
    const controller = new AbortController();
    void api<Provider[]>('/api/v1/auth/providers', {signal: controller.signal})
      .then(setProviders)
      .catch(() => { if (!controller.signal.aborted) setProblem('unavailable'); });
    return () => controller.abort();
  }, [signIn]);

  useEffect(() => {
    if (!selectedProvider) return;
    const controller = new AbortController();
    let checking = false;
    async function checkSession() {
      if (checking || leaving.current || document.hidden || controller.signal.aborted) return;
      checking = true;
      try {
        const session = await api<Principal>('/api/v1/me', {signal: controller.signal});
        if (controller.signal.aborted || leaving.current || document.hidden ||
            session.provider !== selectedProvider || !session.recipient) return;
        controller.abort();
        setSelectedProvider(undefined);
        setSignIn(false);
        void reveal(true);
      } catch {
        // Session checks do not submit the consumption token.
      } finally {
        checking = false;
      }
    }
    const timer = window.setInterval(() => void checkSession(), 1500);
    const expiry = window.setTimeout(() => {
      controller.abort();
      setSelectedProvider(undefined);
      setProblem('recipientSignInExpired');
    }, 5 * 60 * 1000);
    window.addEventListener('focus', checkSession);
    document.addEventListener('visibilitychange', checkSession);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      window.clearTimeout(expiry);
      window.removeEventListener('focus', checkSession);
      document.removeEventListener('visibilitychange', checkSession);
    };
  }, [selectedProvider, reveal]);

  const local = providers?.find(item => item.kind === 'local' && !item.bootstrap);
  if (signIn) return <SignIn providers={providers?.filter(item => item.kind !== 'local') ?? null} problem={problem ? msg[problem] : ''}
    local={local ? <LocalLogin provider={local} onSignedIn={() => {
      setSignIn(false);
      setSelectedProvider(undefined);
      void reveal(true);
    }} /> : undefined} continuation={{
    waiting: Boolean(selectedProvider),
    select: provider => { setProblem(undefined); setSelectedProvider(provider); },
    cancel: () => { setProblem(undefined); setSelectedProvider(undefined); setSignIn(false); },
  }} />;

  return <main className="sigilo-shell sigilo-recipient" aria-labelledby="sigilo-title">
    <header className="sigilo-recipient-brand">
      <span className="sigilo-seal" aria-hidden="true">S</span>
      <Title headingLevel="h1" size="2xl" id="sigilo-title">Sigilo</Title>
    </header>
    <section className="sigilo-recipient-card" aria-labelledby="recipient-title">
      <Title id="recipient-title" headingLevel="h2" size="2xl">
        {revealed !== null ? msg.revealedTitle : blocked ? msg.linkUnavailableTitle : msg.recipientTitle}
      </Title>
      <Status message={problem ? msg[problem] : ''} error />
      <Status message={notice ? msg[notice] : ''} />
      {revealed !== null ? (
        <>
          <Content component="p">{msg.readOnce}</Content>
          <TextArea ref={revealedField} aria-label={msg.secret} rows={6} value={revealed} readOnly autoComplete="off" spellCheck={false} />
          <Button className="sigilo-recipient-primary" onClick={() => { void navigator.clipboard.writeText(revealed)
            .then(() => setNotice('copied')).catch(() => setProblem('clipboardFailed')); }}>{msg.copy}</Button>
        </>
      ) : blocked ? (
        <>
          <Content component="p" role="status">{blocked === 'anonymous' ? msg.linkUnavailableAnonymous : msg.linkUnavailable}</Content>
          {blocked === 'anonymous' && <Button variant="secondary" className="sigilo-recipient-signin"
            onClick={() => setSignIn(true)}>{msg.signInToReveal}</Button>}
        </>
      ) : (
        <>
          <Content component="p">{initialPresent.current ? msg.recipientHint : msg.noLink}</Content>
          {credential.current && <Button className="sigilo-recipient-primary" isDisabled={busy}
            onClick={() => void reveal(false)}>{busy ? msg.busy : msg.reveal}</Button>}
        </>
      )}
    </section>
  </main>;
}

mount(<Recipient />);
