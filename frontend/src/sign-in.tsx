import {Button, Title} from '@patternfly/react-core';
import type {ReactNode} from 'react';
import type {Provider} from './api';
import {LoginOptions, useMessages, Status} from './shell';
import './sign-in.css';

export function SignIn({providers, problem, local, setup, continuation}: {
  providers: readonly Provider[] | null;
  problem: string;
  local?: ReactNode;
  setup?: ReactNode;
  continuation?: {waiting: boolean; select: (provider: string) => void; cancel: () => void};
}) {
  const msg = useMessages();
  return (
    <main className="sigilo-signin pf-v6-theme-dark" aria-labelledby="access-title">
      <div className="sigilo-signin-layout">
        <div className="sigilo-signin-brand">
          <div className="sigilo-signin-wordmark">
            <span className="sigilo-seal sigilo-signin-seal" aria-hidden="true">S</span>
            <div>
              <p className="sigilo-signin-name">Sigilo</p>
              <p className="sigilo-signin-tagline">{msg.oneTimeSecrets}</p>
            </div>
          </div>
        </div>
        <section className="sigilo-signin-card" aria-labelledby="access-title">
          {setup ?? <><div className="sigilo-signin-heading">
            <Title id="access-title" headingLevel="h1" size="2xl">{msg.accessTitle}</Title>
            {Boolean(providers?.length) && <p>{continuation ? msg.recipientSignIn : msg.accessHint}</p>}
          </div>
          <Status message={problem} error />
          {providers ? <LoginOptions providers={providers} onSeparateLogin={continuation?.select} /> : <Status message={problem ? '' : msg.busy} />}
          {continuation?.waiting && <Status message={msg.recipientReturn} />}
          {continuation && <Button variant="link" onClick={continuation.cancel}>{msg.cancel}</Button>}
          {providers?.length === 0 && !local && !problem && <Status message={msg.noLoginOptions} />}
          {local && <div className="sigilo-signin-local">
            {local}
            <p>{msg.localAccountHint}</p>
          </div>}</>}
        </section>
      </div>
    </main>
  );
}
