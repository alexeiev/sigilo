import '@patternfly/react-core/dist/styles/base.css';
import './shell.css';
import {Button, Content, Title} from '@patternfly/react-core';
import {
  BarsIcon, BellIcon, ChartPieIcon, CheckCircleIcon, CheckIcon, ChevronDownIcon, CodeIcon, KeyIcon, SignOutAltIcon, ExclamationCircleIcon, ListIcon, LockIcon,
  GithubIcon, LinkedinInIcon, MoonIcon, PlusIcon, SunIcon, TachometerAltIcon, UserIcon, UsersIcon,
} from '@patternfly/react-icons';
import {useEffect, useRef, useState, type ReactNode} from 'react';
import {createRoot} from 'react-dom/client';
import type {Provider} from './api';
import {LanguageProvider, useLanguage, type Language} from './language';

const messages = {
  'pt-BR': {
    login: 'Entrar',
    workspace: 'Área de trabalho',
    footerTagline: 'Links de visualização única',
    footerVersion: 'Versão do Sigilo',
    footerProject: 'Projeto',
    footerProjectLink: 'Projeto Sigilo no GitHub',
    footerAuthor: 'Autor',
    footerAuthorLink: 'Autor no LinkedIn',
    expandNavigation: 'Expandir navegação',
    collapseNavigation: 'Recolher navegação',
    lightTheme: 'Usar tema claro',
    darkTheme: 'Usar tema escuro',
    account: 'Conta',
    language: 'Idioma',
    notifications: 'Notificações',
    linkConsumedNotice: 'Um link seu foi consumido.',
    allSecrets: 'Todos os segredos',
    creator: 'Utilizador',
    userAdmin: 'Utilizadores',
    apiTokenMenu: 'Copiar token',
    sigiloctlGuide: 'Como usar o sigiloctl',
    stateColumn: 'Estado',
    creatorRanking: 'Quem criou mais links',
    unviewed: 'Não visualizados',
    filterCreator: 'Filtrar por utilizador',
    filterCreated: 'Filtrar por data de criação',
    filterExpires: 'Filtrar por data de validade',
    applyFilters: 'Aplicar filtros',
    clearFilters: 'Limpar filtros',
    noNotifications: 'Nenhuma notificação nesta sessão.',
    clearNotifications: 'Limpar notificações',
    createdNotice: 'Link do segredo criado.',
    linkStatus: 'Estado dos meus segredos',
    viewed: 'Visualizados',
    pendingViews: 'Aguardam visualização',
    unavailableViews: 'Expirados ou revogados',
    all: 'Todos',
    noDashboardAccess: 'A sua conta não tem acesso aos indicadores de segredos.',
    showLinks: 'Ver segredos',
    overview: 'Visão geral',
    navigation: 'Navegação do Sigilo',
    headline: 'Compartilhe segredos com uso único',
    accessTitle: 'Entrar no Sigilo',
    accessHint: 'Escolha como quer se autenticar.',
    noLoginOptions: 'Nenhum método de entrada está disponível.',
    oneTimeSecrets: 'Segredos de visualização única',
    localAccountHint: 'Acesso reservado à administração.',
    keycloak: 'Entrar com Keycloak',
    openshift: 'Entrar com OpenShift',
    ibm: 'Entrar com IBM IAM',
    localAdmin: 'Conta local',
    identityAdmin: 'Provedores de autenticação',
    signOut: 'Sair',
    switchAccount: 'Trocar de conta',
    loginFailed: 'Não foi possível entrar. Tente novamente pelo provedor configurado.',
    unavailable: 'Serviço indisponível. Tente mais tarde.',
    newSecret: 'Criar segredo',
    sendContent: 'Conteúdo do segredo',
    sendEncryption: 'O conteúdo é cifrado no navegador. O link expira após o prazo definido ou a primeira revelação.',
    shareReady: 'Link pronto para compartilhar',
    secret: 'Segredo',
    validity: 'Validade em minutos',
    audience: 'Quem pode revelar',
    authenticated: 'Destinatário autenticado e autorizado',
    public: 'Quem tiver o link',
    share: 'Link do segredo',
    shareHint: 'Copie o link agora. Quem o receber poderá revelar o segredo uma única vez.',
    copy: 'Copiar',
    copied: 'Copiado.',
    clipboardFailed: 'A cópia automática falhou. Você pode selecionar e copiar manualmente.',
    revoke: 'Revogar link',
    revoked: 'Link revogado.',
    createFailed: 'Não foi possível criar o link. Digite o segredo novamente para tentar.',
    notAllowed: 'Sua conta não tem permissão para criar segredos.',
    recipientTitle: 'Segredo de visualização única',
    revealedTitle: 'Segredo revelado',
    reveal: 'Revelar segredo',
    recipientHint: 'O segredo só pode ser revelado uma vez.',
    recipientSignIn: 'Se o link exigir autenticação, entre com um provedor autorizado.',
    recipientReturn: 'Conclua o login na outra aba para continuar a revelação.',
    recipientClose: 'Login concluído. Se esta aba continuar aberta, feche-a e volte à aba do segredo.',
    recipientSignInExpired: 'A espera pelo login terminou. Se precisar, inicie o login novamente.',
    cancel: 'Cancelar',
    noLink: 'Abra o link completo que recebeu.',
    revealFailed: 'Não foi possível revelar o segredo. Confira o link ou peça um novo ao remetente.',
    linkUnavailableTitle: 'Não foi possível abrir o link',
    linkUnavailable: 'O link pode estar incorreto, já ter sido usado, expirado ou revogado. Se necessário, peça um novo ao remetente.',
    linkUnavailableAnonymous: 'O link pode estar incorreto, já ter sido usado, expirado ou revogado. Se o remetente exigiu autenticação, entre para continuar.',
    signInToReveal: 'Entrar para revelar',
    readOnce: 'Copie o conteúdo antes de sair da página.',
    busy: 'Aguarde…',
    identity: 'Sessão ativa',
    mySecrets: 'Meus segredos',
    linkHistory: 'Histórico de links',
    filterStatus: 'Filtrar por estado',
    linkCreated: 'Criação',
    noListAccess: 'Esta conta não tem permissão para listar segredos. Use uma conta com acesso à lista.',
    noSecretsInFilter: 'Nenhum segredo neste estado.',
    nextPage: 'Ver mais',
    expires: 'Validade',
    active: 'Ativo',
    consumed: 'Consumido',
    expired: 'Expirado',
    revokedState: 'Revogado',
    noSecrets: 'Você ainda não criou segredos.',
    statisticsTitle: 'Indicadores de uso',
    statisticsPeriod: 'Período da auditoria',
    createdCount: 'Links criados',
    consumeCount: 'Consumos autorizados',
    expiredCount: 'Links expirados',
    revokedCount: 'Links revogados',
  },
  en: {
    login: 'Sign in',
    workspace: 'Workspace',
    footerTagline: 'One-time secret links',
    footerVersion: 'Sigilo version',
    footerProject: 'Project',
    footerProjectLink: 'Project on GitHub',
    footerAuthor: 'Author',
    footerAuthorLink: 'Author on LinkedIn',
    expandNavigation: 'Expand navigation',
    collapseNavigation: 'Collapse navigation',
    lightTheme: 'Use light theme',
    darkTheme: 'Use dark theme',
    account: 'Account',
    language: 'Language',
    notifications: 'Notifications',
    linkConsumedNotice: 'One of your links was consumed.',
    allSecrets: 'All secrets',
    creator: 'Created by',
    userAdmin: 'Users',
    apiTokenMenu: 'Copy token',
    sigiloctlGuide: 'Using sigiloctl',
    stateColumn: 'Status',
    creatorRanking: 'Top link creators',
    unviewed: 'Not viewed',
    filterCreator: 'Filter by creator',
    filterCreated: 'Filter by creation date',
    filterExpires: 'Filter by expiration date',
    applyFilters: 'Apply filters',
    clearFilters: 'Clear filters',
    noNotifications: 'No notifications in this session.',
    clearNotifications: 'Clear notifications',
    createdNotice: 'Secret link created.',
    linkStatus: 'My secret status',
    viewed: 'Viewed',
    pendingViews: 'Awaiting view',
    unavailableViews: 'Expired or revoked',
    all: 'All',
    noDashboardAccess: 'Your account does not have access to secret metrics.',
    showLinks: 'View secrets',
    overview: 'Overview',
    navigation: 'Sigilo navigation',
    headline: 'Share one-time secrets',
    accessTitle: 'Sign in to Sigilo',
    accessHint: 'Choose how you want to sign in.',
    noLoginOptions: 'No sign-in methods are available.',
    oneTimeSecrets: 'One-time secrets',
    localAccountHint: 'For administrators only.',
    keycloak: 'Sign in with Keycloak',
    openshift: 'Sign in with OpenShift',
    ibm: 'Sign in with IBM IAM',
    localAdmin: 'Local account',
    identityAdmin: 'Identity providers',
    signOut: 'Sign out',
    switchAccount: 'Switch account',
    loginFailed: 'Sign-in failed. Try again with the configured provider.',
    unavailable: 'Service unavailable. Try again later.',
    newSecret: 'Create secret',
    sendContent: 'Secret content',
    sendEncryption: 'Your browser encrypts the content. The link expires at the end of its lifetime or after the first reveal.',
    shareReady: 'Link ready to share',
    secret: 'Secret',
    validity: 'Validity in minutes',
    audience: 'Who can reveal',
    authenticated: 'Authenticated and authorized recipient',
    public: 'Anyone with the link',
    share: 'Secret link',
    shareHint: 'Copy the link now. The recipient can reveal the secret once.',
    copy: 'Copy',
    copied: 'Copied.',
    clipboardFailed: 'Automatic copy failed. You can select and copy manually.',
    revoke: 'Revoke link',
    revoked: 'Link revoked.',
    createFailed: 'The link could not be created. Enter the secret again to retry.',
    notAllowed: 'Your account cannot create secrets.',
    recipientTitle: 'One-time secret',
    revealedTitle: 'Secret revealed',
    reveal: 'Reveal secret',
    recipientHint: 'The secret can only be revealed once.',
    recipientSignIn: 'If this link requires authentication, sign in with an authorized provider.',
    recipientReturn: 'Complete sign-in in the other tab to continue revealing the secret.',
    recipientClose: 'Sign-in complete. If this tab stays open, close it and return to the secret tab.',
    recipientSignInExpired: 'The sign-in wait expired. Start signing in again if needed.',
    cancel: 'Cancel',
    noLink: 'Open the full link you received.',
    revealFailed: 'Could not reveal the secret. Check the link or ask the sender for a new one.',
    linkUnavailableTitle: 'Could not open the link',
    linkUnavailable: 'The link may be incorrect, already used, expired or revoked. If needed, ask the sender for a new one.',
    linkUnavailableAnonymous: 'The link may be incorrect, already used, expired or revoked. If the sender required authentication, sign in to continue.',
    signInToReveal: 'Sign in to reveal',
    readOnce: 'Copy the contents before leaving this page.',
    busy: 'Please wait…',
    identity: 'Signed in',
    mySecrets: 'My secrets',
    linkHistory: 'Link history',
    filterStatus: 'Filter by status',
    linkCreated: 'Created',
    noListAccess: 'This account cannot list secrets. Sign in with an account that has access.',
    noSecretsInFilter: 'No secrets match this status.',
    nextPage: 'Show more',
    expires: 'Expires',
    active: 'Active',
    consumed: 'Consumed',
    expired: 'Expired',
    revokedState: 'Revoked',
    noSecrets: 'You haven’t created any secrets yet.',
    statisticsTitle: 'Usage statistics',
    statisticsPeriod: 'Audit period',
    createdCount: 'Links created',
    consumeCount: 'Authorized consumptions',
    expiredCount: 'Expired links',
    revokedCount: 'Revoked links',
  },
};

export type Message = keyof typeof messages.en;

export function useMessages() {
  return messages[useLanguage().language];
}

const languages: readonly Language[] = ['en', 'pt-BR'];
const languageOptions = {
  en: {code: 'EN', label: 'English'},
  'pt-BR': {code: 'PT', label: 'Português'},
};

const pages = [
  {path: '/', label: 'overview', Icon: TachometerAltIcon},
  {path: '/secrets/new', label: 'newSecret', Icon: PlusIcon},
  {path: '/secrets', label: 'mySecrets', Icon: ListIcon},
  {path: '/secrets/all', label: 'allSecrets', Icon: ListIcon},
  {path: '/docs/api', label: 'sigiloctlGuide', Icon: CodeIcon},
  {path: '/statistics', label: 'statisticsTitle', Icon: ChartPieIcon},
  {path: '/admin/users', label: 'userAdmin', Icon: UsersIcon},
  {path: '/admin/authentication', label: 'identityAdmin', Icon: LockIcon},
] as const;

export type WorkspacePath = typeof pages[number]['path'];

export function workspacePath(): WorkspacePath {
  return pages.find(page => page.path === location.pathname)?.path ?? '/';
}

type Theme = 'dark' | 'light';

function savedTheme(): Theme {
  try {
    return localStorage.getItem('sigilo-theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

function applyTheme(theme: Theme) {
  document.documentElement.classList.toggle('pf-v6-theme-dark', theme === 'dark');
  document.documentElement.dataset.theme = theme;
}

export function providerName({id, kind, label}: Provider, msg: ReturnType<typeof useMessages>): string {
  return label || (kind === 'local' ? msg.localAdmin : kind === 'openshift' ? msg.openshift
    : kind === 'ibm' ? msg.ibm : kind === 'keycloak' ? msg.keycloak : id);
}

export type Notification = Readonly<{id: number | string; message: Message; kind: 'success' | 'error'; time: Date}>;

const buildVersion = import.meta.env.VITE_SIGILO_VERSION || 'dev';
const displayVersion = /^[a-f0-9]{40}$/.test(buildVersion) ? buildVersion.slice(0, 12) : buildVersion;

function WorkspaceFooter() {
  const msg = useMessages();
  return (
    <footer className="sigilo-workspace-footer">
      <div className="sigilo-footer-content">
        <div className="sigilo-footer-info">
          <strong>Sigilo</strong>
          <span className="sigilo-footer-version" title={`${msg.footerVersion} ${buildVersion}`}>{displayVersion}</span>
          <span>{msg.footerTagline}</span>
        </div>
        <div className="sigilo-footer-links">
          <a href="https://github.com/alexeiev/sigilo" target="_blank" rel="noopener noreferrer" aria-label={msg.footerProjectLink}>
            <span className="sigilo-footer-icon" aria-hidden="true"><GithubIcon /></span>
            {msg.footerProject}
          </a>
          <a href="https://pt.linkedin.com/in/alexeievfa" target="_blank" rel="noopener noreferrer" aria-label={msg.footerAuthorLink}>
            <span className="sigilo-footer-icon sigilo-linkedin-icon" aria-hidden="true"><LinkedinInIcon /></span>
            {msg.footerAuthor}
          </a>
        </div>
      </div>
    </footer>
  );
}

export function Workspace({children, path, onNavigate, account, accountProvider, onLogout, canCreate, canViewStatistics, canManageIdentity,
  notifications, onClearNotifications, onOpenToken}: {
  children: ReactNode; path: WorkspacePath; onNavigate: (path: WorkspacePath) => void; account: string; accountProvider: string;
  onLogout: () => void; canCreate: boolean; canViewStatistics: boolean; canManageIdentity: boolean;
  notifications: readonly Notification[]; onClearNotifications: () => void; onOpenToken: () => void;
}) {
  const msg = useMessages();
  const {language, selectLanguage} = useLanguage();
  const currentLanguage = languageOptions[language];
  const notificationTime = new Intl.DateTimeFormat(language, {hour: '2-digit', minute: '2-digit'});
  const [collapsed, setCollapsed] = useState(false);
  const [theme, setTheme] = useState(savedTheme);
  const [panel, setPanel] = useState<'account' | 'notifications' | 'language' | null>(null);
  const tools = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const main = useRef<HTMLElement>(null);
  const languageControl = useRef<HTMLDivElement>(null);
  const firstLanguageOption = useRef<HTMLButtonElement>(null);
  const focusLanguageOption = useRef(false);

  useEffect(() => {
    if (panel === 'language' && focusLanguageOption.current) firstLanguageOption.current?.focus();
    function closeOutside(event: PointerEvent) {
      const container = panel === 'language' ? languageControl : tools;
      if (event.target instanceof Node && !container.current?.contains(event.target)) setPanel(null);
    }
    function closeLanguageOnFocusOutside(event: FocusEvent) {
      if (panel === 'language' && event.target instanceof Node && !languageControl.current?.contains(event.target)) {
        setPanel(null);
      }
    }
    function escape(event: KeyboardEvent) {
      if (event.key === 'Escape' && panel) {
        setPanel(null);
        trigger.current?.focus();
      }
    }
    document.addEventListener('pointerdown', closeOutside);
    document.addEventListener('keydown', escape);
    document.addEventListener('focusin', closeLanguageOnFocusOutside);
    return () => {
      document.removeEventListener('pointerdown', closeOutside);
      document.removeEventListener('keydown', escape);
      document.removeEventListener('focusin', closeLanguageOnFocusOutside);
    };
  }, [panel]);

  function changeTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    applyTheme(next);
    try { localStorage.setItem('sigilo-theme', next); } catch { /* Optional display preference. */ }
  }

  const navLabel = collapsed ? msg.expandNavigation : msg.collapseNavigation;
  const themeLabel = theme === 'dark' ? msg.lightTheme : msg.darkTheme;
  const title = msg[pages.find(page => page.path === path)?.label ?? 'overview'];

  return (
    <div className={collapsed ? 'sigilo-workspace sigilo-collapsed' : 'sigilo-workspace'}>
      <header className="sigilo-masthead">
        <Button className="sigilo-tool" variant="plain" icon={<BarsIcon />} title={navLabel}
          aria-label={navLabel} aria-controls="sigilo-navigation" aria-expanded={!collapsed}
          onClick={() => setCollapsed(value => !value)} />
        <a className="sigilo-brand" href="/">
          <span className="sigilo-seal sigilo-workspace-seal" aria-hidden="true">S</span>
          Sigilo
        </a>
        <div className="sigilo-toolbar" ref={tools}>
          <div className="sigilo-toolbar-item">
            <Button className="sigilo-tool" variant="plain" icon={<BellIcon />} title={msg.notifications}
              aria-label={notifications.length ? `${msg.notifications} (${notifications.length})` : msg.notifications}
              aria-expanded={panel === 'notifications'} aria-controls={panel === 'notifications' ? 'sigilo-notifications' : undefined}
              onClick={event => {
                trigger.current = event.currentTarget as HTMLButtonElement;
                setPanel(panel === 'notifications' ? null : 'notifications');
              }} />
            {notifications.length > 0 && <span className="sigilo-notification-count" aria-hidden="true">{notifications.length}</span>}
            {panel === 'notifications' && <section className="sigilo-popover sigilo-notifications" id="sigilo-notifications"
              aria-labelledby="sigilo-notifications-title">
              <div className="sigilo-notifications-header">
                <Title id="sigilo-notifications-title" headingLevel="h2" size="lg">{msg.notifications}</Title>
                <span>{notifications.length}</span>
              </div>
              {notifications.length === 0 ? <p><BellIcon aria-hidden="true" /> {msg.noNotifications}</p> : <>
                <ul role="list">{notifications.map(item => <li key={item.id} data-kind={item.kind}>
                  <span className="sigilo-notification-icon" aria-hidden="true">
                    {item.kind === 'error' ? <ExclamationCircleIcon /> : <CheckCircleIcon />}
                  </span>
                  <div>
                    <strong>{msg[item.message]}</strong>
                    <time dateTime={item.time.toISOString()}>{notificationTime.format(item.time)}</time>
                  </div>
                </li>)}</ul>
                <Button variant="secondary" onClick={() => {
                  onClearNotifications();
                  trigger.current?.focus();
                }}>{msg.clearNotifications}</Button>
              </>}
            </section>}
          </div>
          {canCreate && <Button className="sigilo-tool" variant="plain"
            icon={<span className="sigilo-create-icon" aria-hidden="true" />}
            title={msg.newSecret} aria-label={msg.newSecret} onClick={() => {
              setPanel(null);
              onNavigate('/secrets/new');
              main.current?.focus();
            }} />}
          <Button className="sigilo-tool" variant="plain" icon={theme === 'dark' ? <SunIcon /> : <MoonIcon />}
            title={themeLabel} aria-label={themeLabel} onClick={changeTheme} />
          <div className="sigilo-toolbar-item" ref={languageControl}>
            <Button className="sigilo-tool sigilo-language" variant="plain"
              title={msg.language} aria-label={`${msg.language} · ${currentLanguage.label}`}
              aria-expanded={panel === 'language'} aria-controls={panel === 'language' ? 'sigilo-language' : undefined}
              onClick={event => {
                trigger.current = event.currentTarget as HTMLButtonElement;
                focusLanguageOption.current = event.detail === 0;
                setPanel(panel === 'language' ? null : 'language');
              }}><span className="sigilo-language-code">{currentLanguage.code}</span></Button>
            {panel === 'language' && <div className="sigilo-popover sigilo-language-popover" id="sigilo-language"
              role="group" aria-label={msg.language}>
              {languages.map((option, index) => {
                const {code, label} = languageOptions[option];
                return <button type="button" className="sigilo-language-option" key={option}
                  ref={index === 0 ? firstLanguageOption : undefined} aria-pressed={option === language}
                  onClick={event => {
                    selectLanguage(option);
                    setPanel(null);
                    if (event.detail === 0) trigger.current?.focus();
                  }}>
                  <span className="sigilo-language-code" aria-hidden="true">{code}</span>
                  <span lang={option}>{label}</span>
                  {option === language && <CheckIcon aria-hidden="true" />}
                </button>;
              })}
            </div>}
          </div>
          <div className="sigilo-toolbar-item">
            <Button className="sigilo-account" variant="plain" aria-label={`${msg.account}: ${account}`}
              aria-expanded={panel === 'account'} aria-controls={panel === 'account' ? 'sigilo-account' : undefined}
              onClick={event => {
                trigger.current = event.currentTarget as HTMLButtonElement;
                setPanel(panel === 'account' ? null : 'account');
              }}>
              <UserIcon aria-hidden="true" />
              <span>{account}</span>
              <ChevronDownIcon aria-hidden="true" />
            </Button>
            {panel === 'account' && <section className="sigilo-popover sigilo-account-popover" id="sigilo-account" aria-label={msg.account}>
              <div className="sigilo-account-identity"><strong>{account}</strong><small>{accountProvider}</small></div>
              <Button className="sigilo-account-entry" variant="plain" icon={<KeyIcon />} onClick={() => {
                setPanel(null);
                trigger.current?.focus();
                onOpenToken();
              }}>{msg.apiTokenMenu}</Button>
              <div className="sigilo-account-footer">
                <Button className="sigilo-account-entry" variant="plain" icon={<SignOutAltIcon />} onClick={() => {
                  setPanel(null);
                  onLogout();
                }}>{msg.signOut}</Button>
              </div>
            </section>}
          </div>
        </div>
      </header>
      <aside className="sigilo-navigation" id="sigilo-navigation">
        <nav aria-label={msg.navigation}>
          {pages.filter(page =>
            page.path === '/' || (page.path === '/secrets/new' && canCreate)
            || page.path === '/docs/api' || page.path === '/secrets' || (page.path === '/statistics' && canViewStatistics)
            || (page.path === '/secrets/all' && canViewStatistics)
            || ((page.path === '/admin/users' || page.path === '/admin/authentication') && canManageIdentity),
          ).map(({path: target, label, Icon}) => (
            <a key={target} className={target === path ? 'sigilo-current' : undefined} href={target}
              aria-current={target === path ? 'page' : undefined} aria-label={msg[label]} title={collapsed ? msg[label] : undefined}
              onClick={event => {
                if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
                event.preventDefault();
                onNavigate(target);
                main.current?.focus();
              }}>
              <Icon aria-hidden="true" /><span>{msg[label]}</span>
            </a>
          ))}
        </nav>
      </aside>
      <main className="sigilo-shell sigilo-dashboard" ref={main} tabIndex={-1} aria-labelledby="sigilo-title">
        <Title headingLevel="h1" size="2xl" id="sigilo-title">{title}</Title>
        {children}
      </main>
      <WorkspaceFooter />
    </div>
  );
}

export function mount(children: ReactNode) {
  applyTheme(savedTheme());
  const root = document.getElementById('root');
  if (root) createRoot(root).render(<LanguageProvider>{children}</LanguageProvider>);
}

export function LoginOptions({providers, onSeparateLogin}: {
  providers: readonly Provider[];
  onSeparateLogin?: (provider: string) => void;
}) {
  const msg = useMessages();
  const federated = providers.filter(provider => provider.kind !== 'local');
  if (federated.length === 0) return null;
  return (
    <nav className="sigilo-signin-options" aria-label={msg.login}>
      {federated.map(provider => (
        <Button
          key={provider.id}
          variant="secondary"
          component="a"
          href={(onSeparateLogin ? '/auth/login-recipient/' : '/auth/login/') + encodeURIComponent(provider.id)}
          target={onSeparateLogin ? '_blank' : undefined}
          rel={onSeparateLogin ? 'noopener noreferrer' : undefined}
          onClick={onSeparateLogin ? event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            window.open('/auth/login-recipient/' + encodeURIComponent(provider.id), '_blank', 'noopener,noreferrer');
            onSeparateLogin(provider.id);
          } : undefined}
        >
          {providerName(provider, msg)}
        </Button>
      ))}
    </nav>
  );
}

export function Status({message, error = false}: {message: string; error?: boolean}) {
  if (!message) return null;
  return <Content component="p" role={error ? 'alert' : 'status'}>{message}</Content>;
}
