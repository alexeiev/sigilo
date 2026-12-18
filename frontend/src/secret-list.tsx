import {Button, Content, Title} from '@patternfly/react-core';
import {ListIcon} from '@patternfly/react-icons';
import {useEffect, useRef, useState, type FormEvent, type ReactNode} from 'react';
import {api, code} from './api';
import {Status, useMessages} from './shell';
import {useLanguage} from './language';
import type {LinkStatus} from './dashboard';
import './secret-list.css';

type Creator = Readonly<{id: string; name: string; provider: string}>;
type Metadata = Readonly<{
  id: string;
  status: LinkStatus;
  created_at: string;
  expires_at: string;
  creator?: Creator;
}>;
type CreatorCount = Creator & {count: number};
type Page = Readonly<{items: readonly Metadata[]; next_cursor?: string}>;
type StateFilter = LinkStatus | 'unviewed' | '';
type Filters = Readonly<{created: string; expires: string; creator: string; creatorId: string}>;

const noFilters: Filters = {created: '', expires: '', creator: '', creatorId: ''};

function dateFilter(values: URLSearchParams, name: string, value: string) {
  if (!value) return;
  const start = new Date(value + 'T00:00:00');
  const end = new Date(start);
  end.setDate(end.getDate() + 1);
  values.set(name + '_from', start.toISOString());
  values.set(name + '_to', end.toISOString());
}

function parameters(status: StateFilter, filters: Filters): URLSearchParams {
  const values = new URLSearchParams();
  if (status) values.set('status', status);
  if (filters.creator) values.set('creator', filters.creator);
  if (filters.creatorId) values.set('creator_id', filters.creatorId);
  dateFilter(values, 'created', filters.created);
  dateFilter(values, 'expires', filters.expires);
  return values;
}

function requestPage(route: string, query: string, signal: AbortSignal, cursor?: string): Promise<Page> {
  const values = new URLSearchParams(query);
  values.set('limit', '10');
  if (cursor) values.set('cursor', cursor);
  return api<Page>(route + '?' + values.toString(), {signal});
}

function DateCell({value}: {value: string}) {
  const {language} = useLanguage();
  const formatter = new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short'});
  return <time dateTime={value}>{formatter.format(Date.parse(value))}</time>;
}

function FilterHeading({title, children}: {title: string; children: ReactNode}) {
  return <th scope="col">
    <span>{title}</span>
    {children}
  </th>;
}

function creatorLabel(creator: Creator) {
  return creator.name === creator.id ? creator.id : `${creator.name} · ${creator.provider} · ${creator.id.slice(0, 8)}`;
}

export function SecretList({audit = false, status, onFilter, onSwitchAccount, version}: {
  audit?: boolean;
  status?: LinkStatus;
  onFilter?: (status?: LinkStatus) => void;
  onSwitchAccount: () => void;
  version: number;
}) {
  const msg = useMessages();
  const states = {active: msg.active, consumed: msg.viewed, expired: msg.expired, revoked: msg.revokedState};
  const [items, setItems] = useState<readonly Metadata[] | null>(null);
  const [cursor, setCursor] = useState<string>();
  const [problem, setProblem] = useState<'denied' | 'unavailable'>();
  const [busy, setBusy] = useState(false);
  const [auditState, setAuditState] = useState<StateFilter>('');
  const [draft, setDraft] = useState<Filters>(noFilters);
  const [filters, setFilters] = useState<Filters>(noFilters);
  const [creators, setCreators] = useState<readonly CreatorCount[]>([]);
  const request = useRef<AbortController>(null);
  const pending = useRef(false);
  const activeStatus = audit ? auditState : status ?? '';
  const route = audit ? '/api/v1/admin/secrets' : '/api/v1/secrets';
  const query = parameters(activeStatus, filters).toString();

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    pending.current = false;
    setBusy(false);
    setItems(null);
    setCursor(undefined);
    setProblem(undefined);
    setCreators([]);
    void requestPage(route, query, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      setItems(result.items);
      setCursor(result.next_cursor);
    }).catch(error => {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? 'denied' : 'unavailable');
    });
    if (audit) {
      void api<CreatorCount[]>(route + '/creators' + (query ? '?' + query : ''), {signal: controller.signal})
        .then(result => {if (!controller.signal.aborted) setCreators(result);})
        .catch(() => undefined);
    }
    return () => controller.abort();
  }, [audit, query, route, version]);

  async function next() {
    const controller = request.current;
    if (!controller || controller.signal.aborted || !cursor || pending.current) return;
    pending.current = true;
    setBusy(true);
    setProblem(undefined);
    try {
      const result = await requestPage(route, query, controller.signal, cursor);
      if (controller.signal.aborted) return;
      setItems(current => [...(current ?? []), ...result.items]);
      setCursor(result.next_cursor);
    } catch (error) {
      if (!controller.signal.aborted) setProblem(code(error) === 403 ? 'denied' : 'unavailable');
    } finally {
      if (!controller.signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFilters({...draft, creator: draft.creatorId ? '' : draft.creator.trim()});
  }

  function setStatus(value: StateFilter) {
    if (audit) setAuditState(value);
    else if (value !== 'unviewed') onFilter?.(value || undefined);
  }

  const titleId = audit ? 'audited-links' : 'own-links';
  return <section className="sigilo-form sigilo-panel sigilo-secret-list" aria-labelledby={titleId}>
    <div className="sigilo-secret-list-title">
      <span className="sigilo-secret-list-icon"><ListIcon aria-hidden="true" /></span>
      <Title id={titleId} headingLevel="h2" size="xl">{msg.linkHistory}</Title>
    </div>
    {problem === 'denied' ? <>
      <Status message={msg.noListAccess} error />
      <Button variant="secondary" className="sigilo-secret-list-action" onClick={onSwitchAccount}>{msg.switchAccount}</Button>
    </> : <>
      {creators.length > 0 && <details className="sigilo-creator-ranking">
        <summary>{msg.creatorRanking}</summary>
        <ol>
          {creators.map(creator => <li key={creator.id}>
            <button type="button" className="sigilo-creator-filter" onClick={() => {
              const selection = {...draft, creator: creatorLabel(creator), creatorId: creator.id};
              setDraft(selection);
              setFilters({...filters, creator: '', creatorId: creator.id});
            }}>{creatorLabel(creator)}</button>
            <strong>{creator.count}</strong>
          </li>)}
        </ol>
      </details>}
      <form className="sigilo-table-form" onSubmit={apply}>
        <div className="sigilo-table-scroll" role="region" aria-labelledby={titleId} tabIndex={0}>
          <table className="sigilo-secret-table">
            <thead><tr>
              {audit && <FilterHeading title={msg.creator}>
                <input id="creator-filter" type="search" aria-label={msg.filterCreator} value={draft.creator}
                  maxLength={160} onChange={event => setDraft({...draft, creator: event.currentTarget.value, creatorId: ''})} />
              </FilterHeading>}
              <FilterHeading title={msg.stateColumn}>
                <select className="sigilo-select" id="secret-filter" aria-label={msg.filterStatus} value={activeStatus}
                  onChange={event => setStatus(event.currentTarget.value as StateFilter)}>
                  <option value="">{msg.all}</option>
                  {audit && <option value="unviewed">{msg.unviewed}</option>}
                  {Object.entries(states).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
                </select>
              </FilterHeading>
              <FilterHeading title={msg.linkCreated}>
                <input type="date" id="created-filter" aria-label={msg.filterCreated} value={draft.created}
                  onChange={event => setDraft({...draft, created: event.currentTarget.value})} />
              </FilterHeading>
              <FilterHeading title={msg.expires}>
                <input type="date" id="expires-filter" aria-label={msg.filterExpires} value={draft.expires}
                  onChange={event => setDraft({...draft, expires: event.currentTarget.value})} />
              </FilterHeading>
            </tr></thead>
            <tbody>{items?.map(item => <tr key={item.id}>
              {audit && <td>{item.creator && <span className="sigilo-link-creator">
                <strong>{item.creator.name}</strong>
                <small>{item.creator.provider} · {item.creator.id.slice(0, 8)}</small>
              </span>}</td>}
              <td><span className={`sigilo-secret-badge ${item.status}`}>{states[item.status]}</span></td>
              <td><DateCell value={item.created_at} /></td>
              <td><DateCell value={item.expires_at} /></td>
            </tr>)}</tbody>
          </table>
        </div>
        <div className="sigilo-actions">
          <Button type="submit" variant="secondary">{msg.applyFilters}</Button>
          {Boolean(query) && <Button type="button" variant="link" onClick={() => {
            setDraft(noFilters);
            setFilters(noFilters);
            setStatus('');
          }}>{msg.clearFilters}</Button>}
        </div>
      </form>
      <Status message={problem ? msg.unavailable : (items === null ? msg.busy : '')} error={Boolean(problem)} />
      {items?.length === 0 && <Content component="p">{query ? msg.noSecretsInFilter : msg.noSecrets}</Content>}
      {cursor && <Button variant="secondary" className="sigilo-secret-list-action" isDisabled={busy} onClick={() => void next()}>
        {busy ? msg.busy : msg.nextPage}
      </Button>}
    </>}
  </section>;
}
