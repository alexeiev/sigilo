import {Button, Content, Title} from '@patternfly/react-core';
import {BanIcon, ClockIcon, EyeIcon, LinkIcon} from '@patternfly/react-icons';
import {useEffect, useState} from 'react';
import {api, code} from './api';
import {Status, useMessages} from './shell';
import {useLanguage} from './language';
import './dashboard.css';

export type LinkStatus = 'active' | 'consumed' | 'expired' | 'revoked';
type Summary = Readonly<{created: number} & Record<LinkStatus, number>>;
type Segment = 'viewed' | 'pendingViews' | 'unavailableViews';
const segments: readonly Segment[] = ['viewed', 'pendingViews', 'unavailableViews'];
const colors: Record<Segment, string> = {
  viewed: 'var(--sigilo-chart-viewed)',
  pendingViews: 'var(--sigilo-chart-pending)',
  unavailableViews: 'var(--sigilo-chart-unavailable)',
};

type Metric = {key: string; label: string; value: number; Icon: typeof LinkIcon};

export function MetricCards({metrics}: {metrics: readonly Metric[]}) {
  const {language} = useLanguage();
  const format = new Intl.NumberFormat(language);
  return <dl className="sigilo-metrics">
    {metrics.map(({key, label, value, Icon}) => (
      <div key={key} className={`sigilo-panel sigilo-metric ${key}`}>
        <dt><span className="sigilo-metric-icon"><Icon aria-hidden="true" /></span>{label}</dt>
        <dd>{format.format(value)}</dd>
      </div>
    ))}
  </dl>;
}

export function Dashboard({onFilter}: {onFilter: (status?: LinkStatus) => void}) {
  const msg = useMessages();
  const {language} = useLanguage();
  const [summary, setSummary] = useState<Summary>();
  const [message, setMessage] = useState<'noDashboardAccess' | 'unavailable'>();
  const [selected, setSelected] = useState<Segment>();
  const [preview, setPreview] = useState<Segment>();
  const focused = preview ?? selected;

  useEffect(() => {
    const controller = new AbortController();
    void api<Summary>('/api/v1/secrets/summary', {signal: controller.signal}).then(setSummary).catch(error => {
      if (!controller.signal.aborted) {
        setMessage(code(error) === 403 ? 'noDashboardAccess' : 'unavailable');
      }
    });
    return () => controller.abort();
  }, []);

  if (!summary) return <Status message={msg[message ?? 'busy']} error={message === 'unavailable'} />;

  const values = {viewed: summary.consumed, pendingViews: summary.active, unavailableViews: summary.expired + summary.revoked};
  const format = new Intl.NumberFormat(language);
  const percent = new Intl.NumberFormat(language, {style: 'percent', maximumFractionDigits: 1});
  const share = (value: number) => summary.created === 0 ? 0 : value / summary.created;
  const show = focused ? values[focused] : summary.created;

  const metrics = [
    {key: 'total', label: msg.createdCount, value: summary.created, Icon: LinkIcon},
    {key: 'viewed', label: msg.viewed, value: summary.consumed, Icon: EyeIcon},
    {key: 'pendingViews', label: msg.pendingViews, value: summary.active, Icon: ClockIcon},
    {key: 'unavailableViews', label: msg.unavailableViews, value: values.unavailableViews, Icon: BanIcon},
  ];

  return <div className="sigilo-overview">
    <MetricCards metrics={metrics} />
    <section className="sigilo-panel sigilo-chart-panel" aria-labelledby="link-state">
      <Title headingLevel="h2" size="xl" id="link-state">{msg.linkStatus}</Title>
      <div className="sigilo-chart-layout">
        <div className="sigilo-chart">
          <svg viewBox="0 0 120 120" aria-hidden="true">
            <circle cx="60" cy="60" r="44" fill="none" stroke="var(--sigilo-border)" strokeWidth="14" />
            {segments.map((segment, index) => {
              const length = 100 * share(values[segment]);
              if (length === 0) return null;
              const offset = segments.slice(0, index).reduce((sum, item) => sum + 100 * share(values[item]), 0);
              return <circle key={segment} cx="60" cy="60" r="44" pathLength="100" fill="none"
                stroke={colors[segment]} strokeWidth="14" strokeDasharray={`${length} ${100 - length}`}
                strokeDashoffset={-offset} transform="rotate(-90 60 60)"
                opacity={focused && focused !== segment ? '.35' : '1'}
                onPointerEnter={() => setPreview(segment)} onPointerLeave={() => setPreview(undefined)}
                onClick={() => setSelected(value => value === segment ? undefined : segment)} />;
            })}
          </svg>
          <div className="sigilo-chart-center">
            <strong>{format.format(show)}</strong>
            <span>{focused ? msg[focused] : msg.createdCount}</span>
          </div>
        </div>
        <div className="sigilo-legend">
          {segments.map(segment => (
            <button type="button" className={`sigilo-legend-row ${segment}`} key={segment}
              aria-pressed={selected === segment} onPointerEnter={() => setPreview(segment)}
              onPointerLeave={() => setPreview(undefined)} onFocus={() => setPreview(segment)}
              onBlur={() => setPreview(undefined)}
              onClick={() => setSelected(value => value === segment ? undefined : segment)}>
              <span className="sigilo-swatch" aria-hidden="true" />
              <span>{msg[segment]}</span>
              <strong>{format.format(values[segment])}</strong>
              <span>{percent.format(share(values[segment]))}</span>
            </button>
          ))}
          {summary.created === 0 && <Content component="p">{msg.noSecrets}</Content>}
          {selected === 'unavailableViews' ? <div className="sigilo-actions">
            <Button variant="link" onClick={() => onFilter('expired')}>{msg.expiredCount}</Button>
            <Button variant="link" onClick={() => onFilter('revoked')}>{msg.revokedCount}</Button>
          </div> : <Button variant="link" onClick={() => onFilter(selected === 'viewed' ? 'consumed' : selected === 'pendingViews' ? 'active' : undefined)}>
            {msg.showLinks}
          </Button>}
        </div>
      </div>
    </section>
  </div>;
}
