import {Content, Title} from '@patternfly/react-core';
import {BanIcon, ClockIcon, EyeIcon, LinkIcon} from '@patternfly/react-icons';
import {useEffect, useState} from 'react';
import {api, code} from './api';
import {Status, useMessages} from './shell';
import {useLanguage} from './language';
import {MetricCards} from './dashboard';

type Statistics = Readonly<{
  from: string;
  to: string;
  created: number;
  consume_authorized: number;
  revoked: number;
  expired: number;
}>;

export function StatisticsPanel() {
  const msg = useMessages();
  const {language} = useLanguage();
  const [statistics, setStatistics] = useState<Statistics | null>(null);
  const [state, setState] = useState<'loading' | 'ready' | 'hidden' | 'error'>('loading');

  useEffect(() => {
    const controller = new AbortController();
    void api<Statistics>('/api/v1/admin/statistics', {signal: controller.signal}).then(result => {
      setStatistics(result);
      setState('ready');
    }).catch(error => {
      if (!controller.signal.aborted) {
        setState([401, 403, 404].includes(code(error)) ? 'hidden' : 'error');
      }
    });
    return () => controller.abort();
  }, []);

  const dates = new Intl.DateTimeFormat(language, {dateStyle: 'medium', timeStyle: 'short'});
  return <section className="sigilo-overview" aria-labelledby="statistics-title">
    <div className="sigilo-panel">
      <Title id="statistics-title" headingLevel="h2" size="xl">{msg.statisticsPeriod}</Title>
      {state === 'loading' && <Status message={msg.busy} />}
      {state === 'hidden' && <Status message={msg.noDashboardAccess} />}
      {state === 'error' && <Status message={msg.unavailable} error />}
      {statistics && <Content component="p" className="sigilo-statistics-period">
        <time dateTime={statistics.from}>{dates.format(Date.parse(statistics.from))}</time>
        {' – '}
        <time dateTime={statistics.to}>{dates.format(Date.parse(statistics.to))}</time>
      </Content>}
    </div>
    {statistics && <MetricCards metrics={[
      {key: 'total', label: msg.createdCount, value: statistics.created, Icon: LinkIcon},
      {key: 'viewed', label: msg.consumeCount, value: statistics.consume_authorized, Icon: EyeIcon},
      {key: 'pendingViews', label: msg.expiredCount, value: statistics.expired, Icon: ClockIcon},
      {key: 'unavailableViews', label: msg.revokedCount, value: statistics.revoked, Icon: BanIcon},
    ]} />}
  </section>;
}
