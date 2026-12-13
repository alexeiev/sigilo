import {useEffect, useRef, useState} from 'react';
import {api, code} from './api';

type Consumption = Readonly<{id: string; consumed_at: string}>;

export function useConsumptionNotices(principalId?: string) {
  const [consumptions, setConsumptions] = useState<readonly Consumption[]>([]);
  const dismissed = useRef(new Set<string>());

  useEffect(() => {
    if (!principalId) return;
    const controller = new AbortController();
    let pending = false;
    let stopped = false;

    async function refresh() {
      if (pending || stopped || document.hidden) return;
      pending = true;
      try {
        const items = await api<Consumption[]>('/api/v1/secrets/consumptions', {signal: controller.signal});
        if (!controller.signal.aborted) {
          const recent = new Set(items.map(item => item.id));
          dismissed.current = new Set([...dismissed.current].filter(id => recent.has(id)));
          setConsumptions(items.filter(item => !dismissed.current.has(item.id)));
        }
      } catch (error) {
        if (!controller.signal.aborted && [401, 403].includes(code(error))) {
          stopped = true;
          setConsumptions([]);
        }
      } finally {
        pending = false;
      }
    }

    const timer = window.setInterval(() => void refresh(), 15000);
    const onVisible = () => {void refresh();};
    document.addEventListener('visibilitychange', onVisible);
    onVisible();
    return () => {
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [principalId]);

  function clear() {
    for (const item of consumptions) dismissed.current.add(item.id);
    setConsumptions([]);
  }

  return {consumptions, clear};
}
