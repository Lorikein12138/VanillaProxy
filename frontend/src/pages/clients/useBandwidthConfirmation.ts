import { QueryObserver, useQueryClient } from '@tanstack/react-query';
import type { MessageInstance } from 'antd/es/message/interface';
import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';

import { clientBandwidthQuery, type ClientBandwidth } from '@/api/queries/clientBandwidth';
import type { NodeRecord } from '@/api/queries/useNodesQuery';
import { bandwidthNodeFields } from '@/lib/clients/bandwidth';

// Keep tracking a save when the dialog closes or a different client is opened.
export function useBandwidthConfirmation(messageApi: MessageInstance, nodes: NodeRecord[]) {
  const { t } = useTranslation();
  const cache = useQueryClient();
  const active = useRef(new Map<string, () => void>());
  useEffect(() => {
    const observers = active.current;
    return () => {
      observers.forEach((stop) => stop());
      observers.clear();
    };
  }, []);

  return (email: string, saved?: ClientBandwidth) => {
    const key = `bandwidth:${email}`;
    const options = clientBandwidthQuery(email);
    active.current.get(email)?.();
    active.current.delete(email);
    // A pre-save read must never confirm the new attachments or rates.
    void cache.cancelQueries({ queryKey: options.queryKey });
    if (saved) cache.setQueryData(options.queryKey, saved);

    function report(policy?: ClientBandwidth) {
      const uncovered = policy?.unavailableNodeKeys;
      const pending = policy?.pending && t('pages.clients.bandwidth.pending');
      const warning = uncovered?.length
        ? t('pages.clients.bandwidth.unavailableNodes', {
            nodes: bandwidthNodeFields(
              nodes,
              t,
            )(uncovered)
              .map(({ label }) => label)
              .join(', '),
          })
        : !pending && !policy?.available && t('pages.clients.bandwidth.unavailable');
      const status = policy
        ? [warning, pending].filter(Boolean).join(' ') || t('pages.nodes.routing.state.synced')
        : t('pages.clients.bandwidth.loadError');
      messageApi.open({
        key,
        type: warning || !policy ? 'warning' : pending ? 'info' : 'success',
        content: `${email} · ${t('pages.clients.bandwidth.tab')} · ${status}`,
      });
    }

    if (saved) {
      report(saved);
      if (!saved.pending) return;
    }
    let reads = 0;
    const observer = new QueryObserver(cache, {
      ...options,
      refetchOnMount: !saved,
      refetchInterval: () => (reads < 5 ? 1000 : 5000),
      retry: 1,
    });
    const stop = observer.subscribe((result) => {
      if (result.fetchStatus !== 'idle' || !result.isFetchedAfterMount) return;
      const policy = result.isSuccess ? result.data : undefined;
      reads++;
      const done = !policy?.pending || reads >= 10;
      if (done || (!saved && reads === 1)) report(policy);
      if (done) {
        active.current.get(email)?.();
        active.current.delete(email);
      }
    });
    active.current.set(email, stop);
  };
}
