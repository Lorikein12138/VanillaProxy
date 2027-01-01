import { queryOptions, useQuery } from '@tanstack/react-query';
import { z } from 'zod';

import { keys } from '@/api/queryKeys';
import { HttpUtil } from '@/utils';

const bitsPerSecond = z.number().int().nonnegative();
const totalMode = z.enum(['limited', 'unlimited']);
const clientBandwidthPolicySchema = z.object({
  totalMode: totalMode.optional(),
  totalBitsPerSecond: bitsPerSecond,
  nodeBitsPerSecond: z.record(z.string(), bitsPerSecond),
});
const clientBandwidthSchema = clientBandwidthPolicySchema.extend({
  available: z.boolean(),
  accountNodeKeys: z.array(z.string()).optional(),
  proxyNodeKeys: z.array(z.string()).optional(),
  managedNodeKeys: z.array(z.string()).optional(),
  unavailableNodeKeys: z.array(z.string()).optional(),
  pending: z.boolean().optional(),
});

export type ClientBandwidth = z.infer<typeof clientBandwidthSchema>;
export type ClientBandwidthPolicy = z.infer<typeof clientBandwidthPolicySchema>;

function bandwidthPath(email: string) {
  return `/panel/api/clients/${encodeURIComponent(email)}/bandwidth`;
}

async function fetchClientBandwidth(email: string, signal: AbortSignal) {
  const msg = await HttpUtil.get(bandwidthPath(email), undefined, { signal, silent: true });
  if (!msg.success) throw new Error(msg.msg);
  return clientBandwidthSchema.parse(msg.obj);
}

export async function saveClientBandwidth(email: string, policy: ClientBandwidthPolicy) {
  const msg = await HttpUtil.post(bandwidthPath(email), policy, {
    headers: { 'Content-Type': 'application/json' },
    silent: true,
  });
  // Older panels may acknowledge a write without returning a policy.
  const saved = msg.success ? clientBandwidthSchema.safeParse(msg.obj).data : undefined;
  return { success: msg.success, msg: msg.msg, saved };
}

export function clientBandwidthQuery(email: string) {
  return queryOptions({
    queryKey: keys.clients.bandwidth(email),
    queryFn: ({ signal }) => fetchClientBandwidth(email, signal),
    refetchInterval: ({ state }) => {
      if (!state.data?.pending) return false;
      return state.status === 'error' || state.dataUpdateCount > 5 ? 5000 : 1000;
    },
    staleTime: 0,
    retry: false,
  });
}

export function useClientBandwidthQuery(email: string, enabled: boolean) {
  return useQuery({ ...clientBandwidthQuery(email), enabled: enabled && !!email });
}
