import { z } from 'zod';

import { HttpUtil } from '@/utils';

const bitsPerSecond = z.number().int().nonnegative();
const totalMode = z.enum(['inherit', 'limited', 'unlimited']);
const clientBandwidthPolicySchema = z.object({
  totalMode: totalMode.optional(),
  totalBitsPerSecond: bitsPerSecond,
  nodeBitsPerSecond: z.record(z.string(), bitsPerSecond),
});
const clientBandwidthSchema = clientBandwidthPolicySchema.extend({
  available: z.boolean(),
  accountNodeKeys: z.array(z.string()).optional(),
  inheritedTotalBitsPerSecond: z.number().nonnegative().optional(),
  legacyCapNodes: z.array(z.string()).optional(),
  pending: z.boolean().optional(),
});

export type ClientBandwidth = z.infer<typeof clientBandwidthSchema>;
export type ClientBandwidthPolicy = z.infer<typeof clientBandwidthPolicySchema>;

export function bandwidthTotalMode(policy: ClientBandwidthPolicy): z.infer<typeof totalMode> {
  return policy.totalMode ?? (policy.totalBitsPerSecond > 0 ? 'limited' : 'inherit');
}

function bandwidthPath(email: string) {
  return `/panel/api/clients/${encodeURIComponent(email)}/bandwidth`;
}

export async function fetchClientBandwidth(email: string, signal: AbortSignal) {
  const msg = await HttpUtil.get(bandwidthPath(email), undefined, { signal, silent: true });
  if (!msg.success) throw new Error(msg.msg);
  return clientBandwidthSchema.parse(msg.obj);
}

export function saveClientBandwidth(email: string, policy: ClientBandwidthPolicy) {
  return HttpUtil.post(bandwidthPath(email), policy, {
    headers: { 'Content-Type': 'application/json' },
    silent: true,
  });
}
