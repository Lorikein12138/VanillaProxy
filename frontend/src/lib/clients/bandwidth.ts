import type { ClientBandwidth, ClientBandwidthPolicy } from '@/api/queries/clientBandwidth';
import type { InboundOption } from '@/schemas/client';

export function bandwidthTotalMode(
  policy: ClientBandwidthPolicy,
): NonNullable<ClientBandwidthPolicy['totalMode']> {
  return policy.totalMode ?? (policy.totalBitsPerSecond > 0 ? 'limited' : 'unlimited');
}

export const defaultBandwidth: ClientBandwidthPolicy = {
  totalBitsPerSecond: 0,
  nodeBitsPerSecond: {},
};

export function getBandwidthNodeKeys(
  inbounds: InboundOption[],
  inboundIds: number[],
  proxyNodeKeys: string[] = [],
) {
  const inboundSet = new Set(inboundIds);
  const selectedKeys = new Set<string>();
  for (const inbound of inbounds) {
    if (inboundSet.has(inbound.id) && inbound.bandwidthNodeKey) {
      selectedKeys.add(inbound.bandwidthNodeKey);
    }
  }
  const accountOnlyKeys = new Set(proxyNodeKeys.filter((key) => !selectedKeys.has(key)));
  const nodeKeys = new Set<string>();
  // Inbound options follow subscription order. Rank each physical node by its
  // first selected inbound, or by its first known inbound for proxy-only nodes.
  for (const inbound of inbounds) {
    const key = inbound.bandwidthNodeKey;
    if (key && (inboundSet.has(inbound.id) || accountOnlyKeys.has(key))) {
      nodeKeys.add(key);
    }
  }
  for (const key of proxyNodeKeys) nodeKeys.add(key);
  return nodeKeys;
}

function sameInboundSelection(left: number[], right: number[]) {
  const leftIds = new Set(left);
  const rightIds = new Set(right);
  return leftIds.size === rightIds.size && [...leftIds].every((id) => rightIds.has(id));
}

export function retainedBandwidthNodeKeys(
  policy: ClientBandwidth | undefined,
  inboundIds: number[],
  originalInboundIds?: number[],
) {
  if (originalInboundIds && sameInboundSelection(inboundIds, originalInboundIds)) {
    // The account's committed keys are authoritative even if the options
    // request failed. A total-only edit must preserve existing node caps.
    return policy?.accountNodeKeys ?? policy?.proxyNodeKeys;
  }
  return policy?.proxyNodeKeys ?? policy?.accountNodeKeys;
}

function sameBandwidthPolicy(
  left: ClientBandwidthPolicy,
  right: ClientBandwidthPolicy,
  nodeKeys: Set<string>,
) {
  return (
    bandwidthTotalMode(left) === bandwidthTotalMode(right) &&
    left.totalBitsPerSecond === right.totalBitsPerSecond &&
    [...nodeKeys].every((key) => left.nodeBitsPerSecond[key] === right.nodeBitsPerSecond[key])
  );
}

export function prepareBandwidthPolicy(
  draft: ClientBandwidthPolicy | null,
  baseline: ClientBandwidth | undefined,
  inbounds: InboundOption[],
  selectedIds: number[],
  originalIds?: number[],
): { policy?: ClientBandwidthPolicy; error?: 'loadError' | 'positiveTotal' | 'nodeExceedsTotal' } {
  if (!draft || (originalIds && !baseline)) return {};
  if (originalIds && !sameInboundSelection(selectedIds, originalIds)) {
    const mappedIds = new Set(
      inbounds.filter((inbound) => inbound.bandwidthNodeKey).map((inbound) => inbound.id),
    );
    if ([...selectedIds, ...originalIds].some((id) => !mappedIds.has(id))) {
      return { error: 'loadError' };
    }
  }
  const nodeKeys = getBandwidthNodeKeys(
    inbounds,
    selectedIds,
    retainedBandwidthNodeKeys(baseline, selectedIds, originalIds),
  );
  if (originalIds && baseline && sameBandwidthPolicy(draft, baseline, nodeKeys)) return {};
  const { totalBitsPerSecond } = draft;
  const totalMode = bandwidthTotalMode(draft);
  const nodeBitsPerSecond = Object.fromEntries(
    Object.entries(draft.nodeBitsPerSecond).filter(([key]) => nodeKeys.has(key)),
  );
  if (totalMode === 'limited' && totalBitsPerSecond <= 0) {
    return { error: 'positiveTotal' };
  }
  if (
    totalBitsPerSecond > 0 &&
    Object.values(nodeBitsPerSecond).some((rate) => rate > totalBitsPerSecond)
  ) {
    return { error: 'nodeExceedsTotal' };
  }

  return { policy: { totalBitsPerSecond, nodeBitsPerSecond, totalMode } };
}
