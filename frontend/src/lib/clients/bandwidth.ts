import type { TFunction } from 'i18next';

import type { ClientBandwidth, ClientBandwidthPolicy } from '@/api/queries/clientBandwidth';
import type { NodeRecord } from '@/api/queries/useNodesQuery';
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

// /nodes/list and /nodes/overview share the same tree. Match NodeList's
// direct-parent grouping before selecting the nodes attached to this client.
export function bandwidthNodeFields(nodes: NodeRecord[], t: TFunction) {
  const direct = new Map<string, number>();
  nodes.forEach((node, index) => {
    if (!node.transitive && node.guid && !direct.has(node.guid)) direct.set(node.guid, index);
  });
  const matched = new Map<string, { node: NodeRecord; rank: number; child: number }>();
  nodes.forEach((node, index) => {
    const rank = node.transitive ? (direct.get(node.parentGuid ?? '') ?? nodes.length) : index;
    const entry = { node, rank, child: node.transitive ? index + 1 : 0 };
    if (node.guid && !matched.has(`guid:${node.guid}`)) matched.set(`guid:${node.guid}`, entry);
    if (!node.transitive) matched.set(`node:${node.id}`, entry);
  });
  const nodeField = (key: string) => {
    const via = /^via:(\d+):(\d+)$/.exec(key);
    const match = matched.get(via ? `node:${via[1]}` : key);
    const node = match?.node;
    const nodeLabel =
      key === 'local' ? t('pages.clients.bandwidth.local') : node?.name || node?.address;
    const label = via
      ? t('pages.clients.bandwidth.nodeVia', { id: via[2], name: nodeLabel || via[1] })
      : nodeLabel || key;
    return {
      key,
      label,
      address: node?.address,
      rank: match?.rank ?? nodes.length + 1,
      child: via && match ? nodes.length + 1 : (match?.child ?? 0),
    };
  };
  return (keys: string[]) =>
    keys.map(nodeField).sort((a, b) => a.rank - b.rank || a.child - b.child);
}

export function unmanagedBandwidthNodes(
  baseline: ClientBandwidth | undefined,
  draft: ClientBandwidthPolicy | null,
  inbounds: InboundOption[],
  selectedIds: number[],
  originalIds: number[],
) {
  if (!baseline?.managedNodeKeys) return [];
  const managed = new Set(baseline.managedNodeKeys);
  const original = new Set(originalIds);
  const added = getBandwidthNodeKeys(
    inbounds,
    selectedIds.filter((id) => !original.has(id)),
  );
  const keys = getBandwidthNodeKeys(
    inbounds,
    selectedIds,
    retainedBandwidthNodeKeys(baseline, selectedIds, originalIds),
  );
  return [...keys].filter((key) => {
    if (managed.has(key)) return false;
    if (added.has(key)) return true;
    if (!draft) return false;
    const rate = draft.nodeBitsPerSecond[key] ?? 0;
    return (
      (draft.totalBitsPerSecond > 0 && draft.totalBitsPerSecond !== baseline.totalBitsPerSecond) ||
      (rate > 0 && rate !== baseline.nodeBitsPerSecond[key])
    );
  });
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
