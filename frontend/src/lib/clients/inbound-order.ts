import type { InboundOption } from '@/schemas/client';

// Match subscription links, including negative priorities and ties.
function bySubscription(a: InboundOption, b: InboundOption) {
  return (a.subSortIndex || 1) - (b.subSortIndex || 1) || a.id - b.id;
}

export function subscriptionInbounds(inbounds: InboundOption[]) {
  return [...inbounds].sort(bySubscription);
}

export function subscriptionInboundIds(ids: number[], byId: Record<number, InboundOption>) {
  return [...ids].sort((a, b) => {
    const left = byId[a];
    const right = byId[b];
    if (!left) return right ? 1 : 0;
    if (!right) return -1;
    return bySubscription(left, right);
  });
}
