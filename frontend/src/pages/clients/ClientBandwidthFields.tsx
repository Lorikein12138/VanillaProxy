import { SearchOutlined } from '@ant-design/icons';
import { Alert, Button, Checkbox, Input, InputNumber, Radio, Space, Spin, Typography } from 'antd';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import {
  bandwidthTotalMode,
  type ClientBandwidth,
  type ClientBandwidthPolicy,
} from '@/api/queries/clientBandwidth';
import { useNodesQuery, type NodeRecord } from '@/api/queries/useNodesQuery';
import type { InboundOption } from '@/schemas/client';

function formatMbps(bitsPerSecond: number) {
  const digits = String(bitsPerSecond).padStart(7, '0');
  const fraction = digits.slice(-6).replace(/0+$/, '');
  return fraction ? `${digits.slice(0, -6)}.${fraction}` : digits.slice(0, -6);
}

function parseMbps(megabitsPerSecond: string) {
  if (!/^\d+(\.\d{0,6})?$/.test(megabitsPerSecond)) return undefined;
  const [whole, fraction = ''] = megabitsPerSecond.split('.');
  const bitsPerSecond = Number(`${whole}${fraction.padEnd(6, '0')}`);
  return Number.isSafeInteger(bitsPerSecond) ? bitsPerSecond : undefined;
}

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

export function sameInboundSelection(left: number[], right: number[]) {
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
function indexBandwidthNodes(nodes: NodeRecord[]) {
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
  return matched;
}

interface RateFieldProps {
  id: string;
  label: string;
  hint?: string;
  value: number | undefined;
  disabled: boolean;
  onEditing?: (active: boolean) => void;
  onChange: (value: number | undefined) => void;
}

function RateField({ id, label, hint, value, disabled, onEditing, onChange }: RateFieldProps) {
  return (
    <div className="bandwidth-rate">
      <div>
        <label htmlFor={id}>{label}</label>
        {hint && (
          <Typography.Text id={`${id}-hint`} type="secondary">
            {hint}
          </Typography.Text>
        )}
      </div>
      <InputNumber<string>
        id={id}
        aria-describedby={hint ? `${id}-hint` : undefined}
        stringMode
        min="0"
        max={formatMbps(Number.MAX_SAFE_INTEGER)}
        precision={6}
        value={value === undefined ? null : formatMbps(value)}
        suffix="Mbps"
        disabled={disabled}
        onFocus={() => onEditing?.(true)}
        onBlur={() => onEditing?.(false)}
        style={{ width: '100%' }}
        onChange={(next) => {
          if (next === null) {
            onChange(undefined);
          } else {
            const rate = parseMbps(next);
            if (rate !== undefined) onChange(rate);
          }
        }}
      />
    </div>
  );
}

interface Props {
  policy: ClientBandwidth | undefined;
  inbounds: InboundOption[];
  inboundIds: number[];
  originalInboundIds?: number[];
  loading: boolean;
  disabled: boolean;
  onRetry: () => void;
  onChange: (draft: ClientBandwidthPolicy) => void;
}

export default function ClientBandwidthFields({
  policy,
  inbounds,
  inboundIds,
  originalInboundIds,
  loading,
  disabled,
  onRetry,
  onChange,
}: Props) {
  const { t } = useTranslation();
  const id = useId();
  const { nodes, loading: loadingNodes, fetched: fetchedNodes } = useNodesQuery();
  const [search, setSearch] = useState('');
  const [onlyCapped, setOnlyCapped] = useState(false);
  const [editing, setEditing] = useState<string>();
  const nodeKeys = getBandwidthNodeKeys(
    inbounds,
    inboundIds,
    retainedBandwidthNodeKeys(policy, inboundIds, originalInboundIds),
  );

  if (!policy) {
    return loading ? (
      <Spin />
    ) : (
      <Alert
        showIcon
        type="error"
        title={t('pages.clients.bandwidth.loadError')}
        action={<Button onClick={onRetry}>{t('refresh')}</Button>}
      />
    );
  }

  if (loadingNodes && !fetchedNodes && [...nodeKeys].some((key) => key !== 'local')) {
    return <Spin />;
  }
  const index = indexBandwidthNodes(nodes);
  const nodeField = (key: string) => {
    const via = /^via:(\d+):(\d+)$/.exec(key);
    const match = index.get(via ? `node:${via[1]}` : key);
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
  const orderedFields = (keys: string[]) =>
    keys.map(nodeField).sort((a, b) => a.rank - b.rank || a.child - b.child);
  const nodeFields = orderedFields([...nodeKeys]);
  const labels = new Set<string>();
  const duplicates = new Set<string>();
  for (const { label } of nodeFields) {
    if (labels.has(label)) duplicates.add(label);
    labels.add(label);
  }
  const word = search.trim().toLocaleLowerCase();
  const showFilters = nodeFields.length >= 5 || !!search || onlyCapped;
  const visible = nodeFields.filter(
    ({ key, label, address }) =>
      (!onlyCapped || editing === key || policy.nodeBitsPerSecond[key] > 0) &&
      (!word || [label, address].some((value) => value?.toLocaleLowerCase().includes(word))),
  );
  const mode = bandwidthTotalMode(policy);
  const pending = policy.pending;
  const uncovered = orderedFields(policy.unavailableNodeKeys ?? []).map(({ key, label, address }) =>
    nodeFields.some((other) => other.key !== key && other.label === label)
      ? `${label} (${address || key})`
      : label,
  );
  const warning = uncovered?.length
    ? t('pages.clients.bandwidth.unavailableNodes', { nodes: uncovered.join(', ') })
    : !policy.available && !pending && t('pages.clients.bandwidth.unavailable');
  const confirmation = pending && t('pages.clients.bandwidth.pending');

  return (
    <Space orientation="vertical" size="middle" style={{ display: 'flex' }}>
      {(warning || confirmation) && (
        <Alert
          showIcon
          type={warning ? 'warning' : 'info'}
          title={warning || confirmation}
          description={warning && confirmation}
          action={
            <Button loading={loading} disabled={disabled} onClick={onRetry}>
              {t('refresh')}
            </Button>
          }
        />
      )}
      <section className="bandwidth-total">
        <div className="bandwidth-toolbar">
          <Typography.Text strong>{t('pages.clients.bandwidth.totalMode')}</Typography.Text>
          <Radio.Group
            aria-label={t('pages.clients.bandwidth.totalMode')}
            disabled={disabled}
            value={mode}
            options={[
              { value: 'unlimited', label: t('pages.clients.bandwidth.unlimited') },
              { value: 'limited', label: t('pages.clients.bandwidth.limited') },
            ]}
            onChange={({ target: { value } }) =>
              onChange({
                totalMode: value,
                totalBitsPerSecond: value === 'limited' ? policy.totalBitsPerSecond : 0,
                nodeBitsPerSecond: policy.nodeBitsPerSecond,
              })
            }
          />
        </div>
        {mode === 'limited' && (
          <RateField
            id={`${id}-total`}
            label={t('pages.clients.bandwidth.total')}
            value={policy.totalBitsPerSecond || undefined}
            disabled={disabled}
            onChange={(value) =>
              onChange({
                totalMode: 'limited',
                totalBitsPerSecond: value ?? 0,
                nodeBitsPerSecond: policy.nodeBitsPerSecond,
              })
            }
          />
        )}
        <Typography.Text type="secondary">{t('pages.clients.bandwidth.totalHint')}</Typography.Text>
      </section>
      <section className="bandwidth-nodes">
        <Typography.Text strong>{t('pages.clients.bandwidth.nodes')}</Typography.Text>
        {nodeKeys.size === 0 ? (
          <Typography.Text type="secondary">{t('pages.clients.bandwidth.noNodes')}</Typography.Text>
        ) : (
          <>
            <Typography.Text type="secondary">
              {t('pages.clients.bandwidth.nodeHint')}
            </Typography.Text>
            {showFilters && (
              <div className="bandwidth-toolbar">
                <Input
                  prefix={<SearchOutlined aria-hidden />}
                  aria-label={t('pages.clients.bandwidth.search')}
                  placeholder={t('pages.clients.bandwidth.search')}
                  allowClear
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  onPressEnter={(event) => event.preventDefault()}
                />
                <Checkbox
                  checked={onlyCapped}
                  onChange={(event) => setOnlyCapped(event.target.checked)}
                >
                  {t('pages.clients.bandwidth.onlyCapped')}
                </Checkbox>
              </div>
            )}
            {visible.length === 0 && (
              <Typography.Text type="secondary">
                {t('pages.clients.bandwidth.noMatch')}
              </Typography.Text>
            )}
            {visible.map(({ key, label, address }) => (
              <RateField
                key={key}
                id={`${id}-${key}`}
                label={label}
                hint={duplicates.has(label) ? address || key : undefined}
                value={policy.nodeBitsPerSecond[key]}
                onEditing={(active) => setEditing(active ? key : undefined)}
                disabled={disabled}
                onChange={(value) => {
                  const nodeBitsPerSecond = { ...policy.nodeBitsPerSecond };
                  if (value === undefined) delete nodeBitsPerSecond[key];
                  else nodeBitsPerSecond[key] = value;
                  onChange({
                    totalMode: mode,
                    totalBitsPerSecond: policy.totalBitsPerSecond,
                    nodeBitsPerSecond,
                  });
                }}
              />
            ))}
          </>
        )}
      </section>
    </Space>
  );
}
