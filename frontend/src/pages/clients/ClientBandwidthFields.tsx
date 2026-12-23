import { Alert, Button, Form, InputNumber, Radio, Space, Spin, Typography } from 'antd';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import {
  bandwidthTotalMode,
  type ClientBandwidth,
  type ClientBandwidthPolicy,
} from '@/api/queries/clientBandwidth';
import { useNodesQuery } from '@/api/queries/useNodesQuery';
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

interface RateFieldProps {
  id: string;
  label: string;
  hint?: string;
  placeholder?: string;
  value: number | undefined;
  disabled: boolean;
  onChange: (value: number | undefined) => void;
}

function RateField({ id, label, hint, placeholder, value, disabled, onChange }: RateFieldProps) {
  return (
    <Form.Item htmlFor={id} label={label} extra={hint}>
      <InputNumber<string>
        id={id}
        stringMode
        min="0"
        max={formatMbps(Number.MAX_SAFE_INTEGER)}
        precision={6}
        value={value === undefined ? null : formatMbps(value)}
        placeholder={placeholder}
        suffix="Mbps"
        disabled={disabled}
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
    </Form.Item>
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
  const { nodes } = useNodesQuery();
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

  const nodeField = (key: string) => {
    const via = /^via:(\d+):(\d+)$/.exec(key);
    const node = nodes.find((node) =>
      via ? String(node.id) === via[1] : `guid:${node.guid}` === key || `node:${node.id}` === key,
    );
    const nodeLabel =
      key === 'local' ? t('pages.clients.bandwidth.local') : node?.name || node?.address;
    const label = via
      ? t('pages.clients.bandwidth.nodeVia', { id: via[2], name: nodeLabel || via[1] })
      : nodeLabel || key;
    return { key, label, address: node?.address };
  };
  const nodeFields = [...nodeKeys].map(nodeField);
  const mode = bandwidthTotalMode(policy);
  const pending = policy.pending;

  return (
    <Space orientation="vertical" size="middle" style={{ display: 'flex' }}>
      {!policy.available && !pending && (
        <Alert showIcon type="warning" title={t('pages.clients.bandwidth.unavailable')} />
      )}
      {pending && (
        <Alert
          showIcon
          type="info"
          title={t('pages.clients.bandwidth.pending')}
          action={<Button onClick={onRetry}>{t('refresh')}</Button>}
        />
      )}
      <Form.Item
        label={t('pages.clients.bandwidth.totalMode')}
        extra={t('pages.clients.bandwidth.totalHint')}
      >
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
      </Form.Item>
      {mode === 'limited' && (
        <RateField
          id={`${id}-total`}
          label={t('pages.clients.bandwidth.total')}
          placeholder=""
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
      <section>
        <Typography.Title level={5}>{t('pages.clients.bandwidth.nodes')}</Typography.Title>
        {nodeKeys.size === 0 ? (
          <Typography.Text type="secondary">{t('pages.clients.bandwidth.noNodes')}</Typography.Text>
        ) : (
          <>
            <Typography.Paragraph type="secondary">
              {t('pages.clients.bandwidth.nodeHint')}
            </Typography.Paragraph>
            {nodeFields.map(({ key, label, address }) => (
              <RateField
                key={key}
                id={`${id}-${key}`}
                label={label}
                hint={
                  nodeFields.some((other) => other.key !== key && other.label === label)
                    ? address || key
                    : undefined
                }
                value={policy.nodeBitsPerSecond[key]}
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
