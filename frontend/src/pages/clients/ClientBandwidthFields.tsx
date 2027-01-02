import { SearchOutlined } from '@ant-design/icons';
import { Alert, Button, Checkbox, Input, InputNumber, Radio, Space, Spin, Typography } from 'antd';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';

import type { ClientBandwidth, ClientBandwidthPolicy } from '@/api/queries/clientBandwidth';
import { useNodesQuery } from '@/api/queries/useNodesQuery';
import {
  bandwidthNodeFields,
  bandwidthTotalMode,
  getBandwidthNodeKeys,
  retainedBandwidthNodeKeys,
} from '@/lib/clients/bandwidth';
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
  blockedNodeKeys?: string[];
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
  blockedNodeKeys = [],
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
  const fieldsForKeys = bandwidthNodeFields(nodes, t);
  const nodeFields = fieldsForKeys([...nodeKeys]);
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
  const blocked = blockedNodeKeys.length > 0;
  const uncovered = fieldsForKeys(
    blocked ? blockedNodeKeys : (policy.unavailableNodeKeys ?? []),
  ).map(({ key, label, address }) =>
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
          type={blocked ? 'error' : warning ? 'warning' : 'info'}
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
