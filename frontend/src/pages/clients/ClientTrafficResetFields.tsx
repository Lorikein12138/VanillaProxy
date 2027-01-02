import { useTranslation } from 'react-i18next';
import { useWatch } from 'react-hook-form';
import { Col, InputNumber, Row, Select } from 'antd';

import { FormField } from '@/components/form/rhf';
import type { ClientFormValues } from '@/schemas/client';
import { TRAFFIC_RESETS } from '@/schemas/primitives';
import ClientScheduleTimeField from './ClientScheduleTimeField';

export default function ClientTrafficResetFields({ bulk = false }: { bulk?: boolean }) {
  const { t } = useTranslation();
  const cycle = useWatch<ClientFormValues, 'trafficReset'>({ name: 'trafficReset' });
  const span = bulk ? 24 : 12;

  return (
    <Row gutter={16}>
      <Col xs={24} md={span}>
        <FormField name="trafficReset" label={t('pages.inbounds.periodicTrafficResetTitle')}>
          <Select
            options={TRAFFIC_RESETS.map((r) => ({
              value: r,
              label: t(`pages.inbounds.periodicTrafficReset.${r}`),
            }))}
          />
        </FormField>
      </Col>
      {cycle !== 'never' && (
        <Col xs={24} md={span}>
          <ClientScheduleTimeField name="trafficResetTime" hourly={cycle === 'hourly'} />
        </Col>
      )}
      {cycle === 'monthly' && (
        <Col xs={24} md={span}>
          <FormField
            name="trafficResetDay"
            label={t('pages.inbounds.periodicTrafficResetDay')}
            transform={{ output: (v) => Number(v) || 1 }}
          >
            <InputNumber min={1} max={31} style={{ width: '100%' }} />
          </FormField>
        </Col>
      )}
    </Row>
  );
}
