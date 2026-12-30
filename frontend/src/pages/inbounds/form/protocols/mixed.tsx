import { NativeSelect } from '@/components/form/NativeSelect';
import { useTranslation } from 'react-i18next';
import { Input, InputNumber, Switch } from 'antd';

import { FormField } from '@/components/form/rhf';
import AccountsList from './accounts-list';

export default function MixedFields({
  mixedUdpOn,
  allowBandwidthBinding,
}: {
  mixedUdpOn: boolean;
  allowBandwidthBinding: boolean;
}) {
  const { t } = useTranslation();
  return (
    <>
      <AccountsList protocol="mixed" allowBandwidthBinding={allowBandwidthBinding} />
      <FormField name={['settings', 'auth']} label={t('pages.inbounds.info.auth')}>
        <NativeSelect
          options={[
            { value: 'noauth', label: 'noauth' },
            { value: 'password', label: 'password' },
          ]}
        />
      </FormField>
      <FormField name={['settings', 'udp']} label="UDP" valueProp="checked">
        <Switch />
      </FormField>
      {mixedUdpOn && (
        <FormField name={['settings', 'ip']} label="UDP IP">
          <Input placeholder={t('pages.xray.outboundForm.optional')} />
        </FormField>
      )}
      <FormField name={['settings', 'userLevel']} label={t('pages.xray.tun.userLevel')}>
        <InputNumber min={0} placeholder="0" />
      </FormField>
    </>
  );
}
