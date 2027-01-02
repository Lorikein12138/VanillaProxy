import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { useFormContext, useWatch } from 'react-hook-form';
import { Form, TimePicker } from 'antd';
import dayjs, { type Dayjs } from 'dayjs';

import type { ClientFormValues } from '@/schemas/client';

type ClockName = 'trafficResetTime' | 'renewalTime';

export default function ClientScheduleTimeField({
  name,
  hourly = false,
  optional = false,
}: {
  name: ClockName;
  hourly?: boolean;
  optional?: boolean;
}) {
  const { t } = useTranslation();
  const id = useId();
  const { control, setValue } = useFormContext<Pick<ClientFormValues, ClockName>>();
  const time = useWatch({ control, name }) || (optional ? '' : '00:00:00');
  const label =
    name === 'renewalTime' ? t('pages.clients.renewalTime') : t('pages.clients.resetTime');
  const format = hourly ? 'mm:ss' : 'HH:mm:ss';
  // The picker needs a date, but the wire value is a panel-local clock, never an instant.
  const commitTime = (next: Dayjs | null) => {
    if (next) setValue(name, next.format(hourly ? '[00]:mm:ss' : 'HH:mm:ss'));
    else if (optional) setValue(name, '');
  };
  return (
    <Form.Item
      label={label}
      htmlFor={id}
      tooltip={hourly ? t('pages.clients.resetHourlyHint') : t('pages.clients.scheduleTimeHint')}
    >
      <TimePicker
        id={id}
        aria-label={label}
        key={format}
        value={time ? dayjs('2000-01-01T' + time) : null}
        defaultOpenValue={dayjs('2000-01-01T00:00:00')}
        placeholder={optional ? t('pages.clients.renewUseExpiryTime') : format}
        format={format}
        allowClear={optional}
        needConfirm={false}
        showNow={false}
        onChange={commitTime}
        onCalendarChange={(next) => commitTime(Array.isArray(next) ? next[0] : next)}
        style={{ width: '100%' }}
      />
    </Form.Item>
  );
}
