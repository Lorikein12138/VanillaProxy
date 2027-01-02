import '@testing-library/jest-dom/vitest';
import { expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';

import ClientFormModal from '@/pages/clients/ClientFormModal';
import { HttpUtil, Msg } from '@/utils';
import { chooseSelectOption, renderWithProviders } from './test-utils';

it('distinguishes inherited interval cutoffs from explicit midnight and clears the override', async () => {
  const post = vi.spyOn(HttpUtil, 'post').mockImplementation(async (url, body) => {
    if (url !== '/panel/api/clients/renewalPreview')
      return new Msg(true, '', { datepicker: 'gregorian' });
    const { renewalTime, expiryTime } = body as { renewalTime: string; expiryTime: number };
    const aligned = expiryTime === 1893427200000;
    return new Msg(true, '', {
      timeZone: 'Asia/Taipei',
      renewAt: aligned ? '2030-01-01T00:00:00+08:00' : '2030-01-01T01:02:03+08:00',
      validThrough: aligned ? '2029-12-31T23:59:59+08:00' : '2030-01-01T01:02:02+08:00',
      nextExpiry:
        renewalTime || aligned ? '2030-01-08T00:00:00+08:00' : '2030-01-08T01:02:03+08:00',
      suggestedExpiryTime: renewalTime ? 1893427200000 : 0,
      suggestedExpiry: renewalTime ? '2030-01-01T00:00:00+08:00' : '',
      renewals: 1,
      canRenew: true,
      delayedStart: false,
    });
  });
  const save = vi.fn().mockResolvedValue(new Msg(true, '', null));
  async function submit(renewalTime: string, expiryTime: number) {
    const button = screen.getByRole('button', { name: 'Save' });
    await waitFor(() => expect(button.classList.contains('ant-btn-loading')).toBe(false));
    fireEvent.click(button);
    await waitFor(() =>
      expect(save).toHaveBeenLastCalledWith(
        expect.objectContaining({ reset: 7, renewalTime, expiryTime }),
        expect.anything(),
      ),
    );
  }
  try {
    renderWithProviders(
      <ClientFormModal
        open
        mode="edit"
        client={{ email: 'interval@example.com', reset: 7, expiryTime: 1893430923000 }}
        attachedIds={[1]}
        inbounds={[{ id: 1, protocol: 'vless', tag: 'interval' }]}
        save={save}
        onOpenChange={() => {}}
      />,
    );
    const clock = screen.getByLabelText('Renewal time');
    expect(clock).toHaveValue('');
    await screen.findByText('2030-01-08 01:02:03 UTC+08:00');
    await submit('', 1893430923000);
    fireEvent.change(clock, { target: { value: '00:00:00' } });
    fireEvent.keyDown(clock, { key: 'Enter' });
    const apply = await screen.findByRole('button', {
      name: 'Set first cycle cutoff: 2030-01-01 00:00:00 UTC+08:00',
    });
    expect(post).toHaveBeenCalledWith(
      '/panel/api/clients/renewalPreview',
      expect.objectContaining({ reset: 7, renewalTime: '00:00:00' }),
      expect.anything(),
    );
    fireEvent.click(apply);
    await screen.findByText('2029-12-31 23:59:59 UTC+08:00');
    expect(screen.queryByRole('button', { name: /Set first cycle cutoff/ })).toBeNull();
    await submit('00:00:00', 1893427200000);
    const clear = clock.closest('.ant-picker')?.querySelector('.ant-picker-clear');
    if (!clear) throw new Error('Missing interval time clear button');
    fireEvent.click(clear);
    expect(clock).toHaveValue('');
    await screen.findByText('2030-01-08 00:00:00 UTC+08:00');
    await submit('', 1893427200000);
    expect(save).toHaveBeenCalledTimes(3);
  } finally {
    post.mockRestore();
  }
});

it('preserves monthly clients, previews backend dates, and saves exclusive weekly or disabled modes', async () => {
  const post = vi.spyOn(HttpUtil, 'post').mockResolvedValue(
    new Msg(true, '', {
      timeZone: 'Asia/Taipei',
      renewAt: '2030-01-01T00:00:00+08:00',
      validThrough: '2029-12-31T23:59:59+08:00',
      nextExpiry: '2030-02-01T01:02:03+08:00',
      suggestedExpiryTime: 1893430923000,
      suggestedExpiry: '2030-01-01T01:02:03+08:00',
      renewals: 1,
      canRenew: true,
      delayedStart: false,
    }),
  );
  const save = vi.fn().mockResolvedValue(new Msg(true, '', null));
  async function submit() {
    const button = document.querySelector('.ant-modal-footer .ant-btn-primary');
    if (!button) throw new Error('Save button missing');
    await waitFor(() => expect(button.classList.contains('ant-btn-loading')).toBe(false));
    fireEvent.click(button);
  }
  try {
    renderWithProviders(
      <ClientFormModal
        open
        mode="edit"
        client={{
          email: 'monthly@example.com',
          uuid: '11111111-1111-1111-1111-111111111111',
          subId: 'calendar-sub',
          enable: true,
          expiryTime: 1893427200000,
          resetDay: 1,
          reset: 7,
          resetMax: 3,
          renewalTime: '01:02:03',
          trafficReset: 'daily',
          trafficResetTime: '07:34:56',
          keepTrafficOnRenew: true,
          traffic: { resetCount: 2 },
        }}
        attachedIds={[1]}
        inbounds={[{ id: 1, protocol: 'vless', tag: 'calendar' }]}
        save={save}
        onOpenChange={() => {}}
      />,
    );
    const mode = screen.getByLabelText('Auto renewal');
    const cycle = screen.getByLabelText('Traffic Reset');
    expect(screen.getByLabelText('Reset time')).toHaveValue('07:34:56');
    const renewalTime = screen.getByLabelText('Renewal time');
    expect(renewalTime).toHaveValue('01:02:03');
    const resetOnRenew = screen.getByLabelText('Reset traffic on renewal');
    expect(resetOnRenew).toHaveAttribute('aria-checked', 'false');
    expect(screen.getByText(/Renewal keeps the current traffic usage/)).toBeInTheDocument();
    expect(mode.closest('.ant-select')?.textContent).toContain('Calendar monthly');
    await waitFor(() =>
      expect(document.body.textContent).toContain('2029-12-31 23:59:59 UTC+08:00'),
    );
    expect(post).toHaveBeenCalledWith(
      '/panel/api/clients/renewalPreview',
      expect.objectContaining({ resetMax: 3, resetCount: 2, renewalTime: '01:02:03' }),
      expect.anything(),
    );
    await submit();
    await waitFor(() =>
      expect(save).toHaveBeenCalledWith(
        expect.objectContaining({
          reset: 7,
          resetDay: 1,
          resetWeekday: 0,
          trafficResetTime: '07:34:56',
          renewalTime: '01:02:03',
          keepTrafficOnRenew: true,
          expiryTime: 1893427200000,
        }),
        expect.anything(),
      ),
    );
    fireEvent.click(
      screen.getByRole('button', { name: 'Set first cycle cutoff: 2030-01-01 01:02:03 UTC+08:00' }),
    );
    chooseSelectOption(mode.id, 'Calendar weekly');
    fireEvent.click(resetOnRenew);
    expect(screen.getByText(/Renewal resets traffic usage/)).toBeInTheDocument();
    chooseSelectOption(cycle.id, 'Hourly');
    expect(screen.getByLabelText('Reset time')).toHaveValue('34:56');
    const weekday = screen.getByLabelText('Renew on weekday');
    chooseSelectOption(weekday.id, 'Sunday');
    const weeklyClock = screen.getByLabelText('Renewal time');
    fireEvent.mouseDown(weeklyClock);
    fireEvent.click(weeklyClock);
    const second = document.querySelector('[data-type="second"] [data-value="59"]');
    if (!second) throw new Error('Missing renewal seconds');
    fireEvent.click(second);
    fireEvent.blur(weeklyClock);
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(
        '/panel/api/clients/renewalPreview',
        expect.objectContaining({
          reset: 0,
          resetDay: 0,
          resetWeekday: 7,
          renewalTime: '01:02:59',
          expiryTime: 1893430923000,
        }),
        expect.anything(),
      ),
    );
    await submit();
    await waitFor(() =>
      expect(save).toHaveBeenCalledWith(
        expect.objectContaining({
          reset: 0,
          resetDay: 0,
          resetWeekday: 7,
          trafficReset: 'hourly',
          trafficResetTime: '00:34:56',
          renewalTime: '01:02:59',
          keepTrafficOnRenew: false,
          expiryTime: 1893430923000,
        }),
        expect.anything(),
      ),
    );
    chooseSelectOption(mode.id, 'Disabled');
    expect(screen.queryByLabelText('Reset traffic on renewal')).toBeNull();
    expect(screen.queryByLabelText('Renewal time')).toBeNull();
    await submit();
    await waitFor(() =>
      expect(save).toHaveBeenCalledWith(
        expect.objectContaining({
          reset: 0,
          resetDay: 0,
          resetWeekday: 0,
          expiryTime: 1893430923000,
        }),
        expect.anything(),
      ),
    );
  } finally {
    post.mockRestore();
  }
});
