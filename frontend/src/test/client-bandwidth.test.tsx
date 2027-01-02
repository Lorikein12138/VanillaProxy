import { QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { message } from 'antd';
import { useState, type ComponentProps } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { keys } from '@/api/queryKeys';
import { subscriptionInbounds } from '@/lib/clients/inbound-order';
import { ThemeProvider } from '@/hooks/useTheme';
import { AntdRootConfig } from '@/i18n/AntdRootConfig';
import ClientFormModal from '@/pages/clients/ClientFormModal';
import ClientBandwidthFields from '@/pages/clients/ClientBandwidthFields';
import { useBandwidthConfirmation } from '@/pages/clients/useBandwidthConfirmation';
import type { InboundOption } from '@/schemas/client';
import { HttpUtil, Msg } from '@/utils';
import { makeTestQueryClient, renderWithProviders } from './test-utils';

const nodeState = vi.hoisted(() => ({ loading: false, failed: false }));
vi.mock('@/api/queries/useNodesQuery', () => ({
  useNodesQuery: () => ({
    loading: nodeState.loading,
    fetched: !nodeState.loading,
    nodes:
      nodeState.loading || nodeState.failed
        ? []
        : [
            { id: 10, guid: 'first', name: 'CN2GIA' },
            { id: 0, guid: 'second', name: 'CN2GIA', transitive: true, parentGuid: 'first' },
            { id: 12, name: 'TRANSFER' },
            { id: 20, name: 'Reattached node' },
            { id: 21, name: 'CN2GIA-02' },
            { id: 31, name: 'TRI-01', address: 'first.example.com' },
            { id: 32, name: 'TRI-02' },
            { id: 33, name: 'CN2GIA-01' },
            { id: 34, name: 'CN2GIA-02' },
            { id: 35, name: 'GLOBAL-01' },
            { id: 36, name: 'GLOBAL-02' },
          ],
  }),
}));

const client = { email: 'client@example.com', enable: true, subId: 'subid123' };
const policy = {
  available: false,
  totalBitsPerSecond: 0,
  nodeBitsPerSecond: { 'node:10': 2_000_000, 'node:20': 500_000, 'via:12:21': 750_000 },
};

const bandwidthPath = (email: string) =>
  `/panel/api/clients/${encodeURIComponent(email)}/bandwidth`;

function mockClientPosts(savePolicy: Msg | (() => Promise<Msg>) = new Msg(true)) {
  return vi.spyOn(HttpUtil, 'post').mockImplementation(async (path) => {
    if (path === '/panel/api/setting/defaultSettings') {
      return new Msg(true, '', { datepicker: 'gregorian' });
    }
    if (/^\/panel\/api\/clients\/(hwids|ips)\/[^/]+$/.test(path)) return new Msg(true, '', []);
    if (path.endsWith('/bandwidth')) {
      return typeof savePolicy === 'function' ? savePolicy() : savePolicy;
    }
    throw new Error(`Unexpected POST ${path}`);
  });
}

function ClientFormWithConfirmation(props: ComponentProps<typeof ClientFormModal>) {
  const [api, holder] = message.useMessage();
  const confirm = useBandwidthConfirmation(api, []);
  const [open, setOpen] = useState(props.open);
  return (
    <>
      {holder}
      <ClientFormModal
        {...props}
        open={open}
        onBandwidthSaved={confirm}
        onOpenChange={(next) => {
          setOpen(next);
          props.onOpenChange(next);
        }}
      />
    </>
  );
}

function renderEdit(attachedIds = [1, 2, 3, 4, 5, 8], inboundOptions?: InboundOption[]) {
  const save = vi.fn().mockResolvedValue({ success: true });
  const close = vi.fn();
  renderWithProviders(
    <ClientFormWithConfirmation
      open
      mode="edit"
      client={client}
      attachedIds={attachedIds}
      inbounds={
        inboundOptions ?? [
          { id: 1, protocol: 'vless', nodeId: 10, bandwidthNodeKey: 'node:10' },
          { id: 2, protocol: 'amneziawg', nodeId: 10, bandwidthNodeKey: 'node:10' },
          { id: 3, protocol: 'trojan', nodeId: 10, bandwidthNodeKey: 'guid:second' },
          { id: 4, protocol: 'tuic', nodeId: 12, bandwidthNodeKey: 'node:12' },
          { id: 5, protocol: 'vless', bandwidthNodeKey: 'local' },
          { id: 6, protocol: 'vless', enable: true, nodeId: 20, bandwidthNodeKey: 'node:20' },
          { id: 7, protocol: 'trojan', enable: true, nodeId: 12, bandwidthNodeKey: 'via:12:21' },
          { id: 8, protocol: 'mtproto', nodeId: 10, bandwidthNodeKey: 'node:10' },
        ]
      }
      save={save}
      onOpenChange={close}
    />,
  );
  return { save, close };
}

function editRate(field: HTMLElement, value: string) {
  fireEvent.change(field, { target: { value } });
  fireEvent.blur(field);
}

async function customTotal() {
  const option = await screen.findByRole<HTMLInputElement>('radio', { name: 'Set a total cap' });
  if (!option.checked) fireEvent.click(option);
  return screen.getByRole('spinbutton', { name: 'Total bandwidth cap' });
}

function renderCreate() {
  const save = vi.fn().mockResolvedValue({ success: true });
  const close = vi.fn();
  renderWithProviders(
    <ClientFormWithConfirmation
      open
      mode="add"
      client={null}
      inbounds={[
        { id: 1, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:10' },
        { id: 2, protocol: 'vmess', enable: true, bandwidthNodeKey: 'node:10' },
      ]}
      save={save}
      onOpenChange={close}
    />,
  );
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: client.email } });
  fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
  return { save, close };
}
describe('client bandwidth policy', () => {
  const fetch = vi.fn<typeof globalThis.fetch>();
  beforeEach(() => {
    mockClientPosts();
    vi.spyOn(HttpUtil, 'get').mockResolvedValue(new Msg(true, '', []));
    vi.stubGlobal('fetch', fetch.mockClear().mockRejectedValue(new Error('Unexpected request')));
  });
  afterEach(async () => {
    // Unmount the modal and flush React's pending work before restoring HTTP.
    await act(async () => cleanup());
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    nodeState.loading = false;
    nodeState.failed = false;
    expect(fetch).not.toHaveBeenCalled();
  });

  it('waits for the initial node order and keeps fallback keys if the node list fails', () => {
    const fields = () => (
      <ClientBandwidthFields
        policy={policy}
        inbounds={[
          { id: 1, bandwidthNodeKey: 'node:36' },
          { id: 2, bandwidthNodeKey: 'node:31' },
        ]}
        inboundIds={[1, 2]}
        loading={false}
        disabled={false}
        onRetry={vi.fn()}
        onChange={vi.fn()}
      />
    );
    nodeState.loading = true;
    const { unmount } = renderWithProviders(fields());
    expect(screen.queryAllByRole('spinbutton')).toHaveLength(0);
    unmount();
    nodeState.loading = false;
    nodeState.failed = true;
    renderWithProviders(fields());
    expect(screen.getByRole('spinbutton', { name: 'node:31' })).toBeTruthy();
    expect(screen.getByRole('spinbutton', { name: 'node:36' })).toBeTruthy();
  });

  it.each([
    ['create', undefined],
    ['edit', ['node:36', 'local', 'guid:second', 'via:12:21', 'node:12', 'node:10', 'node:99']],
  ] as const)('uses subscription order during %s', (_mode, accountNodeKeys) => {
    renderWithProviders(
      <ClientBandwidthFields
        policy={{ ...policy, accountNodeKeys: accountNodeKeys && [...accountNodeKeys] }}
        inbounds={subscriptionInbounds(
          [36, 33, 31, 35, 32, 34, 31].map((node, id) => ({
            id,
            subSortIndex: id === 6 ? -1 : 1,
            bandwidthNodeKey: `node:${node}`,
          })),
        )}
        inboundIds={[6, 5, 4, 3, 2, 1, 0]}
        loading={false}
        disabled={false}
        onRetry={vi.fn()}
        onChange={vi.fn()}
      />,
    );
    expect(screen.getAllByRole('spinbutton').map((field) => field.id.split('-').at(-1))).toEqual([
      'node:31',
      'node:36',
      'node:33',
      'node:35',
      'node:32',
      'node:34',
      ...(accountNodeKeys
        ? ['local', 'guid:second', 'via:12:21', 'node:12', 'node:10', 'node:99']
        : []),
    ]);
  });

  it.each([
    { ids: [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1], nodes: [1, 2, 3, 4, 5, 6] },
    { ids: [7, 8, 9, 10, 3, 4], nodes: [5, 2, 3] },
  ])('ranks exits by direct inbounds with relay fallback: $nodes', ({ ids, nodes }) => {
    // The first two pairs are forwarded to the same exits as groups 6 and 7.
    const inbounds = [4, 5, 1, 2, 3, 4, 5, 6].flatMap((node, index) =>
      ['vless', 'hysteria'].map((protocol, offset) => ({
        id: index * 2 + offset + 1,
        protocol,
        subSortIndex: index + 1,
        bandwidthNodeKey: `node:${node}`,
        shareAddrStrategy: index < 2 ? 'custom' : 'node',
        shareAddr: index < 2 ? 'relay.example.test' : '',
      })),
    );
    renderWithProviders(
      <ClientBandwidthFields
        policy={policy}
        inbounds={inbounds}
        inboundIds={ids}
        loading={false}
        disabled={false}
        onRetry={vi.fn()}
        onChange={vi.fn()}
      />,
    );
    expect(screen.getAllByRole('spinbutton').map((field) => field.id.split('-').at(-1))).toEqual(
      nodes.map((id) => `node:${id}`),
    );
  });

  it('filters by address, name and positive cap without dropping hidden edits on save', async () => {
    const saved = { ...policy, nodeBitsPerSecond: { 'node:32': 0, 'node:36': 1_500_000 } };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email) ? new Msg(true, '', saved) : new Msg(false),
    );
    const ids = [36, 33, 31, 35, 32, 34];
    const post = mockClientPosts();
    const { close } = renderEdit(
      ids,
      ids.map((id) => ({ id, bandwidthNodeKey: `node:${id}` })),
    );
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    const search = await screen.findByLabelText('Search by node name or address');
    const filter = (value: string) => fireEvent.change(search, { target: { value } });
    const visible = () =>
      screen.getAllByRole('spinbutton').map((field) => field.id.split('-').at(-1));
    filter(' FIRST.example ');
    expect(visible()).toEqual(['node:31']);
    editRate(screen.getByRole('spinbutton', { name: 'TRI-01' }), '4');
    filter('global');
    expect(visible()).toEqual(['node:36', 'node:35']);
    fireEvent.click(screen.getByRole('checkbox', { name: 'Only capped nodes' }));
    expect(visible()).toEqual(['node:36']);
    const rate = screen.getByRole('spinbutton', { name: 'GLOBAL-02' });
    fireEvent.focus(rate);
    fireEvent.change(rate, { target: { value: '' } });
    expect(screen.getByRole('spinbutton', { name: 'GLOBAL-02' })).toBe(rate);
    editRate(rate, '0.5');
    filter('missing');
    expect(screen.getByText('No nodes match these filters.')).toBeTruthy();
    filter('');
    expect(visible()).toEqual(['node:36', 'node:31']);
    filter('GLOBAL');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      expect.objectContaining({
        nodeBitsPerSecond: { 'node:31': 4_000_000, 'node:32': 0, 'node:36': 500_000 },
      }),
      expect.anything(),
    );
  });

  it.each([
    [8, 3],
    [8, 0],
    [0, 3],
  ])('creates the client once and confirms total %i and node %i', async (total, node) => {
    const bandwidth = {
      totalMode: total ? 'limited' : 'unlimited',
      totalBitsPerSecond: total * 1_000_000,
      nodeBitsPerSecond: node ? { 'node:10': node * 1_000_000 } : {},
    };
    const get = vi
      .spyOn(HttpUtil, 'get')
      .mockImplementation(async (path) =>
        path === bandwidthPath(client.email)
          ? new Msg(true, '', { ...bandwidth, available: true })
          : new Msg(false),
      );
    const post = mockClientPosts();
    const { save, close } = renderCreate();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    if (total) editRate(await customTotal(), String(total));
    if (node) editRate(await screen.findByRole('spinbutton', { name: 'CN2GIA' }), String(node));
    expect(get.mock.calls.some(([path]) => path.endsWith('/bandwidth'))).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(save).toHaveBeenCalledTimes(1);
    expect(save).toHaveBeenCalledWith(
      expect.objectContaining({ inboundIds: [1, 2], bandwidth }),
      expect.objectContaining({ email: client.email, isEdit: false }),
    );
    await screen.findByText(/In sync/);
    expect(get.mock.calls.filter(([path]) => path === bandwidthPath(client.email))).toHaveLength(1);
    expect(post.mock.calls.some(([path]) => path.endsWith('/bandwidth'))).toBe(false);
  });

  it('sends explicit unlimited when a retry clears the initial cap', async () => {
    const { save, close } = renderCreate();
    save.mockResolvedValueOnce({ success: false });
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    const total = await customTotal();
    editRate(total, '100');
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).toHaveProperty('bandwidth.totalBitsPerSecond', 100_000_000);
    expect(close).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('radio', { name: 'No total cap' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(vi.mocked(HttpUtil.get).mock.calls.some(([path]) => path.endsWith('/bandwidth'))).toBe(
      false,
    );
    expect(save.mock.calls[1][0]).toHaveProperty('bandwidth', {
      totalMode: 'unlimited',
      totalBitsPerSecond: 0,
      nodeBitsPerSecond: {},
    });
  });

  it('omits the untouched default policy during creation', async () => {
    const { save, close } = renderCreate();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(save.mock.calls[0][0]).not.toHaveProperty('bandwidth');
  });

  it('removes a positive total explicitly while preserving the attached node cap', async () => {
    const capped = { ...policy, totalMode: 'limited', totalBitsPerSecond: 100_000_000 };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email) ? new Msg(true, '', capped) : new Msg(false),
    );
    const post = mockClientPosts();
    const { save, close } = renderEdit();

    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    const limited = await screen.findByRole<HTMLInputElement>('radio', { name: 'Set a total cap' });
    expect(limited.checked).toBe(true);
    fireEvent.click(screen.getByRole('radio', { name: 'No total cap' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      {
        totalMode: 'unlimited',
        totalBitsPerSecond: 0,
        nodeBitsPerSecond: { 'node:10': 2_000_000 },
      },
      expect.anything(),
    );
    expect(save).not.toHaveBeenCalled();
  });

  it('shows a saved cap removal waiting for node confirmation without saving it again', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email)
        ? new Msg(true, '', { ...policy, totalMode: 'unlimited', pending: true })
        : new Msg(false),
    );
    const post = mockClientPosts();
    const { close } = renderEdit();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    await screen.findByText(
      'Policy saved. Waiting for node synchronization or leases to take effect.',
    );
    const unlimited = screen.getByRole<HTMLInputElement>('radio', { name: 'No total cap' });
    expect(unlimited.checked).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(post).not.toHaveBeenCalledWith(
      bandwidthPath(client.email),
      expect.anything(),
      expect.anything(),
    );
  });

  it('follows the node acknowledgement automatically while preserving an edited rate', async () => {
    let pending = true;
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email)
        ? new Msg(true, '', { ...policy, pending, available: !pending })
        : new Msg(false),
    );
    renderEdit();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    const total = await customTotal();
    editRate(total, '9');
    const notice = /Waiting for node synchronization/;
    expect(screen.getByText(notice)).toBeTruthy();
    pending = false;
    await waitFor(() => expect(screen.queryByText(notice)).toBeNull(), { timeout: 3500 });
    const draft = screen.getByRole<HTMLInputElement>('spinbutton', { name: 'Total bandwidth cap' });
    expect(Number(draft.value)).toBe(9);
  });

  it('confirms attachment-only changes without opening the bandwidth tab', async () => {
    let reads = 0;
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path !== bandwidthPath(client.email)) return new Msg(false);
      reads++;
      return new Msg(true, '', { ...policy, available: reads !== 2, pending: reads === 2 });
    });
    const { close } = renderEdit(
      [1],
      [
        { id: 1, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:10' },
        { id: 2, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:20' },
      ],
    );
    fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    await screen.findByText(/Waiting for node synchronization/);
    await screen.findByText(/In sync/, {}, { timeout: 3500 });
    expect(reads).toBe(3);
  });

  it('blocks new inbounds on an unmanaged node even if it was already attached', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email)
        ? new Msg(true, '', { ...policy, managedNodeKeys: ['node:10'] })
        : new Msg(false),
    );
    const { save } = renderEdit(
      [1],
      [
        { id: 1, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:20' },
        { id: 2, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:20' },
      ],
    );
    fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText(/Saved policy does not cover these nodes: Reattached node/);
    expect(save).not.toHaveBeenCalled();
  });

  it.each(['total', 'node'])(
    'rejects a positive %s cap before saving client details',
    async (kind) => {
      vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
        path === bandwidthPath(client.email)
          ? new Msg(true, '', { ...policy, managedNodeKeys: ['node:10'], nodeBitsPerSecond: {} })
          : new Msg(false),
      );
      const post = mockClientPosts();
      const { save } = renderEdit(
        [1],
        [{ id: 1, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:20' }],
      );
      fireEvent.change(screen.getByLabelText('Email'), {
        target: { value: 'changed@example.com' },
      });
      fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
      const rate =
        kind === 'total'
          ? await customTotal()
          : await screen.findByRole('spinbutton', { name: 'Reattached node' });
      editRate(rate, '9');
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));
      await screen.findByText('Could not save the bandwidth policy.');
      await screen.findByText(/Saved policy does not cover these nodes: Reattached node/);
      expect(save).not.toHaveBeenCalled();
      expect(post.mock.calls.some(([path]) => path.endsWith('/bandwidth'))).toBe(false);
    },
  );

  it('refreshes saved coverage and confirmation without replacing the bandwidth draft', async () => {
    const saved = {
      ...policy,
      pending: true,
      unavailableNodeKeys: ['local', 'node:12', 'via:12:21', 'guid:unknown'],
    };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email) ? new Msg(true, '', saved) : new Msg(false),
    );
    const post = mockClientPosts();
    const { close } = renderEdit();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '9');
    const pending = 'Policy saved. Waiting for node synchronization or leases to take effect.';
    expect(screen.getByText(pending)).toBeTruthy();
    expect(
      screen.getByText(/Local panel, TRANSFER, Node 21 via TRANSFER, guid:unknown/),
    ).toBeTruthy();
    saved.pending = false;
    saved.unavailableNodeKeys = ['node:12'];
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.queryByText(pending)).toBeNull());
    expect(screen.getByText(/Saved policy does not cover these nodes: TRANSFER/)).toBeTruthy();
    const draft = () =>
      screen.getByRole<HTMLInputElement>('spinbutton', { name: 'Total bandwidth cap' });
    expect(Number(draft().value)).toBe(9);
    saved.unavailableNodeKeys = [];
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(screen.queryByText(/Saved policy does not cover/)).toBeNull());
    expect(Number(draft().value)).toBe(9);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      expect.objectContaining({ totalBitsPerSecond: 9_000_000 }),
      expect.anything(),
    );
  });

  it('reports incomplete coverage and confirmation after a successful edit', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) =>
      path === bandwidthPath(client.email) ? new Msg(true, '', policy) : new Msg(false),
    );
    mockClientPosts(
      new Msg(true, '', { ...policy, pending: true, unavailableNodeKeys: ['local'] }),
    );
    const { close } = renderEdit();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '9');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    await screen.findByText(
      /Saved policy does not cover these nodes: Local panel.*Waiting for node synchronization/,
    );
  });

  it('saves the local cap for a client linked only through a proxy account', async () => {
    const mapped = { ...policy, accountNodeKeys: ['local'], nodeBitsPerSecond: {} };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email))
        return new Msg(true, '', { ...mapped, available: true });
      return new Msg(false);
    });
    const post = mockClientPosts(new Msg(true, '', mapped));
    const { save, close } = renderEdit([]);

    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await screen.findByRole('spinbutton', { name: 'Local panel' }), '2');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    await screen.findByText(/outside the running bandwidth limiter/);
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      { totalMode: 'unlimited', totalBitsPerSecond: 0, nodeBitsPerSecond: { local: 2_000_000 } },
      expect.anything(),
    );
    expect(save).not.toHaveBeenCalled();
  });

  it('uses the physical node key and preserves the submitted zero and an omitted node rate', async () => {
    const get = vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', policy);
      return new Msg(false);
    });
    const post = mockClientPosts(new Msg(true, '', policy));
    const { save, close } = renderEdit();

    expect(get).not.toHaveBeenCalledWith(bandwidthPath(client.email), undefined, expect.anything());
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));

    const total = await customTotal();
    const [first, second] = screen.getAllByRole('spinbutton', { name: 'CN2GIA' });
    expect(document.getElementById(first.getAttribute('aria-describedby') ?? '')?.textContent).toBe(
      'node:10',
    );
    expect(screen.getAllByRole('spinbutton', { name: 'CN2GIA' })).toHaveLength(2);
    expect(screen.getByRole('spinbutton', { name: 'TRANSFER' })).toBeTruthy();
    expect(screen.getByRole('spinbutton', { name: 'Local panel' })).toBeTruthy();
    expect(screen.queryByRole('spinbutton', { name: 'Reattached node' })).toBeNull();
    expect(screen.getByText(/outside the running bandwidth limiter/)).toBeTruthy();

    editRate(total, '12.345678');
    editRate(first, '');
    editRate(second, '0');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      {
        totalMode: 'limited',
        totalBitsPerSecond: 12_345_678,
        nodeBitsPerSecond: { 'guid:second': 0 },
      },
      expect.anything(),
    );
    expect(save).not.toHaveBeenCalled();
  });

  it('retries a failed policy save with the new email and keeps the saved client edit', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', policy);
      return new Msg(false);
    });
    const savePolicy = vi
      .fn()
      .mockResolvedValueOnce(new Msg(false, 'Policy storage is unavailable'))
      .mockResolvedValueOnce(new Msg(true, '', policy));
    const post = mockClientPosts(savePolicy);
    const { save, close } = renderEdit();
    const nextEmail = 'renamed+user@example.com';

    fireEvent.change(screen.getByLabelText('Email'), { target: { value: nextEmail } });
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '3');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await screen.findByText('Policy storage is unavailable');
    expect(close).not.toHaveBeenCalled();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Cancel' }).hasAttribute('disabled')).toBe(false),
    );
    fireEvent.click(screen.getByRole('button', { name: /Save$/ }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));

    expect(save).toHaveBeenCalledTimes(1);
    const policyPaths = post.mock.calls
      .map(([path]) => path)
      .filter((path) => path.endsWith('/bandwidth'));
    expect(policyPaths).toEqual([bandwidthPath(nextEmail), bandwidthPath(nextEmail)]);
  });

  it('preserves edits during a refresh and resets the bandwidth draft for a new form session', async () => {
    const nextClient = { ...client, email: 'next@example.com' };
    const get = vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) {
        return new Msg(true, '', { ...policy, totalBitsPerSecond: 2_000_000 });
      }
      if (path === bandwidthPath(nextClient.email)) {
        return new Msg(true, '', { ...policy, totalBitsPerSecond: 7_000_000 });
      }
      return new Msg(false);
    });
    mockClientPosts(new Msg(false));
    const queryClient = makeTestQueryClient();
    queryClient.setQueryData(keys.clients.bandwidth(client.email), {
      ...policy,
      totalBitsPerSecond: 99_000_000,
    });
    const tree = (open: boolean, record: typeof client) => (
      <QueryClientProvider client={queryClient}>
        <AntdRootConfig>
          <ThemeProvider>
            <ClientFormModal
              open={open}
              mode="edit"
              client={record}
              inbounds={[]}
              save={vi.fn()}
              onOpenChange={vi.fn()}
            />
          </ThemeProvider>
        </AntdRootConfig>
      </QueryClientProvider>
    );
    const { rerender } = render(tree(true, client));
    const bandwidthTab = () => screen.getByRole('tab', { name: 'Bandwidth' });
    const total = () =>
      screen.findByRole<HTMLInputElement>('spinbutton', { name: 'Total bandwidth cap' });
    const editEmail = 'draft@example.com';

    fireEvent.change(screen.getByLabelText('Email'), { target: { value: editEmail } });
    fireEvent.click(bandwidthTab());
    expect(Number((await total()).value)).toBe(2);
    editRate(await total(), '9');
    rerender(tree(true, { ...client }));
    expect(Number((await total()).value)).toBe(9);
    fireEvent.click(screen.getByRole('tab', { name: 'Basics' }));
    expect((screen.getByLabelText('Email') as HTMLInputElement).value).toBe(editEmail);
    fireEvent.click(bandwidthTab());

    rerender(tree(true, nextClient));
    expect(screen.getByRole('tab', { name: 'Basics', selected: true })).toBeTruthy();
    expect((screen.getByLabelText('Email') as HTMLInputElement).value).toBe(nextClient.email);
    expect(get.mock.calls.some(([path]) => path === bandwidthPath(nextClient.email))).toBe(false);
    fireEvent.click(bandwidthTab());
    expect(Number((await total()).value)).toBe(7);
    editRate(await total(), '11');

    rerender(tree(false, nextClient));
    rerender(tree(true, nextClient));
    expect(screen.getByRole('tab', { name: 'Basics', selected: true })).toBeTruthy();
    fireEvent.click(bandwidthTab());
    await waitFor(async () => expect(Number((await total()).value)).toBe(7));
  });

  it.each([{ proxyNodeKeys: [] }, { proxyNodeKeys: ['node:12'] }])(
    'uses pending inbound changes and retains only linked proxy nodes after detach ($proxyNodeKeys)',
    async ({ proxyNodeKeys }) => {
      const linkedPolicy = {
        ...policy,
        accountNodeKeys: ['node:10', 'guid:second', 'node:12', 'local'],
        proxyNodeKeys,
      };
      vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
        if (path === bandwidthPath(client.email)) return new Msg(true, '', linkedPolicy);
        return new Msg(false);
      });
      const post = mockClientPosts(new Msg(true, '', policy));
      const { save, close } = renderEdit();
      fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
      editRate(await customTotal(), '3');
      editRate(screen.getByRole('spinbutton', { name: 'TRANSFER' }), '2');

      fireEvent.click(screen.getByRole('tab', { name: 'Basics' }));
      fireEvent.click(screen.getByRole('button', { name: 'Clear all' }));
      fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
      if (proxyNodeKeys.length) {
        expect(
          screen.getAllByRole('spinbutton').map((field) => field.id.split('-').at(-1)),
        ).toEqual(['total', 'node:12']);
      } else {
        expect(
          screen.getByText('No nodes are associated with the selected inbounds.'),
        ).toBeTruthy();
      }
      fireEvent.click(screen.getByRole('button', { name: 'Save' }));

      await waitFor(() => expect(close).toHaveBeenCalledWith(false));
      expect(save.mock.calls[0][1].detach).toEqual([1, 2, 3, 4, 5, 8]);
      expect(post).toHaveBeenCalledWith(
        bandwidthPath(client.email),
        {
          totalMode: 'limited',
          totalBitsPerSecond: 3_000_000,
          nodeBitsPerSecond: proxyNodeKeys.length ? { 'node:12': 2_000_000 } : {},
        },
        expect.anything(),
      );
    },
  );

  it('shows stored historical limits only after the nodes are selected again', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', policy);
      return new Msg(false);
    });
    const post = mockClientPosts(new Msg(true, '', policy));
    const { save, close } = renderEdit();

    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '5');
    expect(screen.queryByRole('spinbutton', { name: 'Reattached node' })).toBeNull();
    expect(screen.queryByRole('spinbutton', { name: 'Node 21 via TRANSFER' })).toBeNull();

    fireEvent.click(screen.getByRole('tab', { name: 'Basics' }));
    fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    const reattached = screen.getByRole<HTMLInputElement>('spinbutton', {
      name: 'Reattached node',
    });
    const downstream = screen.getByRole<HTMLInputElement>('spinbutton', {
      name: 'Node 21 via TRANSFER',
    });
    expect(Number(reattached.value)).toBe(0.5);
    expect(Number(downstream.value)).toBe(0.75);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(save.mock.calls[0][1].attach).toEqual([6, 7]);
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      {
        totalMode: 'limited',
        totalBitsPerSecond: 5_000_000,
        nodeBitsPerSecond: policy.nodeBitsPerSecond,
      },
      expect.anything(),
    );
    const policyCall = post.mock.calls.findIndex(([path]) => path === bandwidthPath(client.email));
    expect(save.mock.invocationCallOrder[0]).toBeLessThan(
      post.mock.invocationCallOrder[policyCall],
    );
  });

  it('preserves associated node limits if inbound options are unavailable when changing the total', async () => {
    const linkedPolicy = { ...policy, accountNodeKeys: ['node:10'], proxyNodeKeys: [] };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', linkedPolicy);
      return new Msg(false);
    });
    const post = mockClientPosts();
    const { save, close } = renderEdit([1], []);
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '3');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(close).toHaveBeenCalledWith(false));
    expect(save).not.toHaveBeenCalled();
    expect(post).toHaveBeenCalledWith(
      bandwidthPath(client.email),
      {
        totalMode: 'limited',
        totalBitsPerSecond: 3_000_000,
        nodeBitsPerSecond: { 'node:10': 2_000_000 },
      },
      expect.anything(),
    );
  });

  it('blocks combined attachment and bandwidth changes if the original node mapping is missing', async () => {
    const linkedPolicy = { ...policy, accountNodeKeys: ['node:10'], proxyNodeKeys: [] };
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', linkedPolicy);
      return new Msg(false);
    });
    const post = mockClientPosts();
    const { save } = renderEdit(
      [1],
      [{ id: 2, protocol: 'vless', enable: true, bandwidthNodeKey: 'node:12' }],
    );
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '3');
    fireEvent.click(screen.getByRole('tab', { name: 'Basics' }));
    fireEvent.click(screen.getByRole('button', { name: 'Select all' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Could not load the bandwidth policy.');
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: 'Bandwidth', selected: true })).toBeTruthy(),
    );
    expect(save).not.toHaveBeenCalled();
    expect(post.mock.calls.some(([path]) => path === bandwidthPath(client.email))).toBe(false);
  });

  it('validates the node caps against the total before saving client details', async () => {
    vi.spyOn(HttpUtil, 'get').mockImplementation(async (path) => {
      if (path === bandwidthPath(client.email)) return new Msg(true, '', policy);
      return new Msg(false);
    });
    const post = mockClientPosts();
    const { save } = renderEdit();
    fireEvent.click(screen.getByRole('tab', { name: 'Bandwidth' }));
    editRate(await customTotal(), '1');
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await screen.findByText('A node bandwidth cap cannot exceed the total bandwidth cap.');
    expect(post.mock.calls.some(([path]) => path === bandwidthPath(client.email))).toBe(false);
    expect(save).not.toHaveBeenCalled();
  });
});
