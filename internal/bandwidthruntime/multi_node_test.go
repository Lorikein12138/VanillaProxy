package bandwidthruntime

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

const (
	sharedClient   = "shared-client"
	otherClient    = "other-client"
	nodeA          = "node-a"
	nodeB          = "node-b"
	testGeneration = "test-generation"
	mbps           = 1_000_000
)

type testBandwidthPeer struct {
	id   string
	node *Node
	ipc  *bandwidthipc.Client
}

func startTestBandwidthPeers(t *testing.T, rates map[string]int64, limits LimitsResolver, ids ...string) ([]testBandwidthPeer, *Poller) {
	t.Helper()
	clientIDs := make(map[string]struct{}, len(rates))
	for id := range rates {
		clientIDs[id] = struct{}{}
	}
	var nodes []testBandwidthPeer
	var targets []RootTarget
	if len(ids) == 0 {
		ids = []string{nodeA, nodeB}
	}
	for _, nodeID := range ids {
		node, err := StartNode(NodeConfig{
			NodeID: nodeID, Generation: testGeneration, Authorize: authorizeTestRoot,
			ClientRates: rates,
		})
		if err != nil {
			t.Fatal(err)
		}
		node.now = func() time.Time { return time.Unix(10, 0) }
		t.Cleanup(func() { _ = node.Close() })
		ipc, err := bandwidthipc.Dial(node.IPCInfo())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ipc.Close() })
		server := httptest.NewTLSServer(node.Handler())
		t.Cleanup(server.Close)
		nodes = append(nodes, testBandwidthPeer{id: nodeID, node: node, ipc: ipc})
		targets = append(targets, RootTarget{
			Client: server.Client(),
			Target: bandwidthexchange.Target{
				URL: server.URL, NodeID: nodeID, Generation: testGeneration, Authorization: "Bearer test-root",
				ClientIDs: clientIDs,
			},
		})
	}
	var offset time.Duration
	authority := bandwidthlease.NewAuthority(func() time.Time { return time.Now().Add(offset) })
	offset = bandwidthlease.Retention
	poller, err := NewPoller(authority, targets, limits)
	if err != nil {
		t.Fatal(err)
	}
	return nodes, poller
}

func (peer testBandwidthPeer) startPermit(t *testing.T, ctx context.Context, clientID string) <-chan error {
	t.Helper()
	completed := make(chan error, 1)
	go func() { completed <- peer.ipc.Acquire(ctx, clientID, 1) }()
	ticks := time.NewTicker(time.Millisecond)
	defer ticks.Stop()
	for {
		peer.node.mu.Lock()
		ready := peer.node.demand[clientID] != nil && peer.node.demand[clientID].pending > 0
		peer.node.mu.Unlock()
		if ready {
			return completed
		}
		select {
		case err := <-completed:
			t.Fatalf("IPC permit finished before registering demand on %s for %s: %v", peer.id, clientID, err)
		case <-ctx.Done():
			t.Fatalf("IPC request did not register demand on %s for %s", peer.id, clientID)
		case <-ticks.C:
		}
	}
}

func waitTestPermit(t *testing.T, ctx context.Context, completed <-chan error) {
	t.Helper()
	select {
	case err := <-completed:
		if err != nil {
			t.Fatalf("IPC permit failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("IPC permit did not complete in time")
	}
}

func (peer testBandwidthPeer) currentRate(clientID string) int64 {
	grant, _ := peer.node.leases.Current(clientID)
	return grant.BitsPerSecond
}

func (peer testBandwidthPeer) admitGrantWindow(t *testing.T, clientIDs ...string) {
	t.Helper()
	peer.node.mu.Lock()
	defer peer.node.mu.Unlock()
	now := peer.node.observeTimeLocked()
	for _, clientID := range clientIDs {
		demand := peer.node.demand[clientID]
		if demand == nil {
			t.Fatal("client has not sent traffic")
		}
		admitDemandSample(demand, now, peer.currentRate(clientID))
	}
	peer.node.now = func() time.Time { return now.Add(demandWindow) }
}

func pollTestBandwidthPeer(t *testing.T, ctx context.Context, poller *Poller, nodeID string, peers []testBandwidthPeer, caps map[string]int64) {
	t.Helper()
	if err := poller.Poll(ctx, nodeID); err != nil {
		t.Fatalf("node %s poll: %v", nodeID, err)
	}
	for clientID, cap := range caps {
		var total int64
		for _, peer := range peers {
			total += peer.currentRate(clientID)
		}
		if total > cap {
			t.Fatalf("after polling %s, client %s has %d bps across nodes, cap %d", nodeID, clientID, total, cap)
		}
	}
}

func TestTwoNodesShareClientCapOverTLS(t *testing.T) {
	caps := map[string]int64{sharedClient: 100 * mbps, otherClient: 75 * mbps}
	nodes, poller := startTestBandwidthPeers(t, caps, func(_ context.Context, nodeID, gen, clientID string) (bandwidthlease.Limits, bool) {
		if gen != testGeneration {
			return bandwidthlease.Limits{}, false
		}
		var limits bandwidthlease.Limits
		switch clientID {
		case sharedClient:
			limits.TotalBitsPerSecond = 100 * mbps
			if nodeID == nodeA {
				limits.NodeBitsPerSecond = 60 * mbps
			}
		case otherClient:
			limits.TotalBitsPerSecond = 75 * mbps
			if nodeID == nodeA {
				limits.NodeBitsPerSecond = 20 * mbps
			}
		default:
			return bandwidthlease.Limits{}, false
		}
		return limits, true
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var completed []<-chan error
	for _, peer := range nodes {
		for clientID := range caps {
			completed = append(completed, peer.startPermit(t, ctx, clientID))
		}
	}
	for range 4 {
		for _, peer := range nodes {
			pollTestBandwidthPeer(t, ctx, poller, peer.id, nodes, caps)
		}
	}
	for _, permit := range completed {
		waitTestPermit(t, ctx, permit)
	}
	for range 24 {
		for _, peer := range nodes {
			peer.admitGrantWindow(t, sharedClient, otherClient)
			pollTestBandwidthPeer(t, ctx, poller, peer.id, nodes, caps)
			if nodes[0].currentRate(sharedClient) > 60*mbps || nodes[0].currentRate(otherClient) > 20*mbps {
				t.Fatal("node A exceeded its physical cap")
			}
		}
	}
	want := []map[string]int64{
		{sharedClient: 50 * mbps, otherClient: 20 * mbps},
		{sharedClient: 50 * mbps, otherClient: 55 * mbps},
	}
	for i, peer := range nodes {
		for clientID, rate := range want[i] {
			if got := peer.currentRate(clientID); got != rate {
				t.Errorf("node %s, client %s grant = %d bps, want %d bps", peer.id, clientID, got, rate)
			}
		}
	}
}

// Benchmark the actual runtime gate with eight flows and an installed fixed lease.
func BenchmarkFixedLeaseSmallPermits(b *testing.B) {
	for _, rate := range []int64{50 * mbps, 100 * mbps, 200 * mbps} {
		b.Run(fmt.Sprintf("%dMbps", rate/mbps), func(b *testing.B) {
			node, err := StartNode(NodeConfig{NodeID: nodeA, Generation: testGeneration, Authorize: authorizeTestRoot, ClientRates: map[string]int64{sharedClient: rate}})
			if err != nil {
				b.Fatal(err)
			}
			defer node.Close()
			client, err := bandwidthipc.Dial(node.IPCInfo())
			if err != nil {
				b.Fatal(err)
			}
			defer client.Close()
			challenge, err := node.leases.Issue(sharedClient)
			if err != nil {
				b.Fatal(err)
			}
			if err = node.leases.Apply(bandwidthlease.Grant{Challenge: challenge, BitsPerSecond: rate}); err != nil {
				b.Fatal(err)
			}
			const size = 2048
			b.SetBytes(size)
			b.ReportAllocs()
			b.ResetTimer()
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Go(func() {
					for n := i; n < b.N; n += 8 {
						if err := client.Acquire(b.Context(), sharedClient, size); err != nil {
							b.Error(err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}

func TestRateSensitiveCompetitorsStartOverTLS(t *testing.T) {
	const total = 100 * mbps
	caps := map[string]int64{sharedClient: total}
	peers, poller := startTestBandwidthPeers(t, caps, func(context.Context, string, string, string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: total}, true
	})
	for _, p := range peers {
		p.node.demand[sharedClient] = &clientDemand{pending: 1, pendingBytes: 48 * 1024}
	}
	for tick := 0; tick < 32; tick++ {
		for _, p := range peers {
			now := p.node.now()
			admitDemandSample(p.node.demand[sharedClient], now, p.currentRate(sharedClient)*45/100)
			advanceDemandClock(p.node, time.Second)
			pollTestBandwidthPeer(t, t.Context(), poller, p.id, peers, caps)
		}
	}
	for _, p := range peers {
		if r := p.currentRate(sharedClient); r < 40*mbps {
			t.Errorf("45%% grant-sensitive peer %s stabilized at %d", p.id, r)
		}
	}
}

func TestThreeNodesReassignSlowCapacityOverTLS(t *testing.T) {
	const total = 100 * mbps
	caps := map[string]int64{sharedClient: total}
	peers, poller := startTestBandwidthPeers(t, caps, func(context.Context, string, string, string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: total}, true
	}, nodeA, nodeB, "node-c")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var permits []<-chan error
	for _, p := range peers {
		permits = append(permits, p.startPermit(t, ctx, sharedClient))
	}
	for range 5 {
		for _, p := range peers {
			pollTestBandwidthPeer(t, ctx, poller, p.id, peers, caps)
		}
	}
	for _, ch := range permits {
		waitTestPermit(t, ctx, ch)
	}
	for tick := 0; tick < 65; tick++ {
		for i, p := range peers {
			now := p.node.now()
			rate := p.currentRate(sharedClient)
			if tick >= 30 && i > 0 {
				rate = min(rate, 9*mbps)
			}
			p.node.mu.Lock()
			d := p.node.demand[sharedClient]
			d.pending = 1
			d.pendingBytes = 48 * 1024
			admitDemandSample(d, now, rate)
			p.node.mu.Unlock()
			advanceDemandClock(p.node, time.Second)
			pollTestBandwidthPeer(t, ctx, poller, p.id, peers, caps)
		}
		if tick == 29 {
			for _, p := range peers {
				if got := p.currentRate(sharedClient); got < total/3-1 || got > total/3+1 {
					t.Fatalf("%s received %d in saturated three-node test", p.id, got)
				}
			}
		}
		if tick >= 52 && peers[0].currentRate(sharedClient) < 77*mbps {
			t.Fatalf("tick %d: slow links retained spare capacity: %d/%d/%d", tick, peers[0].currentRate(sharedClient), peers[1].currentRate(sharedClient), peers[2].currentRate(sharedClient))
		}
	}
}

func TestTwoUncappedNodesRebalanceOverTLS(t *testing.T) {
	const total = 100 * mbps
	caps := map[string]int64{sharedClient: total}
	nodes, poller := startTestBandwidthPeers(t, caps, func(_ context.Context, _, gen, clientID string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: total}, gen == testGeneration && clientID == sharedClient
	})
	a, b := nodes[0], nodes[1]
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	poll := func(peer testBandwidthPeer) { pollTestBandwidthPeer(t, ctx, poller, peer.id, nodes, caps) }
	assertRates := func(wantA, wantB int64) {
		t.Helper()
		if aRate, bRate := a.currentRate(sharedClient), b.currentRate(sharedClient); aRate != wantA || bRate != wantB {
			t.Fatalf("node A/B rates = %d/%d bps, want %d/%d bps", aRate, bRate, wantA, wantB)
		}
	}
	aPermit := a.startPermit(t, ctx, sharedClient)
	poll(a)
	poll(a)
	assertRates(total, 0)
	waitTestPermit(t, ctx, aPermit)
	for range 20 {
		a.admitGrantWindow(t, sharedClient)
		poll(a)
	}
	assertRates(total, 0)

	bPermit := b.startPermit(t, ctx, sharedClient)
	poll(b)
	assertRates(total, 0)
	for range 4 {
		a.admitGrantWindow(t, sharedClient)
		poll(a)
		poll(b)
	}
	assertRates(total-demandProbeRate, demandProbeRate)
	waitTestPermit(t, ctx, bPermit)
	for range 22 {
		a.admitGrantWindow(t, sharedClient)
		b.admitGrantWindow(t, sharedClient)
		poll(a)
		poll(b)
	}
	assertRates(total/2, total/2)

	// Age out B's traffic while leaving its live lease unchanged.
	advanceDemandClock(b.node, defaultDemandIdle+time.Second)
	poll(b)
	poll(a)
	assertRates(total/2, total/2)

	// The TLS node applies the zero grant, but the authority loses its receipt.
	peer := poller.peers[nodeB]
	client := peer.config.Client
	peer.config.Client = &http.Client{Transport: discardExchangeResponse{client.Transport}}
	if err := poller.Poll(ctx, nodeB); !errors.Is(err, errDiscardedExchangeResponse) {
		t.Fatalf("poll with discarded response = %v", err)
	}
	peer.config.Client = client
	assertRates(total/2, 0)
	poll(a)
	assertRates(total/2, 0)

	// Retrying the same grant can recover the receipt after demand disappears.
	for range 12 {
		a.admitGrantWindow(t, sharedClient)
		poll(b)
		poll(a)
	}
	assertRates(total, 0)
}

func TestSparseNodeDoesNotClaimSaturatedPeerCapacityOverTLS(t *testing.T) {
	t.Run("100 Mbps with single bytes", func(t *testing.T) { testSparseNodeOverTLS(t, 100*mbps, demandProbeRate, 99*mbps, 1) })
	t.Run("100 Mbps with 6 KiB writes", func(t *testing.T) { testSparseNodeOverTLS(t, 100*mbps, demandProbeRate, 99*mbps, 6*1024) })
	t.Run("50 kbps with single bytes", func(t *testing.T) { testSparseNodeOverTLS(t, 50_000, 50_000/32, 48_000, 1) })
	t.Run("50 kbps with 150 byte writes", func(t *testing.T) { testSparseNodeOverTLS(t, 50_000, 50_000/32, 48_000, 150) })
}

func testSparseNodeOverTLS(t *testing.T, total, probe, minSaturated int64, sparseBytes int) {
	t.Helper()
	caps := map[string]int64{sharedClient: total}
	nodes, poller := startTestBandwidthPeers(t, caps, func(_ context.Context, _, gen, clientID string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: total}, gen == testGeneration && clientID == sharedClient
	})
	a, b := nodes[0], nodes[1]
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	poll := func() {
		for _, peer := range nodes {
			pollTestBandwidthPeer(t, ctx, poller, peer.id, nodes, caps)
		}
	}
	aPermit := a.startPermit(t, ctx, sharedClient)
	bPermit := b.startPermit(t, ctx, sharedClient)
	// The first active peer may already hold the full reservation. Let it
	// acknowledge a reduction before expecting the second permit.
	for range 4 {
		poll()
	}
	waitTestPermit(t, ctx, aPermit)
	waitTestPermit(t, ctx, bPermit)

	for tick := 1; tick <= 32; tick++ {
		advanceDemandClock(b.node, time.Second)
		a.admitGrantWindow(t, sharedClient)
		// Complete one isolated permit just before and just after different polls.
		if tick == 14 {
			if err := b.ipc.Acquire(ctx, sharedClient, sparseBytes); err != nil {
				t.Fatal(err)
			}
		}
		poll()
		if tick == 28 {
			if err := b.ipc.Acquire(ctx, sharedClient, sparseBytes); err != nil {
				t.Fatal(err)
			}
		}
		if got := b.currentRate(sharedClient); got > probe {
			t.Fatalf("tick %d: sparse node grant = %d bps, want at most %d", tick, got, probe)
		}
		if got := a.currentRate(sharedClient); tick > 20 && got < minSaturated {
			t.Fatalf("tick %d: saturated node grant = %d bps, want at least %d", tick, got, minSaturated)
		}
	}
}

var errDiscardedExchangeResponse = errors.New("test discarded exchange response")

type discardExchangeResponse struct{ http.RoundTripper }

func (transport discardExchangeResponse) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := transport.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	_ = response.Body.Close()
	return nil, errDiscardedExchangeResponse
}

func TestFairShareSplitsRemainderAfterCappedDemand(t *testing.T) {
	contenders := []nodeDemand{{"node-d", 20}, {"node-c", 7}, {nodeB, 90}, {nodeA, 90}}
	for id, want := range map[string]int64{nodeA: 32, nodeB: 31, "node-c": 7, "node-d": 20} {
		if got := fairShare(id, 90, contenders); got != want {
			t.Errorf("share of %s = %d, want %d", id, got, want)
		}
	}
}

func TestPollerReplacesCompleteDemandAndDropsStalePeers(t *testing.T) {
	poller := Poller{demands: map[string]demandSnapshot{
		nodeA: {deadline: time.Now().Add(-time.Second), rates: map[string]int64{sharedClient: 1}},
		nodeB: {deadline: time.Now().Add(time.Second), rates: map[string]int64{sharedClient: 2, otherClient: 2}},
	}}
	demands := []bandwidthexchange.Demand{{
		Challenge: bandwidthlease.Challenge{ClientID: sharedClient}, RequestedBitsPerSecond: 3,
	}}
	snapshots := poller.recordDemands(nodeB, demands)
	if _, present := snapshots[nodeA]; present {
		t.Fatal("stale peer still counts towards demand")
	}
	if got := snapshots[nodeB].rates; !maps.Equal(got, map[string]int64{sharedClient: 3}) {
		t.Fatalf("latest complete demand = %v, want only %s", got, sharedClient)
	}
	demands[0].RequestedBitsPerSecond = 0
	if got := poller.recordDemands(nodeB, demands); len(got) != 0 {
		t.Fatalf("zero demand still counts towards demand: %v", got)
	}
}

func TestColdPermitCompletesDuringFirstRunPoll(t *testing.T) {
	peers, poller := startTestBandwidthPeers(t, map[string]int64{sharedClient: 100 * mbps}, func(_ context.Context, _, _, _ string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: 100 * mbps}, true
	}, nodeA)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	completed := peers[0].startPermit(t, ctx, sharedClient)
	stopped := make(chan error, 1)
	go func() { stopped <- poller.Run(ctx, 10*time.Second, nil) }()
	defer func() { cancel(); <-stopped }()
	waitTestPermit(t, ctx, completed)
	if rate := peers[0].currentRate(sharedClient); rate == 0 || rate > 100*mbps {
		t.Fatalf("initial rate = %d", rate)
	}
}

type countColdExchanges struct {
	http.RoundTripper
	count     int
	discardAt int
}

func (transport *countColdExchanges) RoundTrip(req *http.Request) (*http.Response, error) {
	transport.count++
	if transport.count == transport.discardAt {
		return (discardExchangeResponse{transport.RoundTripper}).RoundTrip(req)
	}
	return transport.RoundTripper.RoundTrip(req)
}

func TestColdPollRetriesLostReceiptWithoutExtraSteadyExchange(t *testing.T) {
	peers, poller := startTestBandwidthPeers(t, map[string]int64{sharedClient: 100 * mbps}, func(_ context.Context, _, _, _ string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: 100 * mbps}, true
	}, nodeA)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := poller.peers[nodeA].config.Client
	transport := &countColdExchanges{RoundTripper: client.Transport, discardAt: 2}
	client.Transport = transport
	completed := peers[0].startPermit(t, ctx, sharedClient)
	if err := poller.poll(ctx, nodeA, true); !errors.Is(err, errDiscardedExchangeResponse) {
		t.Fatalf("first poll = %v", err)
	}
	waitTestPermit(t, ctx, completed)
	if transport.count != 2 || len(poller.peers[nodeA].grants) != 1 {
		t.Fatalf("cold exchange count = %d, queued grants = %d", transport.count, len(poller.peers[nodeA].grants))
	}
	if err := poller.poll(ctx, nodeA, true); err != nil {
		t.Fatal(err)
	}
	if transport.count != 3 {
		t.Fatalf("steady retry performed %d exchanges, want 3 total", transport.count)
	}
}

func TestColdConcurrentTwoNodesShareCapOverTLS(t *testing.T) {
	const totalCap = 100 * mbps
	const nodeCap = 60 * mbps
	peers, poller := startTestBandwidthPeers(t, map[string]int64{sharedClient: nodeCap}, func(_ context.Context, _, _, _ string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: totalCap, NodeBitsPerSecond: nodeCap}, true
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var permits []<-chan error
	for _, peer := range peers {
		permits = append(permits, peer.startPermit(t, ctx, sharedClient))
	}
	start := make(chan struct{})
	finished := make(chan error, len(peers))
	for _, peer := range peers {
		go func() {
			<-start
			finished <- poller.poll(ctx, peer.id, true)
		}()
	}
	close(start)
	for range peers {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
	var sum int64
	for i, peer := range peers {
		waitTestPermit(t, ctx, permits[i])
		rate := peer.currentRate(sharedClient)
		if rate <= 0 || rate > nodeCap {
			t.Fatalf("node %s cold grant %d outside (0, %d]", peer.id, rate, nodeCap)
		}
		sum += rate
	}
	if sum > totalCap {
		t.Fatalf("concurrent cold grants = %d, total cap %d", sum, totalCap)
	}
}

func TestColdFastExchangeRechecksWithdrawnEligibility(t *testing.T) {
	var resolves int
	peers, poller := startTestBandwidthPeers(t, map[string]int64{sharedClient: 100 * mbps}, func(_ context.Context, _, _, _ string) (bandwidthlease.Limits, bool) {
		resolves++
		// The first demand is eligible, but its newly issued grant must be
		// checked again just before forwarding on the fast exchange.
		return bandwidthlease.Limits{TotalBitsPerSecond: 100 * mbps}, resolves == 1
	}, nodeA)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := poller.peers[nodeA].config.Client
	transport := &countColdExchanges{RoundTripper: client.Transport}
	client.Transport = transport
	permit := peers[0].startPermit(t, ctx, sharedClient)
	if err := poller.poll(ctx, nodeA, true); err != nil {
		t.Fatal(err)
	}
	if transport.count != 2 || resolves < 2 {
		t.Fatalf("fast exchange was not exercised: requests=%d resolutions=%d", transport.count, resolves)
	}
	if rate := peers[0].currentRate(sharedClient); rate != 0 {
		t.Fatalf("withdrawn account received fast grant: %d", rate)
	}
	select {
	case err := <-permit:
		if err == nil {
			t.Fatal("withdrawn account obtained permit")
		}
	default:
	}
}

func TestColdFastExchangeCancellationKeepsGrantForRetry(t *testing.T) {
	const cap = 100 * mbps
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pollCtx, cancelPoll := context.WithCancel(ctx)
	defer cancelPoll()
	var resolves int
	peers, poller := startTestBandwidthPeers(t, map[string]int64{sharedClient: cap}, func(_ context.Context, _, _, _ string) (bandwidthlease.Limits, bool) {
		resolves++
		if resolves == 2 {
			// The first exchange already returned its demand and the authority
			// issued a grant. Withdraw the poll before its second request sends it.
			cancelPoll()
		}
		return bandwidthlease.Limits{TotalBitsPerSecond: cap}, true
	}, nodeA)
	peer := peers[0]
	permit := peer.startPermit(t, ctx, sharedClient)
	if err := poller.poll(pollCtx, nodeA, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled fast poll = %v", err)
	}
	queued := poller.peers[nodeA].grants
	if resolves != 2 || len(queued) != 1 || queued[0].BitsPerSecond != cap {
		t.Fatalf("fast poll did not retain its exact grant: resolves=%d, queued=%+v", resolves, queued)
	}
	grant := queued[0]
	if rate := peer.currentRate(sharedClient); rate != 0 {
		t.Fatalf("canceled fast poll applied grant: %d", rate)
	}
	// A canceled request does not free the prior reservation: the authority
	// cannot assign this capacity to another incarnation until a valid receipt
	// or expiry. A retry can still deliver the original grant.
	competing := bandwidthlease.Challenge{ClientID: sharedClient, NodeID: nodeB, IncarnationID: "competing", Nonce: "first", Sequence: 1}
	other, err := poller.authority.Issue(competing, cap, bandwidthlease.Limits{TotalBitsPerSecond: cap})
	if err != nil || other.BitsPerSecond != 0 {
		t.Fatalf("canceled poll exposed reserved capacity: %+v, %v", other, err)
	}
	if err := poller.poll(ctx, nodeA, true); err != nil {
		t.Fatal(err)
	}
	waitTestPermit(t, ctx, permit)
	if current, ok := peer.node.leases.Current(sharedClient); !ok || current != grant {
		t.Fatalf("retry did not apply original reservation: %+v, %v", current, ok)
	}
}
