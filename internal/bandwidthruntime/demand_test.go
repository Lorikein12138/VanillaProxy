package bandwidthruntime

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidth"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

func TestNodeOnlyColdGrantUsesLocalCapWithOtherActiveNodes(t *testing.T) {
	const localCap = 100_000_000
	const remoteCap = 30_000_000
	poller := &Poller{
		peers: map[string]*rootPeer{nodeB: {}},
		limits: func(context.Context, string, string, string) (bandwidthlease.Limits, bool) {
			return bandwidthlease.Limits{TotalBitsPerSecond: math.MaxInt64, NodeBitsPerSecond: remoteCap}, true
		},
	}
	demand := bandwidthexchange.Demand{
		Challenge:              bandwidthlease.Challenge{ClientID: sharedClient},
		RequestedBitsPerSecond: 64_000,
		ActiveCeiling:          localCap,
	}
	snapshots := map[string]demandSnapshot{nodeB: {rates: map[string]int64{sharedClient: 64_000}}}
	limits := bandwidthlease.Limits{TotalBitsPerSecond: math.MaxInt64, NodeBitsPerSecond: localCap}
	if got := poller.softShare(t.Context(), nodeA, demand, limits, snapshots); got != localCap {
		t.Errorf("node-only cold grant = %d, want %d", got, localCap)
	}
	legacyDemand := demand
	legacyDemand.ActiveCeiling = 0
	if got := poller.softShare(t.Context(), nodeA, legacyDemand, limits, snapshots); got != demand.RequestedBitsPerSecond {
		t.Errorf("legacy node-only grant = %d, want %d", got, demand.RequestedBitsPerSecond)
	}
	limits.TotalBitsPerSecond = localCap
	if got := poller.softShare(t.Context(), nodeA, demand, limits, snapshots); got != 64_000 {
		t.Errorf("shared-total grant = %d, want 64000", got)
	}
}

func advanceDemandClock(node *Node, elapsed time.Duration) {
	node.mu.Lock()
	now := node.now().Add(elapsed)
	node.now = func() time.Time { return now }
	node.mu.Unlock()
}

func startDemandTestNode(t *testing.T, config NodeConfig) *Node {
	t.Helper()
	config.NodeID, config.Generation, config.Authorize = nodeA, testGeneration, authorizeTestRoot
	node, err := StartNode(config)
	if err != nil {
		t.Fatal(err)
	}
	node.now = func() time.Time { return time.Unix(10, 0) }
	t.Cleanup(func() { _ = node.Close() })
	return node
}

func applyDemandTestGrant(t *testing.T, node *Node, rate int64) {
	t.Helper()
	challenge, err := node.leases.Issue(sharedClient)
	if err != nil {
		t.Fatal(err)
	}
	if err := node.leases.Apply(bandwidthlease.Grant{Challenge: challenge, BitsPerSecond: rate}); err != nil {
		t.Fatal(err)
	}
}

func pendingDemandTestPermit(t *testing.T, ctx context.Context, node *Node, size int) (<-chan error, *clientDemand) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- node.Acquire(ctx, sharedClient, size) }()
	ticks := time.NewTicker(time.Millisecond)
	defer ticks.Stop()
	for {
		node.mu.Lock()
		state := node.demand[sharedClient]
		waiting := state != nil && state.pending == 1 && state.pendingBytes == int64(size)
		node.mu.Unlock()
		if waiting {
			return done, state
		}
		select {
		case err := <-done:
			t.Fatalf("request finished without pending demand: %v", err)
		case <-ctx.Done():
			t.Fatal("request did not register its pending demand")
		case <-ticks.C:
		}
	}
}

func snapshotDemandTestRate(t *testing.T, node *Node) int64 {
	t.Helper()
	var rate int64
	err := node.withSnapshot(t.Context(), "test", func(snapshot bandwidthexchange.Snapshot) error {
		for _, demand := range snapshot.Clients {
			if demand.ClientID == sharedClient {
				rate = demand.RequestedBitsPerSecond
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rate
}

func TestPendingLowRatePermitSurvivesIdleAndWallClockRollback(t *testing.T) {
	const rate = 12_000
	node := startDemandTestNode(t, NodeConfig{ClientRates: map[string]int64{sharedClient: rate}})
	applyDemandTestGrant(t, node, rate)
	if err := node.Acquire(t.Context(), sharedClient, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done, state := pendingDemandTestPermit(t, ctx, node, 32*1024)
	for _, elapsed := range []time.Duration{16 * time.Second, 4 * time.Second, -30 * time.Second} {
		advanceDemandClock(node, elapsed)
		if got := snapshotDemandTestRate(t, node); got != rate {
			t.Fatalf("pending low-rate demand = %d, want %d", got, rate)
		}
		applyDemandTestGrant(t, node, rate)
	}
	node.mu.Lock()
	retained := node.demand[sharedClient] == state && state.pending == 1 && state.pendingBytes == 32*1024
	historyCleared := state.lastAdmitted.IsZero() && state.current.bytes == 0 && state.previous.bytes == 0 &&
		state.older.bytes == 0 && state.current.permits == 0 && state.previous.permits == 0
	node.mu.Unlock()
	if !retained || !historyCleared {
		t.Fatalf("clock rollback: retained pending demand = %v, cleared histories = %v", retained, historyCleared)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel pending permit = %v", err)
	}
	if got := snapshotDemandTestRate(t, node); got != 0 || state.pending != 0 || state.pendingBytes != 0 {
		t.Fatalf("canceled permit retained demand %d with %d pending bytes", got, state.pendingBytes)
	}
}

func TestPendingPermitCompletesAcrossSameRateRenewals(t *testing.T) {
	const rate = 12_000
	node := startDemandTestNode(t, NodeConfig{
		ClientRates: map[string]int64{sharedClient: rate}, DemandIdle: 50 * time.Millisecond,
	})
	applyDemandTestGrant(t, node, rate)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done, _ := pendingDemandTestPermit(t, ctx, node, 2*1024)
	ticks := time.NewTicker(40 * time.Millisecond)
	defer ticks.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("same-rate renewals interrupted pending permit: %v", err)
			}
			return
		case <-ctx.Done():
			t.Fatal("same-rate renewals did not preserve accumulated credit")
		case <-ticks.C:
			advanceDemandClock(node, 40*time.Millisecond)
			if got := snapshotDemandTestRate(t, node); got != rate {
				t.Fatalf("pending request = %d, want %d", got, rate)
			}
			applyDemandTestGrant(t, node, rate)
		}
	}
}

func TestDemandIgnoresInvalidAndUnadmittedPermits(t *testing.T) {
	node := startDemandTestNode(t, NodeConfig{
		ClientRates: map[string]int64{sharedClient: 100 * mbps}, ActivationWait: 40 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := node.Acquire(ctx, sharedClient, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("already canceled permit = %v", err)
	}
	if err := node.Acquire(t.Context(), "unknown", 1); !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("unknown permit = %v", err)
	}
	if err := node.Acquire(t.Context(), sharedClient, bandwidth.MaxChunkBytes+1); !errors.Is(err, bandwidth.ErrInvalidChunk) {
		t.Fatalf("invalid permit = %v", err)
	}
	if err := node.Acquire(t.Context(), sharedClient, 1); !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("permit without controller = %v", err)
	}
	applyDemandTestGrant(t, node, demandProbeRate)
	if err := node.Acquire(t.Context(), sharedClient, 0); err != nil {
		t.Fatalf("zero-byte permit = %v", err)
	}
	if got := snapshotDemandTestRate(t, node); got != 0 || len(node.demand) != 0 {
		t.Fatalf("invalid, zero or unadmitted permits created demand %d", got)
	}
}

func startAutomaticDemandNode(t *testing.T, rate int64) *Node {
	t.Helper()
	node := startDemandTestNode(t, NodeConfig{
		automaticPolicy: &nodePolicyFile{directory: t.TempDir(), name: "policy.json"},
		ActivationWait:  50 * time.Millisecond,
	})
	installDemandIdentity(t, node, rate, "original")
	return node
}

func installDemandIdentity(t *testing.T, node *Node, rate int64, credential string) {
	t.Helper()
	snapshot := bandwidthexchange.PolicySnapshot{
		NodeID: nodeA, Generation: testGeneration,
		Accounts: []bandwidthexchange.PolicyAccount{{
			Email: "unchanged", ClientID: sharedClient, RequestedBitsPerSecond: rate,
			VLESSFingerprint: bandwidthexchange.CredentialFingerprint("vless", credential),
		}},
	}
	state, err := node.buildPolicyState(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.installPolicyLocked(state)
	node.mu.Unlock()
}

func TestDisconnectedNodeUsesOneLocalCapAndReturnsToLeases(t *testing.T) {
	node := startAutomaticDemandNode(t, 800_000)
	child, err := bandwidthipc.Dial(node.IPCInfo())
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := child.Acquire(ctx, sharedClient, 10_000); err != nil {
		t.Fatalf("disconnected local permit = %v", err)
	}
	if err := node.Acquire(ctx, sharedClient, 10_000); err != nil || time.Since(start) < 190*time.Millisecond {
		t.Fatalf("IPC and sidecar permits bypassed local cap: %v, elapsed %v", err, time.Since(start))
	}
	if _, live := node.leases.Current(sharedClient); live {
		t.Fatal("fallback created a lease")
	}
	// The same account's next large permit must queue at the hard local cap.
	permit, _ := pendingDemandTestPermit(t, ctx, node, 32*1024)
	if got := snapshotDemandTestRate(t, node); got == 0 || got > 800_000 {
		t.Fatalf("invalid degraded demand = %d", got)
	}
	if err := node.withSnapshot(ctx, "test", func(bandwidthexchange.Snapshot) error {
		applyDemandTestGrant(t, node, 0)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-permit:
		t.Fatalf("zero grant must keep the permit queued, got %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if err := node.withSnapshot(ctx, "test", func(bandwidthexchange.Snapshot) error {
		applyDemandTestGrant(t, node, 800_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-permit; err != nil {
		t.Fatalf("grant did not release the waiting permit: %v", err)
	}
}

func TestHealthyExchangeWithoutGrantDoesNotOpenLocalCap(t *testing.T) {
	node := startAutomaticDemandNode(t, mbps)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	permit, _ := pendingDemandTestPermit(t, ctx, node, 1)
	for range 8 {
		snapshotDemandTestRate(t, node)
		select {
		case err := <-permit:
			t.Fatalf("permit finished during policy confirmation: %v", err)
		case <-time.After(15 * time.Millisecond):
		}
	}
	cancel()
	if err := <-permit; !errors.Is(err, context.Canceled) {
		t.Fatalf("queued permit cancellation = %v", err)
	}
}

func TestRecoveredControllerStopsFallbackWhileConfirmingPolicy(t *testing.T) {
	node := startAutomaticDemandNode(t, mbps)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := node.Acquire(ctx, sharedClient, 1); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		snapshotDemandTestRate(t, node)
		time.Sleep(15 * time.Millisecond)
	}
	snapshotDemandTestRate(t, node)
	short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if err := node.Acquire(short, sharedClient, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("healthy policy wait retained unlimited fallback time: %v", err)
	}
}

func TestFallbackWithdrawAndCloseFenceQueuedPermits(t *testing.T) {
	for _, closeNode := range []bool{false, true} {
		node := startAutomaticDemandNode(t, 8_000)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		if err := node.Acquire(ctx, sharedClient, 1); err != nil {
			cancel()
			t.Fatal(err)
		}
		old, _ := pendingDemandTestPermit(t, ctx, node, bandwidth.MaxChunkBytes)
		want := bandwidthlease.ErrNoActiveLease
		if closeNode {
			want = errNodeClosed
			if err := node.Close(); err != nil {
				cancel()
				t.Fatal(err)
			}
		} else {
			installDemandIdentity(t, node, 8_000, "rotated")
		}
		if err := <-old; !errors.Is(err, want) {
			cancel()
			t.Fatalf("old local permit returned %v, want %v", err, want)
		}
		cancel()
	}
}

func TestDemandRateReductionRequeuesSameIdentity(t *testing.T) {
	node := startAutomaticDemandNode(t, 12_000)
	applyDemandTestGrant(t, node, 12_000)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	permit, _ := pendingDemandTestPermit(t, ctx, node, 512)
	installDemandIdentity(t, node, 8_000, "original")
	if got := snapshotDemandTestRate(t, node); got == 0 || got > 8_000 {
		t.Fatalf("reduction lost queued demand or kept the old limit: %d", got)
	}
	if err := node.withSnapshot(ctx, "test", func(bandwidthexchange.Snapshot) error {
		applyDemandTestGrant(t, node, 8_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-permit; err != nil {
		t.Fatalf("same account's transfer interrupted by reduction: %v", err)
	}
	old, _ := pendingDemandTestPermit(t, ctx, node, 32*1024)
	installDemandIdentity(t, node, 8_000, "rotated")
	if err := <-old; !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("changed credentials retained pending permit: %v", err)
	}
}

func TestRateReductionPreservesLiveZeroAndInvalidatesPendingChallenge(t *testing.T) {
	node := startAutomaticDemandNode(t, 12_000)
	applyDemandTestGrant(t, node, 0)
	old, err := node.leases.Issue(sharedClient)
	if err != nil {
		t.Fatal(err)
	}
	installDemandIdentity(t, node, 8_000, "original")
	if err := node.leases.Apply(bandwidthlease.Grant{Challenge: old, BitsPerSecond: 12_000}); !errors.Is(err, bandwidthlease.ErrInvalidGrant) {
		t.Fatalf("pending challenge survived a rate reduction: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if err := node.Acquire(ctx, sharedClient, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("rate reduction canceled the live zero decision: %v", err)
	}
}

func TestRotatingOneOfSeveralAliasesWithdrawsSharedWaiters(t *testing.T) {
	node := startAutomaticDemandNode(t, 12_000)
	install := func(credential string) {
		snapshot := bandwidthexchange.PolicySnapshot{
			NodeID: nodeA, Generation: testGeneration,
			Accounts: []bandwidthexchange.PolicyAccount{
				{
					Email: "first", ClientID: sharedClient, RequestedBitsPerSecond: 12_000,
					VLESSFingerprint: bandwidthexchange.CredentialFingerprint("vless", credential),
				},
				{
					Email: "second", ClientID: sharedClient, RequestedBitsPerSecond: 12_000,
					VLESSFingerprint: bandwidthexchange.CredentialFingerprint("vless", "second"),
				},
			},
		}
		state, err := node.buildPolicyState(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		node.mu.Lock()
		node.installPolicyLocked(state)
		node.mu.Unlock()
	}
	install("first")
	applyDemandTestGrant(t, node, 12_000)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	old, _ := pendingDemandTestPermit(t, ctx, node, 32*1024)
	install("rotated")
	if err := <-old; !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("old alias retained its permit: %v", err)
	}
}

func TestDemandPolicyReplacementCancelsOldPermit(t *testing.T) {
	node := startDemandTestNode(t, NodeConfig{
		automaticPolicy: &nodePolicyFile{directory: t.TempDir(), name: "policy.json"},
	})
	install := func(rate int64) {
		rates := make(map[string]int64)
		if rate > 0 {
			rates[sharedClient] = rate
		}
		node.installPolicyLocked(&nodePolicyState{rates: rates})
	}
	node.mu.Lock()
	install(12_000)
	node.mu.Unlock()
	applyDemandTestGrant(t, node, 12_000)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	oldPermit, oldState := pendingDemandTestPermit(t, ctx, node, 32*1024)
	node.mu.Lock()
	install(0)
	install(8_000)
	node.mu.Unlock()
	applyDemandTestGrant(t, node, 8_000)
	if err := <-oldPermit; !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("old permit survived policy recreation: %v", err)
	}
	if got := snapshotDemandTestRate(t, node); got != 0 || oldState.pending != 0 || oldState.pendingBytes != 0 {
		t.Fatalf("old permit polluted the replacement with demand %d", got)
	}
	newPermit, _ := pendingDemandTestPermit(t, ctx, node, 32*1024)
	if got := snapshotDemandTestRate(t, node); got != 8_000 {
		t.Fatalf("replacement permit demand = %d", got)
	}
	node.mu.Lock()
	install(4_000)
	node.mu.Unlock()
	if err := <-newPermit; !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("old permit survived reduction for a still-managed account: %v", err)
	}
	applyDemandTestGrant(t, node, 4_000)
	finalPermit, _ := pendingDemandTestPermit(t, ctx, node, 32*1024)
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-finalPermit; !errors.Is(err, errNodeClosed) || len(node.demand) != 0 {
		t.Fatalf("close returned %v, active demand states = %d", err, len(node.demand))
	}
}

func TestSinglePendingSaturatedFlowReachesCapAndReturnsToProbe(t *testing.T) {
	for _, capRate := range []int64{50_000, 100 * mbps} {
		var demand clientDemand
		now := time.Unix(10, 0)
		demand.pending, demand.pendingBytes = 1, 1
		probe := min(int64(demandProbeRate), capRate/32)
		if got := demand.request(now, capRate, 0, defaultDemandIdle); got != probe {
			t.Fatalf("initial sparse permit requested %d, want %d", got, probe)
		}
		demand.pendingBytes = 48 * 1024
		grant := demand.request(now, capRate, 0, defaultDemandIdle)
		if grant != min(int64(48*1024*8), capRate) {
			t.Fatalf("initial request for 48 KiB = %d, cap %d", grant, capRate)
		}
		for range 16 {
			demand.observeGrant(now, grant)
			admitDemandSample(&demand, now, grant)
			now = now.Add(time.Second)
			grant = demand.request(now, capRate, grant, defaultDemandIdle)
			if grant == capRate {
				break
			}
		}
		if grant != capRate {
			t.Fatalf("steady saturated flow requested %d, want %d", grant, capRate)
		}
		demand.pending, demand.pendingBytes = 0, 0
		now = now.Add(3 * time.Second)
		if got := demand.request(now, capRate, grant, defaultDemandIdle); got != probe {
			t.Fatalf("after two empty windows, request = %d, want %d", got, probe)
		}
	}
}

func admitDemandSample(demand *clientDemand, now time.Time, rate int64) {
	for remaining := int(rate / 8); remaining > 0; {
		size := min(remaining, bandwidth.MaxChunkBytes)
		demand.admit(now, size)
		remaining -= size
	}
}

func TestSteadyDemandReclaimsUnusedSharedGrants(t *testing.T) {
	const total int64 = 100 * mbps
	const slow int64 = 9 * mbps
	ids := []string{"fast", "slow-a", "slow-b"}
	grants := []int64{total/3 + 1, total / 3, total / 3}
	var demands [3]clientDemand
	now := time.Unix(10, 0)
	for i := range demands {
		demands[i].pending = 1
		demands[i].pendingBytes = 48 * 1024
	}
	// The slow nodes may have many simultaneous permits queued.
	demands[1].pending, demands[1].pendingBytes = 200, 200*48*1024
	step := func(offered [3]int64) {
		for i := range demands {
			demands[i].observeGrant(now, grants[i])
			admitDemandSample(&demands[i], now, min(grants[i], offered[i]))
		}
		now = now.Add(demandWindow)
		var contenders []nodeDemand
		for i := range demands {
			contenders = append(contenders, nodeDemand{ids[i], demands[i].request(now, total, grants[i], defaultDemandIdle)})
		}
		for i := range grants {
			grants[i] = fairShare(ids[i], total, contenders)
		}
		if grants[0]+grants[1]+grants[2] > total {
			t.Fatalf("shared total exceeded: %v", grants)
		}
	}
	for range 3 {
		step([3]int64{total, total, total})
	}
	for i := range 24 {
		step([3]int64{total, slow, slow})
		if i >= 11 && (grants[0] < 75*mbps || grants[1] > 12_500_000 || grants[2] > 12_500_000) {
			t.Fatalf("slow peers kept unused grants in window %d: %v", i+1, grants)
		}
	}
	for i := range 24 {
		step([3]int64{slow, total, total})
		if i >= 11 && (grants[0] > 12_500_000 || grants[1] < 40*mbps || grants[2] < 40*mbps) {
			t.Fatalf("previously slow peers did not regain grants in window %d: %v", i+1, grants)
		}
	}
}

func TestSteadyDemandReleasesUnusedNodeCap(t *testing.T) {
	const capRate int64 = 30 * mbps
	var demand clientDemand
	demand.pending, demand.pendingBytes = 100, 100*48*1024
	now := time.Unix(10, 0)
	grant := capRate
	for i := range 18 {
		demand.observeGrant(now, grant)
		admitDemandSample(&demand, now, min(grant, 7_500_000))
		now = now.Add(demandWindow)
		grant = demand.request(now, capRate, grant, defaultDemandIdle)
		if i >= 3 && (grant < 9*mbps || grant > 10*mbps) {
			t.Fatalf("window %d requested %d, want near 9.375 Mbps", i+1, grant)
		}
	}
	for range 12 {
		demand.observeGrant(now, grant)
		admitDemandSample(&demand, now, grant)
		now = now.Add(demandWindow)
		grant = demand.request(now, capRate, grant, defaultDemandIdle)
		if grant > capRate {
			t.Fatalf("request exceeded node cap: %d", grant)
		}
	}
	if grant != capRate {
		t.Fatalf("saturated node requested %d, want %d", grant, capRate)
	}
}

func TestSkippedDemandWindowAndGrantChangeDoNotReuseSaturation(t *testing.T) {
	const grant, capRate int64 = 10 * mbps, 100 * mbps
	var demand clientDemand
	demand.pending, demand.pendingBytes = 1, 48*1024
	now := time.Unix(10, 0)
	demand.observeGrant(now, grant)
	admitDemandSample(&demand, now, grant)
	now = now.Add(2 * demandWindow)
	if got := demand.request(now, capRate, grant, defaultDemandIdle); got > grant+grant/4 || demand.previous.permits != 0 || demand.older.permits == 0 {
		t.Fatalf("missing window reused saturation: demand=%d, state=%+v", got, demand)
	}
	admitDemandSample(&demand, now, grant)
	// A rate switch mid-window prevents attributing all its bytes to the new rate.
	demand.observeGrant(now.Add(demandWindow/2), grant/2)
	if got := demand.request(now.Add(demandWindow), capRate, grant/2, defaultDemandIdle); got > grant+grant/4 || demand.previous.grant != 0 {
		t.Fatalf("transition window reused saturation: demand=%d, state=%+v", got, demand)
	}
}

func TestRateSensitiveDemandRestoresUsefulGrantBeforeReclaiming(t *testing.T) {
	const initial int64 = 100 * mbps / 3
	const capRate int64 = 100 * mbps
	var demand clientDemand
	demand.pending, demand.pendingBytes = 1, 48*1024
	now := time.Unix(10, 0)
	grant, requested := initial, initial
	demand.observeGrant(now, grant)
	step := func(admitted func(int64) int64) {
		admitDemandSample(&demand, now, admitted(grant)/2)
		middle := now.Add(demandWindow / 2)
		grant = requested
		demand.observeGrant(middle, grant)
		admitDemandSample(&demand, middle, admitted(grant)/2)
		now = now.Add(demandWindow)
		requested = demand.request(now, capRate, grant, defaultDemandIdle)
	}
	// Establish two windows before testing the causal effect of an actual cut.
	sawCut, restored := false, false
	for range 16 {
		step(func(rate int64) int64 { return rate * 45 / 100 })
		if grant < initial {
			sawCut = true
		}
		if sawCut && grant == initial {
			restored = true
		}
		if restored && grant != initial {
			t.Fatalf("useful grant resumed collapsing at %d bps", grant)
		}
	}
	if !restored {
		t.Fatalf("loss after a granted cut was not restored: %d", grant)
	}
	for i := range 12 {
		step(func(rate int64) int64 { return min(rate, 9*mbps) })
		if i >= 4 && (grant < 9*mbps || grant > 12_500_000) {
			t.Fatalf("fixed 9 Mbps did not release stale recovery in window %d: %d", i+1, grant)
		}
	}
}

func TestSlowPollReductionWaitsForTwoWindowsAfterApplication(t *testing.T) {
	const high int64 = 100 * mbps
	const reduced int64 = 56_250_000
	node := startDemandTestNode(t, NodeConfig{ClientRates: map[string]int64{sharedClient: high}})
	applyDemandTestGrant(t, node, high)
	demand := &clientDemand{pending: 1, pendingBytes: 48 * 1024}
	node.demand[sharedClient] = demand
	var now time.Time
	node.now = func() time.Time { return now }
	at := func(second int64, milliseconds int64) time.Time {
		return time.Unix(second, int64(time.Millisecond)*milliseconds)
	}
	grant, nextGrant := high, high
	demand.observeGrant(at(5, 0), grant)
	var requested int64
	for second := int64(5); second <= 55; second++ {
		admitDemandSample(demand, at(second, 250), grant*45/100)
		if second < 9 || second%2 == 0 {
			continue
		}
		now = at(second, 550)
		if err := node.withSnapshot(t.Context(), "test", func(snapshot bandwidthexchange.Snapshot) error {
			if len(snapshot.Clients) != 1 {
				t.Fatalf("poll %d lost active demand: %+v", second, snapshot.Clients)
			}
			requested = snapshot.Clients[0].RequestedBitsPerSecond
			if grant != nextGrant {
				grant = nextGrant
				applyDemandTestGrant(t, node, grant)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		nextGrant = requested
		switch second {
		case 9, 11, 13:
			if requested != reduced {
				t.Fatalf("poll %d requested %d, want to hold trial at %d", second, requested, reduced)
			}
		case 15:
			if requested != high || grant != reduced {
				t.Fatalf("poll %d requested/applied %d/%d, want recovery %d/%d", second, requested, grant, high, reduced)
			}
		case 17:
			if grant != high {
				t.Fatalf("poll %d grant %d, want recovered grant %d", second, grant, high)
			}
		default:
			if grant < reduced || requested < reduced {
				t.Fatalf("subsequent trial compounded the rate cut at poll %d: %d/%d", second, requested, grant)
			}
		}
	}
}

func TestSnapshotMarksGrantInItsActualWindow(t *testing.T) {
	const high int64 = 100 * mbps
	node := startDemandTestNode(t, NodeConfig{ClientRates: map[string]int64{sharedClient: high}})
	applyDemandTestGrant(t, node, high)
	demand := &clientDemand{pending: 1, pendingBytes: 48 * 1024}
	node.demand[sharedClient] = demand
	window := time.Unix(10, 0)
	now := window.Add(demandWindow - time.Millisecond)
	node.now = func() time.Time { return now }
	demand.observeGrant(window, high)
	admitDemandSample(demand, window, 45*mbps)
	if err := node.withSnapshot(t.Context(), "test", func(bandwidthexchange.Snapshot) error {
		now = window.Add(demandWindow + time.Millisecond)
		applyDemandTestGrant(t, node, 56_250_000)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !demand.window.Equal(window.Add(demandWindow)) || demand.previous.grant != high || demand.current.grant != 0 {
		t.Fatalf("grant switch was attributed to the wrong window: %+v", demand)
	}
}

func TestIsolatedLargePermitDoesNotEnterPressure(t *testing.T) {
	for _, tc := range []struct {
		capRate int64
		probe   int64
		size    int
	}{
		{capRate: 50_000, probe: 50_000 / 32, size: 150},
		{capRate: 100 * mbps, probe: demandProbeRate, size: 6 * 1024},
	} {
		var demand clientDemand
		now := time.Unix(10, 0).Add(demandWindow - time.Nanosecond)
		demand.admit(now, tc.size)
		for _, offset := range []time.Duration{0, time.Nanosecond, demandWindow, 14 * demandWindow} {
			at := now.Add(offset)
			if offset == 14*demandWindow {
				demand.admit(at, tc.size)
			}
			if got := demand.request(at, tc.capRate, tc.probe, defaultDemandIdle); got != tc.probe {
				t.Fatalf("%d bps cap, isolated %d byte permit at %v requested %d, want %d", tc.capRate, tc.size, offset, got, tc.probe)
			}
		}
	}
}

func TestAdjacentOneBytePermitsCanReachLowCap(t *testing.T) {
	for capRate := int64(9); capRate <= 15; capRate++ {
		var demand clientDemand
		now := time.Unix(10, 0)
		const oneByteRate = 8
		if got := demand.request(now, capRate, 0, defaultDemandIdle); got != 0 {
			t.Fatalf("cold account at %d bps requested %d", capRate, got)
		}
		demand.observeGrant(now, oneByteRate)
		demand.admit(now, 1)
		if got := demand.request(now.Add(demandWindow), capRate, oneByteRate, defaultDemandIdle); got != oneByteRate {
			t.Fatalf("isolated byte at %d bps requested %d, want %d", capRate, got, oneByteRate)
		}
		now = now.Add(demandWindow)
		demand.admit(now, 1)
		now = now.Add(demandWindow)
		demand.pending, demand.pendingBytes = 1, 1
		if got := demand.request(now, capRate, oneByteRate, defaultDemandIdle); got != capRate {
			t.Fatalf("successive byte at %d bps requested %d, want full cap", capRate, got)
		}
		for range 3 {
			now = now.Add(demandWindow)
			demand.pending, demand.pendingBytes = 0, 0
			demand.admit(now, 1)
			demand.pending, demand.pendingBytes = 1, 1
			if got := demand.request(now, capRate, capRate, defaultDemandIdle); got != capRate {
				t.Fatalf("continued byte flow at %d bps requested %d, want full cap", capRate, got)
			}
		}
		demand.pending, demand.pendingBytes = 0, 0
		if got := demand.request(now.Add(3*demandWindow), capRate, capRate, defaultDemandIdle); got != 1 {
			t.Fatalf("idle warm probe at %d bps requested %d, want 1", capRate, got)
		}
	}
}
