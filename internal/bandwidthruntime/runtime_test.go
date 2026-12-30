package bandwidthruntime

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

func authorizeTestRoot(r *http.Request) (string, bool) {
	return "root", r.Header.Get("Authorization") == "Bearer test-root"
}

func TestAutomaticControllerSignalsOnlyActualOutages(t *testing.T) {
	for _, outage := range []string{"warmup", "inventory"} {
		t.Run(outage, func(t *testing.T) {
			node := startAutomaticDemandNode(t, mbps)
			node.activationWait = 2 * time.Second
			server := httptest.NewTLSServer(node.Handler())
			defer server.Close()
			clock := time.Now()
			authority := bandwidthlease.NewAuthority(func() time.Time { return clock })
			ids := map[string]struct{}{sharedClient: {}}
			inventoryFailed := outage == "inventory"
			if inventoryFailed {
				clock = clock.Add(bandwidthlease.Retention)
			}
			peer := RootTarget{
				Client: server.Client(),
				Target: bandwidthexchange.Target{
					URL: server.URL, NodeID: nodeA, Generation: testGeneration, Authorization: "Bearer test-root",
				},
				Prepare: func(context.Context, bandwidthexchange.Target) (map[string]struct{}, bool, error) {
					if inventoryFailed {
						return ids, false, errors.New("inventory unavailable")
					}
					return ids, true, nil
				},
				status: func(string) string {
					if inventoryFailed {
						return node.policy.state.digest + ".L"
					}
					return ""
				},
			}
			poller, err := NewPoller(authority, []RootTarget{peer}, func(context.Context, string, string, string) (bandwidthlease.Limits, bool) {
				return bandwidthlease.Limits{TotalBitsPerSecond: 100_000}, true
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			done, _ := pendingDemandTestPermit(t, ctx, node, 1)
			if err := poller.Poll(ctx, nodeA); err == nil {
				t.Fatal("outage not reported to the poller")
			}
			if err := <-done; err != nil {
				t.Fatalf("outage delayed a locally verified permit: %v", err)
			}
			inventoryFailed = false
			clock = clock.Add(bandwidthlease.Retention)
			for range 2 {
				if err := poller.Poll(ctx, nodeA); err != nil {
					t.Fatal(err)
				}
			}
			if grant, ok := node.leases.Current(sharedClient); !ok || grant.BitsPerSecond != 100_000 {
				t.Fatalf("shared grant was not restored: %+v, %t", grant, ok)
			}
		})
	}
}

func TestFailedPolicyPublicationDoesNotReopenWithdrawnAccount(t *testing.T) {
	node := startAutomaticDemandNode(t, mbps)
	node.activationWait = 300 * time.Millisecond
	first, second := capacityTestAccount(1, mbps), capacityTestAccount(2, mbps)
	mux := http.NewServeMux()
	mux.Handle("/a/exchange", node.Handler())
	var reject atomic.Bool
	mux.HandleFunc("/a/policy", func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		snapshot, err := bandwidthexchange.ReadPolicySnapshot(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state, err := node.buildPolicyState(snapshot)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		node.mu.Lock()
		node.installPolicyLocked(state)
		node.mu.Unlock()
		_, _ = w.Write([]byte(`{"digest":"` + snapshot.Digest() + `","ready_emails":["` + first.Email + `","` + second.Email + `"]}`))
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := automaticTestPanel(server.URL)
	cfg.targets = cfg.targets[:1]
	cfg.targets[0].Authorization = "Bearer test-root"
	reader := &testBandwidthInventory{rows: []BandwidthAccount{first, second}}
	auto, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	poller, err := NewPoller(bandwidthlease.NewAuthority(nil), []RootTarget{{
		Target: cfg.targets[0], Client: server.Client(), Prepare: auto.prepare, status: auto.exchangeStatus,
	}}, auto.resolveLimits)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := poller.Poll(ctx, nodeA); err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	count := len(node.clientRates)
	node.mu.Unlock()
	if count != 2 {
		t.Fatal("initial policy was not installed")
	}
	reader.rows = reader.rows[1:]
	reject.Store(true)
	if err := poller.Poll(ctx, nodeA); err == nil {
		t.Fatal("failed policy publication was not reported")
	}
	if err := node.Acquire(ctx, bandwidthDatabaseID(1), 1); !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("withdrawn identity after failed publication = %v", err)
	}
	if err := node.Acquire(ctx, bandwidthDatabaseID(2), 1); err != nil {
		t.Fatalf("unrelated authorized identity after failed publication = %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := startDemandTestNode(t, NodeConfig{automaticPolicy: &node.policy.file, ActivationWait: 50 * time.Millisecond})
	if err := restarted.Acquire(ctx, bandwidthDatabaseID(1), 1); !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
		t.Fatalf("restart resurrected a withdrawn account: %v", err)
	}
	if err := restarted.Acquire(ctx, bandwidthDatabaseID(2), 1); err != nil {
		t.Fatalf("restart during outage dropped an unrelated verified account: %v", err)
	}
	if err := restarted.withSnapshot(ctx, "test", func(s bandwidthexchange.Snapshot) error {
		s.ReportStatus(restarted.policy.state.digest + ".LW")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{bandwidthDatabaseID(1), bandwidthDatabaseID(2)} {
		if err := restarted.Acquire(ctx, id, 1); !errors.Is(err, bandwidthlease.ErrNoActiveLease) {
			t.Fatalf("continued outage lost a withdrawal after restart: %v", err)
		}
	}
	snapshot := restarted.policy.state.snapshot
	snapshot.Accounts = slices.Clone(snapshot.Accounts)
	snapshot.Accounts[0].RequestedBitsPerSecond /= 2
	state, err := restarted.buildPolicyState(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := restarted.applyPolicy(ctx, snapshot, state); err != nil || !changed {
		t.Fatalf("full policy did not reactivate withdrawn bindings: changed=%t err=%v", changed, err)
	}
	lookup := (&PanelRuntime{node: restarted}).AutomaticAccountLookup()
	if id, ok := lookup("vless", first.Email, first.Email); !ok || id != bandwidthDatabaseID(1) {
		t.Fatal("full publication did not restore the original account")
	}
}

func TestManagedTrafficStopsAfterControllerIsUnreachable(t *testing.T) {
	t.Parallel()
	rates := map[string]int64{"managed": mbps}
	node, err := StartNode(NodeConfig{
		NodeID: "node-1", Generation: "gen-1", ClientRates: rates, Authorize: authorizeTestRoot,
		DemandIdle: 12 * time.Second, ActivationWait: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	rates["unknown"] = 40_000

	child, err := bandwidthipc.Dial(node.IPCInfo())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Close() })
	server := httptest.NewTLSServer(node.Handler())
	t.Cleanup(server.Close)

	var clockOffset time.Duration
	authority := bandwidthlease.NewAuthority(func() time.Time { return time.Now().Add(clockOffset) })
	clockOffset = bandwidthlease.Retention
	const capRate = 20_000
	limits := func(_ context.Context, nodeID, generation, clientID string) (bandwidthlease.Limits, bool) {
		return bandwidthlease.Limits{TotalBitsPerSecond: capRate}, nodeID == "node-1" && generation == "gen-1" && clientID == "managed"
	}
	poller, err := NewPoller(authority, []RootTarget{{
		Client: server.Client(),
		Target: bandwidthexchange.Target{
			URL: server.URL, NodeID: "node-1", Generation: "gen-1", Authorization: "Bearer test-root",
			ClientIDs: map[string]struct{}{"managed": {}},
		},
	}}, limits)
	if err != nil {
		t.Fatal(err)
	}

	if err := child.Acquire(t.Context(), "unknown", 1); err == nil {
		t.Fatal("unknown client received a permit")
	}
	if err := poller.Poll(t.Context(), "node-1"); err != nil || len(poller.peers["node-1"].grants) != 0 {
		t.Fatalf("poll with nobody eligible prepared a grant: %v", err)
	}

	runContext, stop := context.WithCancel(t.Context())
	defer stop()
	completed := make(chan error, 1)
	failed := make(chan error, 1)
	go func() {
		completed <- poller.Run(runContext, 100*time.Millisecond, func(_ string, err error) {
			select {
			case failed <- err:
			default:
			}
		})
	}()
	if err := child.Acquire(t.Context(), "managed", 1); err != nil {
		t.Fatalf("managed request could not obtain a grant after two HTTPS polls: %v", err)
	}
	if grant, ok := node.leases.Current("managed"); !ok || grant.BitsPerSecond != capRate {
		t.Fatalf("lease = %+v, %v; want root cap %d", grant, ok, capRate)
	}

	server.Close()
	select {
	case <-failed:
	case <-time.After(3 * time.Second):
		t.Fatal("controller did not detect the unreachable node")
	}
	stop()
	select {
	case err := <-completed:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("controller cancellation = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("controller did not stop")
	}
	if err := child.Acquire(t.Context(), "managed", 1); err != nil {
		t.Fatalf("unreachable controller prematurely revoked delivered lease: %v", err)
	}

	// Exercise the real node timer while leaving the local child connection up.
	wait, cancel := context.WithTimeout(t.Context(), bandwidthlease.Lifetime+3*time.Second)
	defer cancel()
	ticks := time.NewTicker(500 * time.Millisecond)
	defer ticks.Stop()
	for {
		select {
		case <-wait.Done():
			t.Fatal("local IPC still had a live lease beyond its challenge deadline")
		case <-ticks.C:
			if _, active := node.leases.Current("managed"); active {
				continue
			}
			if err := child.Acquire(wait, "managed", 1); err == nil {
				t.Fatal("IPC permitted traffic after lease expiry")
			}
			return
		}
	}
}

func TestCloseDisablesAlreadyMountedEndpoint(t *testing.T) {
	node, err := StartNode(NodeConfig{
		NodeID: "node-1", Generation: "gen-1", ClientRates: map[string]int64{"managed": 10_000},
		Authorize: authorizeTestRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	server := httptest.NewTLSServer(node.Handler())
	t.Cleanup(server.Close)
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	target := bandwidthexchange.Target{
		URL: server.URL, NodeID: "node-1", Generation: "gen-1", Authorization: "Bearer test-root",
	}
	if _, err := bandwidthexchange.Exchange(t.Context(), server.Client(), target, nil); err == nil {
		t.Fatal("closed runtime still exchanged leases")
	}
}
