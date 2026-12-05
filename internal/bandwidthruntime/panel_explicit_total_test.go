package bandwidthruntime

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

func TestExplicitUnlimitedRevokesAliasedLeasesOverTLS(t *testing.T) {
	const alias, email, credential = "old-alias", "alias@example.test", "test-vless-credential"
	const untouchedID, untouchedEmail, untouchedCredential = "untouched-alias", "inherited@example.test", "other-vless-credential"
	const accountID, totalRate, nodeRate = 7, 100_000_000, 25_000_000
	var loseSecondACK atomic.Bool
	var omitSecondReadiness atomic.Bool
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := automaticTestPanel(server.URL)
	cfg.panelCanonicalIDs = map[int]string{accountID: alias, accountID + 1: untouchedID}
	capped := bandwidthlease.Limits{TotalBitsPerSecond: totalRate}
	const nodeC, thirdKey = "third-auto-node", "node:3"
	cfg.panelPeers[thirdKey] = nodeC
	cfg.peerGenerations[nodeC] = testGeneration
	cfg.targets = append(cfg.targets, bandwidthexchange.Target{URL: server.URL + "/c/exchange", NodeID: nodeC, Generation: testGeneration})
	row := BandwidthAccount{ID: accountID, Email: email, Policy: ClientBandwidthPolicy{TotalBitsPerSecond: totalRate}, Attachments: make(map[string]BandwidthAttachment)}
	other := BandwidthAccount{ID: accountID + 1, Email: untouchedEmail, Policy: ClientBandwidthPolicy{TotalBitsPerSecond: totalRate}, Attachments: make(map[string]BandwidthAttachment)}
	leaves := make([]*PanelRuntime, 0, len(cfg.targets))
	nodeConfigs := make([]NodeConfig, 0, len(cfg.targets))
	for index, target := range cfg.targets {
		cfg.targets[index].Authorization = "Bearer test-root"
		key := []string{firstBandwidthKey, secondBandwidthKey, thirdKey}[index]
		row.Attachments[key] = testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", credential))
		other.Attachments[key] = testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", untouchedCredential))
		config := NodeConfig{
			NodeID: target.NodeID, Generation: testGeneration, Authorize: authorizeTestRoot,
			automaticPolicy: &nodePolicyFile{directory: t.TempDir(), name: "policy.json"},
		}
		node, err := StartNode(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = node.Close() })
		leaf := &PanelRuntime{node: node}
		leaves = append(leaves, leaf)
		nodeConfigs = append(nodeConfigs, config)
		handler := leaf.PolicyHandler(func(_ context.Context, install func() (bool, error)) (XrayPolicyLiveAccounts, error) {
			if _, err := install(); err != nil {
				return nil, err
			}
			node.mu.Lock()
			defer node.mu.Unlock()
			live := make(XrayPolicyLiveAccounts)
			if index != 1 || !omitSecondReadiness.Load() {
				for email, account := range node.policy.state.accounts {
					live[email] = account.bindings
				}
			}
			return live, nil
		})
		mux.HandleFunc(fmt.Sprintf("/%c/policy", 'a'+index), func(w http.ResponseWriter, r *http.Request) {
			if index == 1 && loseSecondACK.Load() {
				handler.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(w, r)
		})
	}
	reader := &testBandwidthInventory{rows: []BandwidthAccount{row, other}}
	auto, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	panel := &PanelRuntime{automaticPolicy: auto}
	ctx := t.Context()
	publish := func(index int, success bool) {
		t.Helper()
		_, ready, err := auto.prepare(ctx, cfg.targets[index])
		if ready != success || (err == nil) != success {
			t.Fatalf("peer %d acknowledgement ready=%t, err=%v", index+1, ready, err)
		}
	}
	checkStatus := func(available, pending bool) {
		t.Helper()
		if gotAvailable, gotPending := panel.ClientBandwidthPolicyStatus(reader.rows[0]); gotAvailable != available || gotPending != pending {
			t.Fatalf("status = %t/%t, want %t/%t", gotAvailable, gotPending, available, pending)
		}
	}
	for i, leaf := range leaves {
		publish(i, true)
		challenge, err := leaf.node.leases.Issue(alias)
		if err != nil {
			t.Fatal(err)
		}
		if err := leaf.node.leases.Apply(bandwidthlease.Grant{Challenge: challenge, BitsPerSecond: totalRate}); err != nil {
			t.Fatal(err)
		}
	}
	checkStatus(true, false)
	reader.rows[0].Policy = ClientBandwidthPolicy{TotalMode: BandwidthTotalUnlimited}
	checkStatus(false, true)
	publish(0, true)
	loseSecondACK.Store(true)
	publish(1, false)
	publish(2, true)
	checkStatus(false, true)
	loseSecondACK.Store(false)
	omitSecondReadiness.Store(true)
	publish(1, true)
	checkStatus(false, true)
	omitSecondReadiness.Store(false)
	publish(1, true)
	checkStatus(true, false)
	for i, leaf := range leaves {
		if id, allowed := leaf.AutomaticAccountLookup()("vless", email, credential); id != "" || !allowed {
			t.Fatalf("peer %d explicit policy = %q/%t", i+1, id, allowed)
		}
		if _, allowed := leaf.AutomaticAccountLookup()("vless", email, "different-credential"); allowed {
			t.Fatal("unlimited mode bypassed credential matching")
		}
		if id, allowed := leaf.AutomaticAccountLookup()("vless", untouchedEmail, untouchedCredential); id != untouchedID || !allowed {
			t.Fatal("the other historical alias lost its database cap")
		}
		if _, active := leaf.node.leases.Current(alias); active {
			t.Fatal("previous metered lease survived unmetered install")
		}
		if _, eligible := auto.resolveLimits(ctx, cfg.targets[i].NodeID, testGeneration, alias); eligible {
			t.Fatal("automatic node renewed an empty ID as a static alias")
		}
	}
	restarted, err := StartNode(nodeConfigs[0])
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if id, allowed := (&PanelRuntime{node: restarted}).AutomaticAccountLookup()("vless", email, credential); id != "" || !allowed {
		t.Fatal("restarted leaf did not load the durable explicit policy")
	}
	cold, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, eligible := cold.resolveLimits(ctx, nodeA, testGeneration, alias); eligible {
		t.Fatal("restarted authority renewed before reading and confirming the committed policy")
	}
	for i := range leaves {
		if _, ready, err := cold.prepare(ctx, cfg.targets[i]); !ready || err != nil {
			t.Fatalf("restarted authority failed to confirm peer %d: %v", i+1, err)
		}
	}
	if _, eligible := cold.resolveLimits(ctx, nodeA, testGeneration, alias); eligible {
		t.Fatal("restarted authority renewed an unlimited alias")
	}

	reader.rows[0].Policy.NodeBitsPerSecond = map[string]int64{firstBandwidthKey: nodeRate}
	publish(0, true)
	if limits, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); !eligible || limits.NodeBitsPerSecond != nodeRate || limits.TotalBitsPerSecond != math.MaxInt64 {
		t.Fatalf("node-only cap was not retained after removing the total: %+v, eligible=%t", limits, eligible)
	}
	if _, eligible := auto.resolveLimits(ctx, nodeB, testGeneration, alias); eligible {
		t.Fatal("node-only override reactivated a different automatic node's alias")
	}
	reader.rows[0].Policy = ClientBandwidthPolicy{TotalBitsPerSecond: totalRate}
	publish(0, true)
	if _, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); eligible {
		t.Fatal("restoring the database cap renewed before related policy acknowledgements")
	}
	publish(1, true)
	publish(2, true)
	if limits, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); !eligible || limits != capped {
		t.Fatalf("database cap after recovery = %+v, eligible=%t", limits, eligible)
	}
}
