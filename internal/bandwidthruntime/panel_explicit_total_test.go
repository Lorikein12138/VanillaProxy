package bandwidthruntime

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

type explicitTotalTestInventory struct{ testBandwidthInventory }

func (reader *explicitTotalTestInventory) ReadClientBandwidth(_ context.Context, id int) (ClientBandwidthPolicy, error) {
	for _, row := range reader.rows {
		if row.ID == id {
			return row.Policy, nil
		}
	}
	return ClientBandwidthPolicy{}, fmt.Errorf("unknown account %d", id)
}

func TestExplicitUnlimitedReplacesStaticAliasOverTLS(t *testing.T) {
	const alias, email, credential = "old-alias", "alias@example.test", "test-vless-credential"
	const untouchedID, untouchedEmail, untouchedCredential = "untouched-alias", "inherited@example.test", "other-vless-credential"
	const accountID, startupRate, nodeRate = 7, 100_000_000, 25_000_000
	const legacy = "legacy-peer"
	var loseSecondACK atomic.Bool
	var omitSecondReadiness atomic.Bool
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := automaticTestPanel(server.URL)
	cfg.panelClients = map[string]int{alias: accountID, untouchedID: accountID + 1}
	cfg.panelCanonicalIDs = map[int]string{accountID: alias, accountID + 1: untouchedID}
	startup := bandwidthlease.Limits{TotalBitsPerSecond: startupRate}
	cfg.limits[legacy] = panelPeerLimits{
		generation: testGeneration, panelNodeKey: "node:4", clients: map[string]bandwidthlease.Limits{alias: startup},
	}
	cfg.panelPeers["node:4"] = legacy
	const nodeC, thirdKey = "third-auto-node", "node:3"
	cfg.panelPeers[thirdKey] = nodeC
	cfg.limits[nodeC] = panelPeerLimits{generation: testGeneration, panelNodeKey: thirdKey, automaticPolicy: true}
	cfg.targets = append(cfg.targets, bandwidthexchange.Target{URL: server.URL + "/c/exchange", NodeID: nodeC, Generation: testGeneration})
	row := BandwidthAccount{ID: accountID, Email: email, Attachments: make(map[string]BandwidthAttachment)}
	other := BandwidthAccount{ID: accountID + 1, Email: untouchedEmail, Attachments: make(map[string]BandwidthAttachment)}
	leaves := make([]*PanelRuntime, 0, len(cfg.targets))
	nodeConfigs := make([]NodeConfig, 0, len(cfg.targets))
	for index, target := range cfg.targets {
		cfg.targets[index].Authorization = "Bearer test-root"
		cfg.targets[index].ClientIDs = map[string]struct{}{alias: {}, untouchedID: {}}
		peer := cfg.limits[target.NodeID]
		peer.clients = map[string]bandwidthlease.Limits{alias: startup, untouchedID: startup}
		cfg.limits[target.NodeID] = peer
		row.Attachments[peer.panelNodeKey] = testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", credential))
		other.Attachments[peer.panelNodeKey] = testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", untouchedCredential))
		config := NodeConfig{
			NodeID: target.NodeID, Generation: testGeneration, Authorize: authorizeTestRoot,
			ClientRates:     map[string]int64{alias: startupRate, untouchedID: startupRate},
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
	reader := &explicitTotalTestInventory{testBandwidthInventory{rows: []BandwidthAccount{row, other}}}
	auto, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	panel := &PanelRuntime{policyConfig: cfg, automaticPolicy: auto}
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
	if rate, legacyNodes := panel.ClientBandwidthStartupLimits(accountID); rate != startupRate || !slices.Equal(legacyNodes, []string{"node:4"}) {
		t.Fatalf("startup settings = %d, %v", rate, legacyNodes)
	}
	for i, leaf := range leaves {
		publish(i, true)
		challenge, err := leaf.node.leases.Issue(alias)
		if err != nil {
			t.Fatal(err)
		}
		if err := leaf.node.leases.Apply(bandwidthlease.Grant{Challenge: challenge, BitsPerSecond: startupRate}); err != nil {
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
	if auto.readyForLegacy(alias) {
		t.Fatal("legacy renewal advanced before all changed peers acknowledged")
	}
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
			t.Fatal("other historical alias lost inherited cap")
		}
		if _, active := leaf.node.leases.Current(alias); active {
			t.Fatal("previous metered lease survived unmetered install")
		}
		if _, eligible := auto.resolveLimits(ctx, cfg.targets[i].NodeID, testGeneration, alias); eligible {
			t.Fatal("automatic node renewed an empty ID as a static alias")
		}
	}
	if limits, eligible := cfg.resolveLimits(ctx, legacy, testGeneration, alias, reader); !auto.readyForLegacy(alias) || !eligible || limits != startup {
		t.Fatalf("detached legacy alias lost its startup cap: %+v, eligible=%t", limits, eligible)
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
	if cold.readyForLegacy(alias) {
		t.Fatal("restarted authority renewed before reading and confirming the committed policy")
	}
	for i := range leaves {
		if _, ready, err := cold.prepare(ctx, cfg.targets[i]); !ready || err != nil {
			t.Fatalf("restarted authority failed to confirm peer %d: %v", i+1, err)
		}
	}
	if _, eligible := cold.resolveLimits(ctx, nodeA, testGeneration, alias); eligible || !cold.readyForLegacy(alias) {
		t.Fatal("restarted authority confused the automatic and legacy alias policies")
	}

	reader.rows[0].Policy.NodeBitsPerSecond = map[string]int64{firstBandwidthKey: nodeRate}
	publish(0, true)
	if limits, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); !eligible || limits.NodeBitsPerSecond != nodeRate || limits.TotalBitsPerSecond != startupRate {
		t.Fatalf("node-only cap was not retained after removing the total: %+v, eligible=%t", limits, eligible)
	}
	if _, eligible := auto.resolveLimits(ctx, nodeB, testGeneration, alias); eligible {
		t.Fatal("node-only override reactivated a different automatic node's alias")
	}
	reader.rows[0].Policy = ClientBandwidthPolicy{}
	publish(0, true)
	if _, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); eligible {
		t.Fatal("restoring inheritance renewed before related policy acknowledgements")
	}
	publish(1, true)
	publish(2, true)
	if limits, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, alias); !eligible || limits != startup {
		t.Fatalf("inherited cap after recovery = %+v, eligible=%t", limits, eligible)
	}
}

func TestMixedUnlimitedKeepsLegacyGrantShare(t *testing.T) {
	const accountID, alias = 7, "old-alias"
	const startupRate, autoRequest = 100 * mbps, 200 * mbps
	row := capacityTestAccount(accountID, 0)
	row.Policy = ClientBandwidthPolicy{
		TotalMode: BandwidthTotalUnlimited, NodeBitsPerSecond: map[string]int64{firstBandwidthKey: autoRequest},
	}
	cfg := automaticTestPanel("https://example.test")
	cfg.panelCanonicalIDs = map[int]string{accountID: alias}
	cfg.panelClients = map[string]int{alias: accountID}
	cfg.limits[nodeB] = panelPeerLimits{
		generation: testGeneration, panelNodeKey: secondBandwidthKey,
		clients: map[string]bandwidthlease.Limits{alias: {TotalBitsPerSecond: startupRate}},
	}
	auto := &automaticAuthority{cfg: cfg, endpoints: map[string]string{nodeA: "https://example.test/a/policy"}}
	plan, err := auto.enrollment(row)
	if err != nil {
		t.Fatal(err)
	}
	if _, attached := row.Attachments[secondBandwidthKey]; attached {
		t.Fatal("fixture must retain a configured legacy alias without a DB attachment")
	}
	metered := plan.peers[nodeA]
	if metered.account.ClientID != alias || metered.account.RequestedBitsPerSecond != startupRate ||
		metered.limits != (bandwidthlease.Limits{TotalBitsPerSecond: startupRate, NodeBitsPerSecond: startupRate}) {
		t.Fatalf("automatic node's mixed policy = %+v", metered)
	}
	reader := &explicitTotalTestInventory{testBandwidthInventory{rows: []BandwidthAccount{row}}}
	legacy, eligible := cfg.resolveLimits(t.Context(), nodeB, testGeneration, alias, reader)
	if !eligible || legacy.TotalBitsPerSecond != startupRate {
		t.Fatalf("legacy limits = %+v, eligible=%t", legacy, eligible)
	}

	a, err := bandwidthlease.NewNode(nodeA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bandwidthlease.NewNode(nodeB)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	authority := bandwidthlease.NewAuthority(func() time.Time { return clock })
	clock = clock.Add(bandwidthlease.Retention)
	issue := func(node *bandwidthlease.Node, request int64, limits bandwidthlease.Limits, want int64) bandwidthlease.Grant {
		t.Helper()
		challenge, err := node.Issue(alias)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := authority.Issue(challenge, request, limits)
		if err != nil || grant.BitsPerSecond != want {
			t.Fatalf("grant for %s = %d, %v, want %d", challenge.NodeID, grant.BitsPerSecond, err, want)
		}
		return grant
	}
	apply := func(node *bandwidthlease.Node, grant bandwidthlease.Grant) {
		t.Helper()
		if err := node.Apply(grant); err != nil || !node.Applied(grant) {
			t.Fatalf("node failed to apply its grant: %v", err)
		}
	}
	apply(a, issue(a, autoRequest, metered.limits, startupRate))
	issue(b, startupRate, legacy, 0)
	contenders := []nodeDemand{
		{nodeID: nodeA, rate: cappedDemand(autoRequest, metered.limits)},
		{nodeID: nodeB, rate: cappedDemand(startupRate, legacy)},
	}
	aShare := fairShare(nodeA, metered.limits.TotalBitsPerSecond, contenders)
	bShare := fairShare(nodeB, legacy.TotalBitsPerSecond, contenders)
	if aShare != startupRate/2 || bShare != startupRate/2 {
		t.Fatalf("common total split = %d + %d", aShare, bShare)
	}
	reduced := issue(a, aShare, metered.limits, aShare)
	apply(a, reduced)
	// An applied reduction leaves the authority's old reservation intact until
	// the receipt arrives. The legacy peer cannot spend that capacity early.
	issue(b, startupRate, legacy, 0)
	if !authority.ConfirmApplied(reduced) {
		t.Fatal("authority refused the actual application receipt")
	}
	apply(b, issue(b, bShare, legacy, bShare))
	apply(a, issue(a, autoRequest, metered.limits, aShare))
	currentA, okA := a.Current(alias)
	currentB, okB := b.Current(alias)
	if !okA || !okB || currentA.BitsPerSecond+currentB.BitsPerSecond != startupRate {
		t.Fatalf("automatic and legacy active grants = %d + %d", currentA.BitsPerSecond, currentB.BitsPerSecond)
	}
}
