package bandwidthruntime

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

func TestPanelBandwidthPolicyBindings(t *testing.T) {
	const endpoint = "https://example.test/exchange"
	for _, test := range []struct {
		name     string
		key      string
		bindings string
		local    bool
		accepted bool
	}{
		{"identity without a static account", "node:7", `{"old-alias":17}`, false, true},
		{"generated identity of same account", "node:7", `{"panel-db:17":17}`, false, true},
		{"generated identity collision", "node:7", `{"panel-db:18":17}`, false, false},
		{"invalid generated identity", "node:7", `{"panel-db:017":17}`, false, false},
		{"duplicate account aliases", "node:7", `{"old-alias":17,"other-alias":17}`, false, false},
		{"invalid alias", "node:7", `{" old-alias":17}`, false, false},
		{"invalid persistent ID", "node:7", `{"old-alias":0}`, false, false},
		{"local role", "local", "{}", true, true},
		{"missing local role", "local", "{}", false, false},
		{"invalid direct node key", "node:007", "{}", false, false},
		{"invalid GUID", "guid:", "{}", false, false},
		{"descendant is not a direct peer", "via:7:3", "{}", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"authority":{"panelClients":` + test.bindings + `,"nodes":[` + testPanelPeer("node-a", endpoint, test.key) + `]}`
			if test.local {
				body += `,"node":` + testPanelNode
			}
			path, _ := writePanelTestConfig(t, body+"}", testPanelToken)
			cfg, err := LoadPanelConfig(path)
			if (err == nil && cfg != nil) != test.accepted {
				t.Fatalf("configuration = %v, %v; accepted = %t", cfg, err, test.accepted)
			}
		})
	}
}

func TestPanelConfigRejectsLegacyPolicy(t *testing.T) {
	peer := testPanelPeer("node-a", "https://example.test/exchange", "node:7")
	for _, test := range []struct{ name, body, message string }{
		{"static node", `{"node":` + strings.TrimSuffix(testPanelNode, "}") + `,"accounts":{"private-email":{"id":"private-alias","requestedBitsPerSecond":5000}}}}`, "node.accounts"},
		{"node without automatic policy", `{"node":` + strings.Replace(testPanelNode, `,"automaticPolicyFile":"policy.json"`, "", 1) + "}", "automaticPolicyFile"},
		{"static authority limits", "{" + testPanelAuthority(strings.TrimSuffix(peer, "}")+`,"clients":{"private-alias":{"totalBitsPerSecond":5000}}}`) + "}", "authority.nodes[0].clients"},
		{"nonautomatic authority", "{" + testPanelAuthority(strings.Replace(peer, "true", "false", 1)) + "}", "automaticPolicy: true"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, _ := writePanelTestConfig(t, test.body, testPanelToken)
			if _, err := LoadPanelConfig(path); err == nil || !strings.Contains(err.Error(), test.message) || strings.Contains(err.Error(), "private-") {
				t.Fatalf("unexpected migration error: %v", err)
			}
		})
	}
	peer = strings.TrimSuffix(peer, "}") + `,"clients":{}}`
	node := strings.TrimSuffix(testPanelNode, "}") + `,"accounts":{}}`
	path, _ := writePanelTestConfig(t, "{\"node\":"+node+","+testPanelAuthority(peer)+"}", testPanelToken)
	if _, err := LoadPanelConfig(path); err != nil {
		t.Fatalf("migration left empty static sections: %v", err)
	}
}

func TestAutomaticBandwidthPolicyPhysicalGUIDBinding(t *testing.T) {
	const key = "guid:physical-a"
	peer := testPanelPeer("node-a", "https://example.test/exchange", key)
	path, _ := writePanelTestConfig(t, `{"authority":{"panelClients":{"canonical-a":17},"nodes":[`+peer+`]}}`, testPanelToken)
	cfg, err := LoadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := startAutomaticAuthority(cfg, &testBandwidthInventory{}, &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	row := BandwidthAccount{
		ID: 17, Email: "physical@example.test", Policy: ClientBandwidthPolicy{TotalBitsPerSecond: 6000, NodeBitsPerSecond: map[string]int64{key: 1500}},
		Attachments: map[string]BandwidthAttachment{key: testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", "credential"))},
	}
	plan, err := a.enrollment(row)
	account := plan.peers["node-a"]
	if err != nil || account.account.ClientID != "canonical-a" || account.limits != (bandwidthlease.Limits{TotalBitsPerSecond: 6000, NodeBitsPerSecond: 1500}) {
		t.Fatalf("physical peer enrollment = %+v, %v", plan, err)
	}
}

func TestDetachedBandwidthAccountPendingUntilPeerConfirmsRemoval(t *testing.T) {
	row := BandwidthAccount{ID: 17, Email: "detached@example.test"}
	for _, test := range []struct {
		name    string
		ack     acknowledgedBandwidthPolicy
		pending bool
	}{
		{"previous account", acknowledgedBandwidthPolicy{accounts: map[int]enrolledAccount{17: {account: bandwidthexchange.PolicyAccount{Email: row.Email}}}}, true},
		{"previous email", acknowledgedBandwidthPolicy{emailIDs: map[string]int{row.Email: 18}}, true},
		{"uncertain account", acknowledgedBandwidthPolicy{uncertain: map[int]struct{}{17: {}}}, true},
		{"uncertain email", acknowledgedBandwidthPolicy{uncertainEmails: map[string]struct{}{row.Email: {}}}, true},
		{"confirmed absent", acknowledgedBandwidthPolicy{clientIDs: map[string]struct{}{}}, false},
		{"never attached", acknowledgedBandwidthPolicy{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			panel := &PanelRuntime{automaticPolicy: &automaticAuthority{
				cfg: &PanelConfig{}, endpoints: map[string]string{"node-a": "unused"},
				desired: map[int]automaticEnrollment{row.ID: {email: row.Email}},
				ack:     map[string]acknowledgedBandwidthPolicy{"node-a": test.ack},
			}}
			if available, pending := panel.ClientBandwidthPolicyStatus(row); available || pending != test.pending {
				t.Fatalf("available=%t pending=%t, want false/%t", available, pending, test.pending)
			}
		})
	}
}

func TestNodeOnlyBandwidthStatusIgnoresUncappedUnmanagedAttachment(t *testing.T) {
	const id = 17
	const email = "node-only@example.test"
	const uncapped = "node:99"
	attachment := testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", "credential"))
	auto := &automaticAuthority{
		cfg:       &PanelConfig{panelPeers: map[string]string{firstBandwidthKey: nodeA}},
		endpoints: map[string]string{nodeA: "unused"},
	}
	panel := &PanelRuntime{automaticPolicy: auto}
	row := BandwidthAccount{
		ID: id, Email: email,
		Attachments: map[string]BandwidthAttachment{firstBandwidthKey: attachment, uncapped: attachment},
		Policy:      ClientBandwidthPolicy{NodeBitsPerSecond: map[string]int64{firstBandwidthKey: 1500}},
	}
	plan, err := auto.enrollment(row)
	if err != nil {
		t.Fatal(err)
	}
	wanted := plan.peers[nodeA]
	if wanted.limits.NodeBitsPerSecond != 1500 {
		t.Fatalf("configured peer did not receive the node cap: %+v", wanted.limits)
	}
	auto.desired = map[int]automaticEnrollment{id: plan}
	auto.ack = map[string]acknowledgedBandwidthPolicy{nodeA: {
		accounts:    map[int]enrolledAccount{id: wanted},
		clientIDs:   map[string]struct{}{wanted.account.ClientID: {}},
		readyEmails: map[string]struct{}{email: {}},
		current:     true,
	}}
	if available, pending := panel.ClientBandwidthPolicyStatus(row); !available || pending {
		t.Errorf("confirmed per-node cap: available=%t pending=%t, want true/false", available, pending)
	}
	peer := &rootPeer{}
	authorityTime := time.Now()
	panel.poller = &Poller{
		authority: bandwidthlease.NewAuthority(func() time.Time { return authorityTime }),
		peers:     map[string]*rootPeer{nodeA: peer},
	}
	fresh := time.Now()
	peer.lastLeaseExchange.Store(&leaseExchangeReceipt{at: fresh})
	if available, pending := panel.ClientBandwidthPolicyStatus(row); available || !pending {
		t.Errorf("warming lease authority: available=%t pending=%t, want false/true", available, pending)
	}
	authorityTime = authorityTime.Add(bandwidthlease.Retention)
	expired := time.Now().Add(-bandwidthlease.Lifetime)
	peer.lastLeaseExchange.Store(&leaseExchangeReceipt{at: expired})
	if available, pending := panel.ClientBandwidthPolicyStatus(row); available || !pending {
		t.Errorf("expired lease exchange: available=%t pending=%t, want false/true", available, pending)
	}
	peer.lastLeaseExchange.Store(&leaseExchangeReceipt{at: fresh})
	if available, pending := panel.ClientBandwidthPolicyStatus(row); !available || pending {
		t.Errorf("recovered lease exchange: available=%t pending=%t, want true/false", available, pending)
	}
	row.Policy.NodeBitsPerSecond[uncapped] = 500
	if available, pending, unavailable := panel.ClientBandwidthPolicyReadiness(row); available || pending || !slices.Equal(unavailable, []string{uncapped}) {
		t.Errorf("unmanaged capped node: available=%t pending=%t unavailable=%v", available, pending, unavailable)
	}
	delete(row.Policy.NodeBitsPerSecond, uncapped)
	row.Policy.TotalBitsPerSecond = 2000
	shared, err := auto.enrollment(row)
	if err != nil || shared.available || len(shared.peers) != 1 || shared.peers[nodeA].account.RequestedBitsPerSecond != 1500 {
		t.Fatalf("positive total lost a supported peer or hid an attachment gap: %+v, %v", shared, err)
	}
	if available, pending, unavailable := panel.ClientBandwidthPolicyReadiness(row); available || !pending || !slices.Equal(unavailable, []string{uncapped}) {
		t.Errorf("updated shared cap needs confirmation: available=%t pending=%t unavailable=%v", available, pending, unavailable)
	}
	auto.ack[nodeA] = acknowledgedBandwidthPolicy{
		accounts: map[int]enrolledAccount{id: shared.peers[nodeA]}, clientIDs: map[string]struct{}{wanted.account.ClientID: {}},
		readyEmails: map[string]struct{}{email: {}}, current: true,
	}
	if available, pending, unavailable := panel.ClientBandwidthPolicyReadiness(row); available || pending || !slices.Equal(unavailable, []string{uncapped}) {
		t.Errorf("after healthy peer acknowledgement: available=%t pending=%t unavailable=%v", available, pending, unavailable)
	}
}

func TestPolicyRefreshCoalescesWithoutLosingChangesDuringPublish(t *testing.T) {
	p := &Poller{peers: map[string]*rootPeer{
		nodeA: {refresh: make(chan struct{}, 1)},
		nodeB: {refresh: make(chan struct{}, 1)},
	}}
	panel := &PanelRuntime{poller: p}
	for range 100 {
		panel.RequestPolicyRefresh()
	}
	for id, peer := range p.peers {
		if len(peer.refresh) != 1 {
			t.Fatalf("peer %s missed a commit or queued duplicates", id)
		}
		<-peer.refresh
	}
	panel.RequestPolicyRefresh()
	for id, peer := range p.peers {
		if len(peer.refresh) != 1 {
			t.Fatalf("peer %s lost the next publication", id)
		}
	}
}

func TestUnlimitedPolicyReportsMissingCoverageByPhysicalNode(t *testing.T) {
	auto := &automaticAuthority{
		cfg:       &PanelConfig{panelPeers: map[string]string{firstBandwidthKey: nodeA}},
		endpoints: map[string]string{nodeA: "unused"},
	}
	panel := &PanelRuntime{automaticPolicy: auto}
	attach := testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", "credential"))
	row := BandwidthAccount{
		ID: 22, Email: "coverage@example.test",
		Attachments: map[string]BandwidthAttachment{firstBandwidthKey: attach, "node:8": attach},
	}
	if _, _, missing := panel.ClientBandwidthPolicyReadiness(row); !slices.Equal(missing, []string{"node:8"}) {
		t.Fatalf("unlimited membership lost peer coverage: %v", missing)
	}
}
