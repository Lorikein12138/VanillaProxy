package bandwidthruntime

import (
	"net/http"
	"strings"
	"testing"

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
