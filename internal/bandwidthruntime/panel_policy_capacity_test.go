package bandwidthruntime

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec"
)

func capacityTestAccount(id int, rate int64) BandwidthAccount {
	email := fmt.Sprintf("client-%d@example.test", id)
	return BandwidthAccount{
		ID: id, Email: email, Policy: ClientBandwidthPolicy{TotalBitsPerSecond: rate},
		Attachments: map[string]BandwidthAttachment{
			firstBandwidthKey: testBandwidthAttachment("vless", bandwidthexchange.CredentialFingerprint("vless", email)),
		},
	}
}

func TestAutomaticCapacityKeepsConfirmedLeasesOverTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const stableID = "panel-db:1"
	const legacyID = "legacy-account"
	node, err := StartNode(NodeConfig{
		NodeID: nodeA, Generation: testGeneration, Authorize: authorizeTestRoot,
		automaticPolicy: &nodePolicyFile{directory: t.TempDir(), name: "policy.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	ipc, err := bandwidthipc.Dial(node.IPCInfo())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ipc.Close() })
	var omitReadiness atomic.Bool
	var acknowledgeFail atomic.Bool
	var badDigest atomic.Bool
	var posts atomic.Int32
	leaf := &PanelRuntime{node: node}
	policy := leaf.PolicyHandler(func(_ context.Context, install func() (bool, error)) (XrayPolicyLiveAccounts, error) {
		if _, err := install(); err != nil {
			return nil, err
		}
		live := make(XrayPolicyLiveAccounts)
		if !omitReadiness.Load() {
			node.mu.Lock()
			for email, account := range node.policy.state.accounts {
				live[email] = account.bindings
			}
			node.mu.Unlock()
		}
		return live, nil
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/a/exchange", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(wirecodec.InstanceHeader, "enrolled-process")
		node.Handler().ServeHTTP(w, r)
	})
	mux.HandleFunc("/a/policy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(wirecodec.InstanceHeader, "enrolled-process")
		posts.Add(1)
		if acknowledgeFail.Load() {
			// Simulate a leaf applying the candidate when its ACK is lost.
			policy.ServeHTTP(httptest.NewRecorder(), r)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if badDigest.Load() {
			recorder := httptest.NewRecorder()
			policy.ServeHTTP(recorder, r)
			ack, err := bandwidthexchange.ReadPolicyAck(recorder.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			ack.Digest = fmt.Sprintf("%064x", 0)
			_ = json.MarshalWrite(w, ack)
			return
		}
		policy.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := automaticTestPanel(server.URL)
	cfg.targets = cfg.targets[:1]
	cfg.targets[0].Authorization = "Bearer test-root"
	cfg.panelCanonicalIDs = map[int]string{2: legacyID}
	reader := &testBandwidthInventory{rows: []BandwidthAccount{capacityTestAccount(1, 96_000), capacityTestAccount(2, 96_000)}}
	auto, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	// Move past the cold authority holdoff without a real wait.
	clock := time.Now()
	authority := bandwidthlease.NewAuthority(func() time.Time { return clock })
	clock = clock.Add(bandwidthlease.Retention)
	root, err := NewPoller(authority,
		[]RootTarget{{Target: cfg.targets[0], Client: server.Client(), Prepare: auto.prepare}}, auto.resolveLimits)
	if err != nil {
		t.Fatal(err)
	}
	poll := func() {
		t.Helper()
		if err := root.Poll(ctx, nodeA); err != nil {
			t.Fatal(err)
		}
	}
	panel := &PanelRuntime{automaticPolicy: auto, poller: root}
	if panel.BandwidthPeerReady(firstBandwidthKey, "enrolled-process") {
		t.Fatal("an endpoint without a policy acknowledgement passed admission")
	}
	poll()
	if !panel.BandwidthPeerReady(firstBandwidthKey, "enrolled-process") {
		t.Fatal("a live authenticated exchange did not admit its node")
	}
	if panel.BandwidthPeerMismatch(firstBandwidthKey, "") || !panel.BandwidthPeerMismatch(firstBandwidthKey, "another-panel") {
		t.Fatal("a missing heartbeat was confused with a verified process mismatch")
	}
	if panel.BandwidthPeerReady(firstBandwidthKey, "another-panel") {
		t.Fatal("policy acknowledgement from a different process passed admission")
	}
	auto.mu.Lock()
	restarted := auto.ack[nodeA]
	restarted.instance = "restarted"
	auto.ack[nodeA] = restarted
	auto.mu.Unlock()
	if panel.BandwidthPeerMismatch(firstBandwidthKey, "restarted") {
		t.Fatal("a pending grant from an old process was treated as a live conflict")
	}
	if panel.BandwidthPeerReady(firstBandwidthKey, "restarted") {
		t.Fatal("a restarted node reused the previous process lease exchange")
	}
	poll()
	permit := (testBandwidthPeer{id: nodeA, node: node, ipc: ipc}).startPermit(t, ctx, stableID)
	poll()
	poll()
	waitTestPermit(t, ctx, permit)
	oldGrant, ok := node.leases.Current(stableID)
	if !ok {
		t.Fatal("initial permit did not get a lease")
	}

	reader.rows[1] = capacityTestAccount(2, 48_000)
	for id := 3; id <= bandwidthexchange.MaxPolicyAccounts+1; id++ {
		reader.rows = append(reader.rows, capacityTestAccount(id, 0))
	}
	poll()
	poll()
	if grant, ok := node.leases.Current(stableID); !ok || grant.Challenge.Sequence <= oldGrant.Challenge.Sequence {
		t.Fatal("stable account did not renew during policy overload")
	}
	if got := root.peers[nodeA].grants; len(got) != 1 || got[0].Challenge.ClientID != stableID {
		t.Fatalf("unexpected grants after degradation: %v", got)
	}
	lookup := leaf.AutomaticAccountLookup()
	if _, allowed := lookup("vless", reader.rows[1].Email, reader.rows[1].Email); allowed {
		t.Fatal("downgraded account retained old policy")
	}
	if _, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, legacyID); eligible {
		t.Fatal("downgraded automatic account bypassed readiness through its wire alias")
	}
	if _, allowed := lookup("vless", reader.rows[2].Email, reader.rows[2].Email); allowed {
		t.Fatal("new unrestricted account entered the degraded policy")
	}
	if panel.BandwidthPeerReady(firstBandwidthKey, "enrolled-process") {
		t.Fatal("degraded policy admitted a new node")
	}
	if _, exists := auto.capacity[nodeA]; !exists {
		t.Fatal("successful fallback lost the independent capacity diagnostic")
	}
	omitReadiness.Store(true)
	poll()
	if len(root.peers[nodeA].grants) != 0 {
		t.Fatal("degraded peer renewed without live readiness")
	}
	omitReadiness.Store(false)
	badDigest.Store(true)
	if err := root.Poll(ctx, nodeA); err == nil {
		t.Fatal("verified TLS accepted an acknowledgement for the wrong policy")
	}
	badDigest.Store(false)
	acknowledgeFail.Store(true)
	if err := root.Poll(ctx, nodeA); err == nil {
		t.Fatal("failed acknowledgement was treated as ready")
	}
	if _, eligible := auto.resolveLimits(ctx, nodeA, testGeneration, stableID); eligible {
		t.Fatal("failed acknowledgement still permits a renewal")
	}
	acknowledgeFail.Store(false)
	cold, err := startAutomaticAuthority(cfg, reader, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	before := posts.Load()
	if _, ready, err := cold.prepare(ctx, cfg.targets[0]); ready || err == nil || posts.Load() != before {
		t.Fatal("over-limit cold authority sent a guessed policy")
	}
	reader.err = errors.New("inventory unavailable")
	if _, ready, err := auto.prepare(ctx, cfg.targets[0]); ready || err == nil || posts.Load() != before {
		t.Fatal("bad inventory produced a fallback policy")
	}
	reader.err = nil
	reader.rows = reader.rows[:2]
	poll()
	if _, exists := auto.capacity[nodeA]; exists {
		t.Fatal("full acknowledgement did not clear the capacity diagnostic")
	}
	if _, allowed := leaf.AutomaticAccountLookup()("vless", reader.rows[1].Email, reader.rows[1].Email); !allowed {
		t.Fatal("recovery did not publish the changed account")
	}
}

func TestBandwidthWriteCannotIntroduceUncoveredCap(t *testing.T) {
	cfg := automaticTestPanel("https://example.test")
	auto, err := startAutomaticAuthority(cfg, &testBandwidthInventory{}, &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	panel := &PanelRuntime{automaticPolicy: auto}
	row := capacityTestAccount(11, 0)
	const missing = "node:8"
	attachment := row.Attachments[firstBandwidthKey]
	row.Attachments[missing] = attachment
	if err := panel.ValidateBandwidthCoverage(nil, []BandwidthAccount{row}); err == nil {
		t.Fatal("an unpaired node was admitted while the account was unlimited")
	}
	existing := row
	row.Policy.NodeBitsPerSecond = map[string]int64{firstBandwidthKey: 100_000_000}
	if err := panel.ValidateBandwidthCoverage([]BandwidthAccount{existing}, []BandwidthAccount{row}); err != nil {
		t.Fatalf("independent cap on supported node: %v", err)
	}
	additional := capacityTestAccount(11, 0)
	additional.Attachments[missing] = BandwidthAttachment{Bindings: attachment.Bindings, InboundIDs: []int{72}}
	if err := panel.ValidateBandwidthCoverage([]BandwidthAccount{existing}, []BandwidthAccount{additional}); err == nil {
		t.Fatal("a second inbound reused an uncovered credential")
	}
	limited := row
	limited.Policy.TotalBitsPerSecond = 120_000_000
	if err := panel.ValidateBandwidthCoverage([]BandwidthAccount{row}, []BandwidthAccount{limited}); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("shared limit silently excluded an attached node: %v", err)
	}
	if err := panel.ValidateBandwidthCoverage([]BandwidthAccount{limited}, []BandwidthAccount{row}); err != nil {
		t.Fatalf("repair must stay possible: %v", err)
	}
	covered := capacityTestAccount(11, 120_000_000)
	if err := panel.ValidateBandwidthCoverage([]BandwidthAccount{covered}, []BandwidthAccount{limited}); err == nil {
		t.Fatal("new unmanaged inbound bypassed the existing shared limit")
	}
	covered.Attachments[firstBandwidthKey] = BandwidthAttachment{Unsupported: true}
	if err := panel.ValidateBandwidthCoverage(nil, []BandwidthAccount{covered}); err == nil {
		t.Fatal("an unsupported protocol was admitted under a cap")
	}
}

func TestBandwidthCapacityTracksIncompleteSharedPolicies(t *testing.T) {
	cfg := automaticTestPanel("https://example.test")
	auto, err := startAutomaticAuthority(cfg, &testBandwidthInventory{}, &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	panel := &PanelRuntime{automaticPolicy: auto}
	project := func(rows []BandwidthAccount) BandwidthPolicyCapacity {
		t.Helper()
		result, err := panel.ProjectBandwidthPolicyCapacity(rows)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	rows := make([]BandwidthAccount, bandwidthexchange.MaxClients+1)
	for i := range rows {
		rows[i] = capacityTestAccount(i+1, 1000)
	}
	shared := rows[len(rows)-1]
	shared.Attachments["node:99"] = shared.Attachments[firstBandwidthKey]
	before := project(rows)
	if before[nodeA].usage.ClientIDs != bandwidthexchange.MaxClients+1 {
		t.Fatal("missing remote peer removed a healthy managed binding from the projection")
	}
	if err := project(rows).ValidateTransition(before); err != nil {
		t.Fatalf("unchanged overflow must remain editable: %v", err)
	}
	delete(shared.Attachments, "node:99")
	after := project(rows)
	var capacity *bandwidthexchange.PolicyCapacityError
	if err := after.ValidateTransition(before); !errors.As(err, &capacity) || capacity.Dimension != "managed client IDs" {
		t.Fatalf("completing a shared policy on an over-capacity peer returned %v", err)
	}
	if err := project(rows[1:]).ValidateTransition(before); err != nil {
		t.Fatalf("making room must allow completing a shared policy: %v", err)
	}
}

func TestBandwidthCapacityAllowsOnlyProgressOnExistingOverflow(t *testing.T) {
	original := enrolledAccount{account: bandwidthexchange.PolicyAccount{Email: "same@example.test"}}
	replacement := enrolledAccount{account: bandwidthexchange.PolicyAccount{Email: "next@example.test"}}
	over := bandwidthexchange.PolicyCapacityUsage{Accounts: bandwidthexchange.MaxPolicyAccounts + 2, BodyBytes: 230_000}
	before := BandwidthPolicyCapacity{
		nodeA: {usage: over, accounts: map[int]enrolledAccount{1: original}},
	}
	for _, test := range []struct {
		name     string
		usage    bandwidthexchange.PolicyCapacityUsage
		account  enrolledAccount
		rejected bool
	}{
		{name: "same policy", usage: over, account: original},
		{name: "shrink", usage: bandwidthexchange.PolicyCapacityUsage{Accounts: over.Accounts - 1, BodyBytes: over.BodyBytes - 100}, account: replacement},
		{name: "equal-size replacement", usage: over, account: replacement, rejected: true},
		{name: "shrink with other growth", usage: bandwidthexchange.PolicyCapacityUsage{Accounts: over.Accounts - 1, BodyBytes: over.BodyBytes + 1}, account: replacement, rejected: true},
		{name: "back within all limits", usage: bandwidthexchange.PolicyCapacityUsage{Accounts: bandwidthexchange.MaxPolicyAccounts, BodyBytes: over.BodyBytes + 1}, account: replacement},
	} {
		t.Run(test.name, func(t *testing.T) {
			after := BandwidthPolicyCapacity{
				nodeA: {usage: test.usage, accounts: map[int]enrolledAccount{1: test.account}},
				nodeB: {usage: bandwidthexchange.PolicyCapacityUsage{Accounts: 1}, accounts: map[int]enrolledAccount{2: replacement}},
			}
			if err := after.ValidateTransition(before); (err != nil) != test.rejected {
				t.Fatalf("transition = %v, want rejected %t", err, test.rejected)
			}
		})
	}
}
