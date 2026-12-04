package bandwidthexchange

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPolicyCapacityMeasuresManagedUnionAndAllAccounts(t *testing.T) {
	static := make(map[string]struct{}, MaxClients-1)
	for i := range MaxClients - 1 {
		static[fmt.Sprintf("static-%d", i)] = struct{}{}
	}
	policy := PolicySnapshot{NodeID: "node-capacity", Generation: "generation"}
	for i := range MaxPolicyAccounts {
		policy.Accounts = append(policy.Accounts, PolicyAccount{
			Email: fmt.Sprintf("account-%d@example.test", i), VLESSFingerprint: strings.Repeat("a", 64),
		})
	}
	policy.Accounts[0].ClientID, policy.Accounts[0].RequestedBitsPerSecond = "static-0", 1000
	policy.Accounts[1].ClientID, policy.Accounts[1].RequestedBitsPerSecond = "new", 2000
	data, usage, err := policy.EncodeForPublish(static)
	if err != nil || usage.Check(policy.NodeID) != nil || len(data) == 0 || usage.ClientIDs != MaxClients || usage.Accounts != MaxPolicyAccounts {
		t.Fatalf("boundary usage = %+v, %v", usage, err)
	}
	policy.Accounts[2].ClientID, policy.Accounts[2].RequestedBitsPerSecond = "extra", 3000
	data, usage, err = policy.EncodeForPublish(static)
	if err != nil || len(data) != 0 {
		t.Fatalf("overflow retained request data: %v, %d bytes", err, len(data))
	}
	var capacity *PolicyCapacityError
	if !errors.As(usage.Check(policy.NodeID), &capacity) || capacity.NodeID != policy.NodeID ||
		capacity.Dimension != "managed client IDs" || capacity.Actual != MaxClients+1 || capacity.Limit != MaxClients {
		t.Fatalf("invalid ID capacity error: %v", capacity)
	}
	policy.Accounts[2].ClientID, policy.Accounts[2].RequestedBitsPerSecond = "", 0
	policy.Accounts = append(policy.Accounts, PolicyAccount{Email: "another@example.test", VLESSFingerprint: strings.Repeat("b", 64)})
	_, usage, err = policy.EncodeForPublish(static)
	if err != nil || !errors.As(usage.Check(policy.NodeID), &capacity) ||
		capacity.Dimension != "accounts" || capacity.Actual != MaxPolicyAccounts+1 || capacity.Limit != MaxPolicyAccounts {
		t.Fatalf("invalid account capacity error: %v, %v", capacity, err)
	}
	policy.Accounts[len(policy.Accounts)-1].Email = policy.Accounts[0].Email
	if _, _, err := policy.EncodeForPublish(static); err == nil {
		t.Fatal("oversized candidate hid a structural error")
	}
}

func TestPolicyCapacityMeasuresExactJSONEdge(t *testing.T) {
	account := PolicyAccount{Email: `"例@example.test`, Bindings: []PolicyBinding{
		{Protocol: "trojan", Fingerprint: fmt.Sprintf("%064x", 1)},
	}}
	policy := PolicySnapshot{NodeID: "node-capacity", Generation: "generation", Accounts: []PolicyAccount{account}}
	first, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	account.Bindings = append(account.Bindings, PolicyBinding{Protocol: "trojan", Fingerprint: fmt.Sprintf("%064x", 2)})
	policy.Accounts[0] = account
	second, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	increment := len(second) - len(first)
	for i := 0; i < (MaxPolicyBody-len(second))/increment; i++ {
		account.Bindings = append(account.Bindings, PolicyBinding{Protocol: "trojan", Fingerprint: fmt.Sprintf("%064x", i+3)})
	}
	account.Email += strings.Repeat("x", (MaxPolicyBody-len(second))%increment)
	policy.Accounts[0] = account
	data, usage, err := policy.EncodeForPublish(nil)
	if err != nil || usage.Check(policy.NodeID) != nil || len(data) != MaxPolicyBody || usage.BodyBytes != MaxPolicyBody {
		t.Fatalf("boundary JSON bytes = %d, usage = %+v, err = %v", len(data), usage, err)
	}
	want, err := json.Marshal(policy)
	if err != nil || !bytes.Equal(want, data) {
		t.Fatal("HTTP encoding differs from JSON v2 Marshal")
	}
	policy.Accounts[0].Email += "x"
	data, usage, err = policy.EncodeForPublish(nil)
	var capacity *PolicyCapacityError
	if err != nil || len(data) != 0 || !errors.As(usage.Check(policy.NodeID), &capacity) ||
		capacity.Dimension != "body bytes" || capacity.Actual != MaxPolicyBody+1 || capacity.Limit != MaxPolicyBody {
		t.Fatalf("overflow JSON data = %d, usage = %+v, err = %v", len(data), usage, err)
	}
}
