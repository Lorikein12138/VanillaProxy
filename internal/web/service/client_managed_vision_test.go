package service

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/vless"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func setTestBandwidthAuthorityPeer(t *testing.T, nodeID int) {
	t.Helper()
	nodeKey, localRole := fmt.Sprintf("node:%d", nodeID), ""
	if nodeID == 0 {
		nodeKey = "local"
		localRole = `"node":{"id":"test-node","generation":"test-gen","authorityID":"test-root","tokenFile":"token","automaticPolicyFile":"policy.json"},`
	}
	content := fmt.Sprintf(`{%s"authority":{"nodes":[{"id":"test-node","generation":"test-gen","url":"https://127.0.0.1:1/bandwidth/v1/exchange","tokenFile":"token","automaticPolicy":true,"panelNodeKey":%q}]}}`, localRole, nodeKey)
	setTestBandwidthAuthorityConfig(t, content)
}

func setTestBandwidthAuthorityConfig(t *testing.T, content string) {
	t.Helper()
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		owner, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command("icacls.exe", token, "/inheritance:r", "/grant:r", "*"+owner.Uid+":F").CombinedOutput(); err != nil {
			t.Fatalf("restrict token permissions: %v (%s)", err, output)
		}
	}
	path := filepath.Join(dir, "panel.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := bandwidthruntime.LoadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	panel, err := bandwidthruntime.StartPanelRuntimeWithPolicy(config, ClientBandwidthService{})
	if err != nil {
		t.Fatal(err)
	}
	previous := clientBandwidthAuthority.Swap(panel)
	t.Cleanup(func() {
		clientBandwidthAuthority.Store(previous)
		_ = panel.Close()
	})
}

func TestClientWritesRequireVisionOnlyForManagedEncryptedVLESS(t *testing.T) {
	db := initTrafficTestDB(t)
	node := model.Node{Name: "managed", Address: "127.0.0.1", Port: 2096, Enable: true, Status: "offline"}
	unmanaged := model.Node{Name: "unmanaged", Address: "127.0.0.1", Port: 2097, Enable: true, Status: "offline"}
	for _, n := range []*model.Node{&node, &unmanaged} {
		if err := db.Create(n).Error; err != nil {
			t.Fatal(err)
		}
	}

	const encrypted = `{"decryption":"mlkem768x25519plus.native.600s.G3cdPSd1-NnlpTbWNSM5vHsT5VNzWfFzYSKwbUMnV1Y","clients":[]}`
	const reality = `{"network":"tcp","security":"reality"}`
	addInbound := func(port, nodeID int, protocol model.Protocol, settings string) *model.Inbound {
		t.Helper()
		ib := &model.Inbound{
			Port: port, Tag: fmt.Sprintf("in-%d", port), NodeID: &nodeID, Enable: true,
			Protocol: protocol, Settings: settings, StreamSettings: reality,
		}
		if err := db.Create(ib).Error; err != nil {
			t.Fatal(err)
		}
		return ib
	}
	hy := addInbound(20111, node.Id, model.Hysteria, `{"clients":[]}`)
	managed := addInbound(20112, node.Id, model.VLESS, encrypted)
	ordinary := addInbound(20113, node.Id, model.VLESS, `{"decryption":"none","clients":[]}`)
	other := addInbound(20114, unmanaged.Id, model.VLESS, encrypted)
	bulk := addInbound(20115, node.Id, model.VLESS, encrypted)
	create := addInbound(20116, node.Id, model.VLESS, encrypted)
	conflict := addInbound(20117, node.Id, model.VLESS, encrypted)
	if err := db.Model(conflict).Update("disable_flow", true).Error; err != nil {
		t.Fatal(err)
	}

	inbounds := &InboundService{}
	clients := &ClientService{}
	account := model.Client{Email: "moved@example.com", Enable: true, ID: "ce8d33df-3a64-4f10-8f9b-91c3a8e0c222", Auth: "synthetic-auth", SubID: "managed-vision-test"}
	if _, err := clients.Create(inbounds, &ClientCreatePayload{Client: account, InboundIds: []int{hy.Id}}); err != nil {
		t.Fatal(err)
	}
	record, err := clients.GetRecordByEmail(nil, account.Email)
	if err != nil {
		t.Fatal(err)
	}
	// Seed the pre-enrollment flow, which must remain editable on migration.
	if _, err := clients.Attach(inbounds, record.Id, []int{other.Id}); err != nil {
		t.Fatal(err)
	}
	setTestBandwidthAuthorityPeer(t, node.Id)
	policy := model.ClientBandwidth{
		ClientID: record.Id, TotalBitsPerSecond: 30_000_000,
		NodeBitsPerSecond: map[string]int64{synthNodeGuid(node.Id): 30_000_000},
	}
	if err := db.Create(&policy).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := clients.Attach(inbounds, record.Id, []int{managed.Id, ordinary.Id}); err != nil {
		t.Fatal(err)
	}
	if _, err := clients.Attach(inbounds, record.Id, []int{conflict.Id}); err == nil || !strings.Contains(err.Error(), "requires Vision enabled") {
		t.Fatalf("disabled flow error = %v", err)
	}
	if linked, err := clients.ListForInbound(nil, conflict.Id); err != nil || len(linked) != 0 {
		t.Fatalf("incompatible inbound link persisted: %v", err)
	}
	if result, _, err := clients.BulkAttach(inbounds, []string{account.Email}, []int{bulk.Id}); err != nil || len(result.Errors) != 0 {
		t.Fatalf("BulkAttach: %v, result %+v", err, result)
	}
	if _, err := clients.Update(inbounds, record.Id, account, 0, managed.Id); err != nil {
		t.Fatal(err)
	}
	account.Flow = "unsupported-flow"
	if _, err := clients.Update(inbounds, record.Id, account, 0, managed.Id); err == nil || !strings.Contains(err.Error(), "requires xtls-rprx-vision") {
		t.Fatalf("unsupported flow error = %v", err)
	}
	account.Flow = ""
	if _, err := clients.Create(inbounds, &ClientCreatePayload{Client: account, InboundIds: []int{create.Id}}); err != nil {
		t.Fatal(err)
	}

	for _, check := range []struct {
		inbound *model.Inbound
		flow    string
	}{{hy, ""}, {ordinary, ""}, {other, ""}, {bulk, vless.XRV}, {managed, vless.XRV}, {create, vless.XRV}} {
		row, err := inbounds.GetInbound(check.inbound.Id)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := inbounds.GetClients(row)
		if err != nil || len(wire) != 1 || wire[0].Flow != check.flow {
			t.Fatalf("wire clients for inbound %d did not keep flow %q: %v", row.Id, check.flow, err)
		}
		linked, err := clients.ListForInbound(nil, row.Id)
		if err != nil || len(linked) != 1 || linked[0].Flow != check.flow || linked[0].SubID != account.SubID ||
			linked[0].ID != account.ID || linked[0].Auth != account.Auth {
			t.Fatalf("persisted client for inbound %d did not keep flow %q and subscription: %v", row.Id, check.flow, err)
		}
	}
	saved, err := readClientBandwidth(db, record.Id)
	if err != nil || saved.TotalBitsPerSecond != policy.TotalBitsPerSecond ||
		len(saved.NodeBitsPerSecond) != 1 || saved.NodeBitsPerSecond[synthNodeGuid(node.Id)] != 30_000_000 {
		t.Fatalf("attach changed shared bandwidth policy: %v", err)
	}
}
