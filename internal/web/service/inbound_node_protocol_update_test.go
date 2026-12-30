package service

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestBandwidthProxyBindingsStayOnTheirLocalPanel(t *testing.T) {
	setupConflictDB(t)
	const settings = `{"users":[{"user":"ignored","pass":"unused","bandwidthClientId":21}],"accounts":[{"user":"proxy-user","pass":"secret","bandwidthClientId":11}]}`
	assertLocalBinding := func(raw string) {
		t.Helper()
		var stored struct {
			Accounts []struct {
				User              string `json:"user"`
				BandwidthClientID int    `json:"bandwidthClientId"`
			} `json:"accounts"`
			Users json.RawMessage `json:"users"`
		}
		if err := json.Unmarshal([]byte(raw), &stored); err != nil {
			t.Fatal(err)
		}
		if len(stored.Accounts) != 1 || stored.Accounts[0].User != "proxy-user" ||
			stored.Accounts[0].BandwidthClientID != 11 || len(stored.Users) != 0 {
			t.Fatal("canonical account settings did not retain the explicit local bandwidth assignment")
		}
	}
	local := model.Inbound{Port: 4061, Protocol: model.HTTP, Settings: settings}
	if _, _, err := (&InboundService{}).AddInbound(&local); err != nil {
		t.Fatal(err)
	}
	assertLocalBinding(local.Settings)
	foreign := model.Inbound{Port: 4062, Protocol: model.HTTP, Settings: settings}
	push := &InboundService{FromNodeSync: true}
	if _, _, err := push.AddInbound(&foreign); err == nil || !strings.Contains(err.Error(), "cannot be pushed to a node") {
		t.Fatalf("node push added a panel-local protocol: %v", err)
	}
	update := local
	update.Settings = `{"accounts":[{"user":"proxy-user","pass":"replacement"}]}`
	if _, _, err := push.UpdateInbound(&update); err == nil || !strings.Contains(err.Error(), "must be edited on their local panel") {
		t.Fatalf("node update overwrote an explicit local binding: %v", err)
	}
	updated, _, err := (&InboundService{}).UpdateInbound(&local)
	if err != nil {
		t.Fatal(err)
	}
	assertLocalBinding(updated.Settings)
}

// A node-managed inbound arrives by adoption, so its protocol can be one the
// master never assigns itself. Editing its share metadata must still work.
func TestUpdateInbound_NodeMtprotoShareAddrIsEditable(t *testing.T) {
	setupConflictDB(t)
	nodeID := 5
	seedNodeRow(t, database.GetDB(), &model.Node{Id: nodeID, Name: "n5", Address: "127.0.0.1", Port: 2096, ApiToken: "tok", Enable: true})
	seedInboundConflictNode(t, "mt-node", "127.0.0.1", 4063, model.MTProto, `{}`,
		`{"clients":[{"email":"mt-node-c","enable":true,"secret":"ee0123456789abcdef0123456789abcdef"}]}`, &nodeID)

	var existing model.Inbound
	if err := database.GetDB().Where("tag = ?", "mt-node").First(&existing).Error; err != nil {
		t.Fatalf("read seeded row: %v", err)
	}

	update := existing
	update.ShareAddrStrategy = "custom"
	update.ShareAddr = "new-share.example.com"
	updated, _, err := (&InboundService{}).UpdateInbound(&update)
	if err != nil {
		t.Fatalf("UpdateInbound on a node-managed mtproto inbound: %v", err)
	}
	if updated.NodeID == nil || *updated.NodeID != nodeID {
		t.Fatalf("nodeID = %v, want %d preserved", updated.NodeID, nodeID)
	}

	var hosts []model.Host
	if err := database.GetDB().Where("inbound_id = ?", existing.Id).Find(&hosts).Error; err != nil {
		t.Fatalf("load hosts: %v", err)
	}
	if len(hosts) != 1 || hosts[0].Address != "new-share.example.com" {
		t.Fatalf("hosts = %+v, want one new-share.example.com host", hosts)
	}
}

// Converting a node inbound to a protocol that never lives on a node is still
// refused, and so is one the node's panel is too old to run.
func TestUpdateInbound_RejectsProtocolChangeToNodeIneligible(t *testing.T) {
	setupConflictDB(t)
	nodeID := 6
	seedNodeRow(t, database.GetDB(), &model.Node{Id: nodeID, Name: "n6", Address: "127.0.0.1", Port: 2096, ApiToken: "tok", Enable: true, PanelVersion: "v3.4.1"})
	seedInboundConflictNode(t, "vless-node", "127.0.0.1", 4064, model.VLESS,
		`{"network":"tcp","security":"none"}`,
		`{"clients":[{"id":"11111111-2222-4333-8444-555555555555","email":"vn-c","enable":true}],"decryption":"none"}`, &nodeID)

	var existing model.Inbound
	if err := database.GetDB().Where("tag = ?", "vless-node").First(&existing).Error; err != nil {
		t.Fatalf("read seeded row: %v", err)
	}

	cases := []struct {
		name     string
		protocol model.Protocol
		settings string
		wantErr  string
	}{
		{"panel-local protocol", model.HTTP, `{"accounts":[]}`, "cannot be assigned to a node"},
		{
			"protocol newer than the node", model.MTProto,
			`{"clients":[{"email":"vn-c","enable":true,"secret":"ee0123456789abcdef0123456789abcdef"}]}`, "need v3.5.0 or newer",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			update := existing
			update.Protocol = tc.protocol
			update.Settings = tc.settings
			if _, _, err := (&InboundService{}).UpdateInbound(&update); err == nil ||
				!strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want a refusal mentioning %q", err, tc.wantErr)
			}
		})
	}
}
