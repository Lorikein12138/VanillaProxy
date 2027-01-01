package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/web/runtime"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

func TestBandwidthCapacityRollsBackWireguardBindingEnable(t *testing.T) {
	const email = "wireguard-overflow@example.test"
	client, inboundIDs := setupWireguardDeviceClient(t, email, 52021)
	db := database.GetDB()
	if err := client.AddWireguardDevice(email, "Suspended handset"); err != nil {
		t.Fatal(err)
	}
	devices, err := client.WireguardDevices(email)
	if err != nil {
		t.Fatal(err)
	}
	deviceID := devices.Inbounds[0].Devices[1].Id
	enable := false
	if err := client.UpdateWireguardDevice(email, deviceID, WireguardDevicePatch{Enable: &enable}); err != nil {
		t.Fatal(err)
	}
	rows, err := readBandwidthInventory(db)
	if err != nil || len(rows) != 1 || len(rows[0].Attachments["local"].Bindings) != 1 {
		t.Fatalf("WireGuard fixture inventory has wrong binding count: %v", err)
	}
	owner := model.ClientRecord{Email: "proxy-fill@example.test", Enable: true}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	probe := bandwidthexchange.PolicySnapshot{
		NodeID: "test-node", Generation: "test-gen",
		Accounts: []bandwidthexchange.PolicyAccount{
			{Email: owner.Email, Bindings: []bandwidthexchange.PolicyBinding{{Protocol: "http", Fingerprint: strings.Repeat("a", 64)}}},
			{Email: email, Bindings: rows[0].Attachments["local"].Bindings},
		},
	}
	_, one, err := probe.EncodeForPublish(nil)
	if err != nil {
		t.Fatal(err)
	}
	probe.Accounts[0].Bindings = append(probe.Accounts[0].Bindings, bandwidthexchange.PolicyBinding{Protocol: "http", Fingerprint: strings.Repeat("b", 64)})
	_, two, err := probe.EncodeForPublish(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A WireGuard binding is longer than one additional HTTP binding. Fill
	// to the last complete HTTP binding that still fits alongside WireGuard.
	count := 1 + (bandwidthexchange.MaxPolicyBody-one.BodyBytes)/(two.BodyBytes-one.BodyBytes)
	accounts := make([]bandwidthProxyAccount, count)
	for i := range accounts {
		accounts[i] = bandwidthProxyAccount{Username: fmt.Sprintf("proxy-%d", i), Password: "fixture", ClientID: &owner.Id}
	}
	settings, err := json.Marshal(map[string][]bandwidthProxyAccount{"accounts": accounts})
	if err != nil {
		t.Fatal(err)
	}
	mkInbound(t, 52023, model.HTTP, string(settings))
	setTestBandwidthAuthorityPeer(t, 0)
	rows, err = readBandwidthInventory(db)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := clientBandwidthAuthority.Load().ProjectBandwidthPolicyCapacity(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := projected.ValidateTransition(nil); err != nil {
		t.Fatalf("initial policy must fit: %v", err)
	}
	before := make(map[int]string)
	for _, id := range inboundIDs {
		var inbound model.Inbound
		if err := db.First(&inbound, id).Error; err != nil {
			t.Fatal(err)
		}
		before[id] = inbound.Settings
	}
	original, err := client.GetRecordByEmail(db, email)
	if err != nil {
		t.Fatal(err)
	}
	enable = true
	err = client.UpdateWireguardDevice(email, deviceID, WireguardDevicePatch{Enable: &enable})
	var capacity *bandwidthexchange.PolicyCapacityError
	if !errors.As(err, &capacity) || capacity.Dimension != "body bytes" || capacity.Limit != bandwidthexchange.MaxPolicyBody {
		t.Fatalf("one more WireGuard binding returned %v", err)
	}
	record, err := client.GetRecordByEmail(db, email)
	if err != nil || len(record.WireguardDevices) != 1 || record.WireguardDevices[0].Enable || record.UpdatedAt != original.UpdatedAt {
		t.Fatalf("failed enable changed the normalized record: %v", err)
	}
	for id, settings := range before {
		var inbound model.Inbound
		if err := db.First(&inbound, id).Error; err != nil || inbound.Settings != settings {
			t.Fatalf("failed enable changed inbound %d: %v", id, err)
		}
	}
}

func seedCapacityRemoteNode(t *testing.T, name string) model.Node {
	t.Helper()
	node := model.Node{Name: name, Address: "127.0.0.1", Port: 2096, Enable: true, Status: "offline"}
	if err := database.GetDB().Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	return node
}

func seedCapacityVLESS(t *testing.T, nodeID, port int, clients []model.Client, sync bool) *model.Inbound {
	t.Helper()
	db := database.GetDB()
	inbound := mkInbound(t, port, model.VLESS, clientsSettings(t, clients))
	inbound.NodeID, inbound.OriginNodeGuid = &nodeID, synthNodeGuid(nodeID)
	if err := db.Model(inbound).Updates(map[string]any{"node_id": nodeID, "origin_node_guid": inbound.OriginNodeGuid}).Error; err != nil {
		t.Fatal(err)
	}
	if sync {
		if err := (&ClientService{}).SyncInbound(db, inbound.Id, clients); err != nil {
			t.Fatal(err)
		}
	}
	return inbound
}

func capacityVLESSFixture() []model.Client {
	clients := make([]model.Client, 0, bandwidthexchange.MaxClients+1)
	for i := range bandwidthexchange.MaxClients + 1 {
		email := fmt.Sprintf("managed-%d@example.test", i)
		clients = append(clients, model.Client{
			Email: email, ID: fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			SubID: email, Enable: true,
		})
	}
	return clients
}

func setAllCapacityFixtureRates(t *testing.T) []model.ClientRecord {
	t.Helper()
	db := database.GetDB()
	var records []model.ClientRecord
	if err := db.Order("id").Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	rates := make([]model.ClientBandwidth, 0, len(records))
	for _, record := range records {
		rates = append(rates, model.ClientBandwidth{ClientID: record.Id, TotalBitsPerSecond: 1000})
	}
	if err := db.CreateInBatches(&rates, 100).Error; err != nil {
		t.Fatal(err)
	}
	return records
}

func TestBandwidthRejectsUnpairedInboundBeforeDispatch(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	managed := seedCapacityRemoteNode(t, "managed")
	other := seedCapacityRemoteNode(t, "unpaired")
	clients := capacityVLESSFixture()[:1]
	original := seedCapacityVLESS(t, managed.Id, 52621, clients, true)
	target := seedCapacityVLESS(t, other.Id, 52622, clients, false)
	alternate := seedCapacityVLESS(t, managed.Id, 52623, nil, false)
	record := setAllCapacityFixtureRates(t)[0]
	setTestBandwidthAuthorityPeer(t, managed.Id)
	probed := other
	probed.Enable = false
	if err := db.Model(&other).Updates(map[string]any{"address": "127.0.0.2", "enable": false}).Error; err != nil {
		t.Fatal(err)
	}
	if err := (&NodeService{}).SwitchOnAnswering(&probed, HeartbeatPatch{}); err == nil || !strings.Contains(err.Error(), "binding changed") {
		t.Fatal("a concurrent endpoint replacement reused the original heartbeat")
	}
	if err := (&NodeService{}).SetEnable(other.Id, true); err == nil {
		t.Fatal("node activation skipped the bandwidth handshake")
	}
	var stored model.Node
	if err := db.First(&stored, other.Id).Error; err != nil || stored.Enable {
		t.Fatalf("unpaired node was activated: %v", err)
	}
	svc := &ClientService{}
	if _, err := svc.Attach(&InboundService{}, record.Id, []int{alternate.Id, target.Id}); err == nil || !strings.Contains(err.Error(), synthNodeGuid(other.Id)) {
		t.Fatalf("unpaired attach error = %v", err)
	}
	ids, err := svc.GetInboundIdsForRecord(record.Id)
	if err != nil || len(ids) != 1 || ids[0] != original.Id {
		t.Fatalf("rejected attachment changed membership: %v, %v", ids, err)
	}
	policy, err := readClientBandwidth(db, record.Id)
	if err != nil || policy.TotalBitsPerSecond != 1000 {
		t.Fatalf("rejected attachment changed cap: %v, %v", policy, err)
	}
	if err := runBandwidthCapacityTx(clientBandwidthAuthority.Load(), func(tx *gorm.DB) error {
		return tx.Create(&model.ClientInbound{ClientId: record.Id, InboundId: target.Id}).Error
	}); err == nil || !strings.Contains(err.Error(), synthNodeGuid(other.Id)) {
		t.Fatalf("transaction accepted a missing peer: %v", err)
	}
	if ids, err := svc.GetInboundIdsForRecord(record.Id); err != nil || len(ids) != 1 || ids[0] != original.Id {
		t.Fatalf("failed transaction retained an unmetered route: %v, %v", ids, err)
	}
}

func TestBandwidthCapacityRejectsCrossPeerDetach(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	managed, unconfigured := seedCapacityRemoteNode(t, "managed-peer"), seedCapacityRemoteNode(t, "unconfigured-peer")
	all := capacityVLESSFixture()
	managedInbound := seedCapacityVLESS(t, managed.Id, 52601, all, true)
	shared := all[len(all)-1]
	blocking := seedCapacityVLESS(t, unconfigured.Id, 52602, []model.Client{shared}, true)
	records := setAllCapacityFixtureRates(t)
	setTestBandwidthAuthorityPeer(t, managed.Id)
	clientService, inboundService := &ClientService{}, &InboundService{}
	record, err := clientService.GetRecordByEmail(db, shared.Email)
	if err != nil {
		t.Fatal(err)
	}
	initial := func() {
		t.Helper()
		ids, err := clientService.GetInboundIdsForRecord(record.Id)
		if err != nil || len(ids) != 2 {
			t.Fatalf("failed edit changed client links: %v, %v", ids, err)
		}
		var inbound model.Inbound
		if err := db.First(&inbound, blocking.Id).Error; err != nil || !inbound.Enable || inbound.Settings != blocking.Settings {
			t.Fatalf("failed edit changed the blocking inbound: %v", err)
		}
		var node model.Node
		if err := db.First(&node, unconfigured.Id).Error; err != nil || node.ConfigDirty {
			t.Fatalf("failed edit left dirty state: %t, %v", node.ConfigDirty, err)
		}
	}
	initial()
	var capacity *bandwidthexchange.PolicyCapacityError
	if _, err := clientService.Detach(inboundService, record.Id, []int{blocking.Id}); !errors.As(err, &capacity) || capacity.Dimension != "managed client IDs" || capacity.Actual != bandwidthexchange.MaxClients+1 {
		t.Fatalf("partial detach = %v", err)
	}
	initial()
	bulk, _, err := clientService.BulkDetach(inboundService, []string{shared.Email}, []int{blocking.Id})
	if err != nil || len(bulk.Detached) != 0 || len(bulk.Errors) != 1 || !strings.Contains(bulk.Errors[0], capacity.Error()) {
		t.Fatalf("partial bulk detach = %+v, %v", bulk, err)
	}
	initial()
	if _, err := inboundService.DelInbound(blocking.Id); !errors.As(err, &capacity) {
		t.Fatalf("deleting the blocking inbound returned %v", err)
	}
	initial()
	if _, err := inboundService.SetInboundEnable(blocking.Id, false); !errors.As(err, &capacity) {
		t.Fatalf("disabling the blocking inbound returned %v", err)
	}
	initial()
	if _, err := (ClientBandwidthService{}).Save(t.Context(), nil, records[0].Email, bandwidthruntime.ClientBandwidthPolicy{
		TotalMode:         bandwidthruntime.BandwidthTotalUnlimited,
		NodeBitsPerSecond: map[string]int64{},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := clientService.Detach(inboundService, record.Id, []int{blocking.Id}); err != nil {
		t.Fatalf("detach should succeed after making room: %v", err)
	}
	ids, err := clientService.GetInboundIdsForRecord(record.Id)
	if err != nil || len(ids) != 1 || ids[0] != managedInbound.Id {
		t.Fatalf("successful detach links = %v, %v", ids, err)
	}
}

func TestBandwidthCapacityRollsBackRemoteLinkRepairAndTraffic(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	node := seedCapacityRemoteNode(t, "managed-repair")
	all := capacityVLESSFixture()
	base := seedCapacityVLESS(t, node.Id, 52611, all[:bandwidthexchange.MaxClients], true)
	repair := all[len(all)-1]
	inbound := seedCapacityVLESS(t, node.Id, 52612, []model.Client{repair}, false)
	record := repair.ToRecord()
	record.SyncOrphanedAt, record.SyncOrphanedBy = 1, node.Id
	if err := db.Create(record).Error; err != nil {
		t.Fatal(err)
	}
	records := setAllCapacityFixtureRates(t)
	const initialUp = 100
	if err := db.Create(&xray.ClientTraffic{Email: repair.Email, InboundId: inbound.Id, Enable: true, Up: initialUp}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.NodeClientTraffic{NodeId: node.Id, Email: repair.Email, Up: initialUp}).Error; err != nil {
		t.Fatal(err)
	}
	setTestBandwidthAuthorityPeer(t, node.Id)
	setTestBandwidthAuthorityPeer(t, node.Id)
	svc := &InboundService{}
	merge := func() error {
		reported := *inbound
		reported.NodeID = nil
		reported.ClientStats = []xray.ClientTraffic{{Email: repair.Email, Enable: true, Up: initialUp + 10}}
		// Report the full inbound too so the snapshot cannot free its slots.
		baseCopy := *base
		baseCopy.NodeID = nil
		snap := &runtime.TrafficSnapshot{Inbounds: []*model.Inbound{&baseCopy, &reported}}
		_, err := svc.SetRemoteTraffic(node.Id, snap, false, false)
		return err
	}
	var capacity *bandwidthexchange.PolicyCapacityError
	if err := merge(); !errors.As(err, &capacity) || capacity.Dimension != "managed client IDs" {
		ids, linkErr := (&ClientService{}).GetInboundIdsForRecord(record.Id)
		t.Fatalf("same-text link repair returned %v (links %v, list error %v)", err, ids, linkErr)
	}
	clientService := &ClientService{}
	if ids, err := clientService.GetInboundIdsForRecord(record.Id); err != nil || len(ids) != 0 {
		t.Fatalf("failed snapshot kept normalized links: %v, %v", ids, err)
	}
	assertUpDown(t, readTraffic(t, db, repair.Email), initialUp, 0, "capacity rejection")
	var baseline model.NodeClientTraffic
	if err := db.Where("node_id = ? AND email = ?", node.Id, repair.Email).First(&baseline).Error; err != nil || baseline.Up != initialUp {
		t.Fatalf("rejected snapshot advanced traffic baseline: %d, %v", baseline.Up, err)
	}
	if _, err := (ClientBandwidthService{}).Save(t.Context(), nil, records[0].Email, bandwidthruntime.ClientBandwidthPolicy{
		TotalMode:         bandwidthruntime.BandwidthTotalUnlimited,
		NodeBitsPerSecond: map[string]int64{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := merge(); err != nil {
		t.Fatalf("safe retry failed: %v", err)
	}
	if err := merge(); err != nil {
		t.Fatalf("same sample retry failed: %v", err)
	}
	if ids, err := clientService.GetInboundIdsForRecord(record.Id); err != nil || len(ids) != 1 || ids[0] != inbound.Id {
		t.Fatalf("successful snapshot links = %v, %v", ids, err)
	}
	assertUpDown(t, readTraffic(t, db, repair.Email), initialUp+10, 0, "successful snapshot counted once")
}

func TestBandwidthCapacityRollsBackAdminWrites(t *testing.T) {
	setupBulkDB(t)
	db := database.GetDB()
	node := model.Node{Name: "automatic-capacity", Address: "127.0.0.1", Port: 2096, Enable: true, Status: "offline"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	setTestBandwidthAuthorityPeer(t, node.Id)
	clientService := &ClientService{}
	var clients []model.Client
	for i := range bandwidthexchange.MaxPolicyAccounts - 1 {
		clients = append(clients, model.Client{
			Email: fmt.Sprintf("existing-%d@example.test", i), ID: fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			SubID: fmt.Sprintf("existing-%d", i), Enable: true,
		})
	}
	remote := func(port int, settings string) *model.Inbound {
		t.Helper()
		inbound := mkInbound(t, port, model.VLESS, settings)
		if err := db.Model(inbound).UpdateColumn("node_id", node.Id).Error; err != nil {
			t.Fatal(err)
		}
		return inbound
	}
	seed := remote(24001, clientsSettings(t, clients))
	if err := clientService.SyncInbound(db, seed.Id, clients); err != nil {
		t.Fatal(err)
	}
	var governed []model.ClientRecord
	if err := db.Order("id").Limit(bandwidthexchange.MaxClients + 1).Find(&governed).Error; err != nil {
		t.Fatal(err)
	}
	policies := make([]model.ClientBandwidth, 0, bandwidthexchange.MaxClients)
	for _, record := range governed[:bandwidthexchange.MaxClients] {
		policies = append(policies, model.ClientBandwidth{ClientID: record.Id, TotalBitsPerSecond: 1000})
	}
	if err := db.CreateInBatches(&policies, 200).Error; err != nil {
		t.Fatal(err)
	}
	overflow := governed[bandwidthexchange.MaxClients]
	_, err := (ClientBandwidthService{}).Save(t.Context(), nil, overflow.Email,
		bandwidthruntime.ClientBandwidthPolicy{TotalBitsPerSecond: 1000, NodeBitsPerSecond: map[string]int64{}})
	var capacity *bandwidthexchange.PolicyCapacityError
	if !errors.As(err, &capacity) || capacity.Dimension != "managed client IDs" || capacity.Actual != bandwidthexchange.MaxClients+1 {
		t.Fatalf("over-limit Save returned %v", err)
	}
	saved, err := readClientBandwidth(db, overflow.Id)
	if err != nil || saved.TotalBitsPerSecond != 0 {
		t.Fatalf("over-limit Save persisted a rate: %v, %v", saved, err)
	}

	first, second := remote(24002, `{"clients":[]}`), remote(24003, `{"clients":[]}`)
	inboundService := &InboundService{}
	type result struct {
		email   string
		inbound *model.Inbound
		err     error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for i, inbound := range []*model.Inbound{first, second} {
		email := fmt.Sprintf("contender-%d@example.test", i)
		go func() {
			<-start
			_, err := clientService.Create(inboundService, &ClientCreatePayload{
				Client: model.Client{Email: email, Enable: true}, InboundIds: []int{inbound.Id},
			})
			done <- result{email, inbound, err}
		}()
	}
	close(start)
	var succeeded, refused int
	for range 2 {
		got := <-done
		var count int64
		if err := db.Model(&model.ClientRecord{}).Where("email = ?", got.email).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		switch {
		case got.err == nil && count == 1:
			succeeded++
		case errors.As(got.err, &capacity) && capacity.Dimension == "accounts" && capacity.Actual == bandwidthexchange.MaxPolicyAccounts+1 && count == 0:
			refused++
			var persisted model.Inbound
			if err := db.First(&persisted, got.inbound.Id).Error; err != nil || persisted.Settings != got.inbound.Settings {
				t.Fatalf("over-limit add changed inbound settings: %v", err)
			}
		default:
			t.Fatalf("unexpected final-slot result %v (client rows %d)", got.err, count)
		}
	}
	if succeeded != 1 || refused != 1 {
		t.Fatalf("final slot commits = %d, rejected = %d", succeeded, refused)
	}
	var links int64
	if err := db.Model(&model.ClientInbound{}).Count(&links).Error; err != nil || links != bandwidthexchange.MaxPolicyAccounts {
		t.Fatalf("client link count = %d, err = %v", links, err)
	}

	if err := db.Model(&node).UpdateColumn("config_dirty", false).Error; err != nil {
		t.Fatal(err)
	}
	_, err = clientService.Create(inboundService, &ClientCreatePayload{
		Client: model.Client{Email: "overflow@example.test", Enable: true}, InboundIds: []int{first.Id},
	})
	if !errors.As(err, &capacity) || capacity.Dimension != "accounts" {
		t.Fatalf("unmetered overflow was not rejected: %v", err)
	}
	var persistedNode model.Node
	if err := db.First(&persistedNode, node.Id).Error; err != nil || persistedNode.ConfigDirty {
		t.Fatalf("rejected add dirtied the node: %t, %v", persistedNode.ConfigDirty, err)
	}

	disabledClient := model.Client{Email: "disabled-inbound@example.test", ID: "11111111-1111-4111-8111-111111111111", Enable: true}
	disabledInbound := remote(24004, clientsSettings(t, []model.Client{disabledClient}))
	if err := db.Model(disabledInbound).UpdateColumn("enable", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := clientService.SyncInbound(db, disabledInbound.Id, []model.Client{disabledClient}); err != nil {
		t.Fatal(err)
	}
	if _, err := inboundService.SetInboundEnable(disabledInbound.Id, true); !errors.As(err, &capacity) || capacity.Dimension != "accounts" {
		t.Fatalf("over-limit inbound enable returned %v", err)
	}
	if err := db.First(disabledInbound, disabledInbound.Id).Error; err != nil || disabledInbound.Enable {
		t.Fatalf("rejected inbound enable persisted: %t, %v", disabledInbound.Enable, err)
	}

	const disabledEmail = "disabled-account@example.test"
	if _, err := clientService.Create(inboundService, &ClientCreatePayload{
		Client: model.Client{Email: disabledEmail}, InboundIds: []int{first.Id},
	}); err != nil {
		t.Fatalf("disabled client should not consume a policy slot: %v", err)
	}
	bulk, _, err := clientService.BulkSetEnable(inboundService, []string{disabledEmail}, true)
	if err != nil || bulk.Changed != 0 || len(bulk.Skipped) != 1 || bulk.Skipped[0].Email != disabledEmail {
		t.Fatalf("over-limit bulk enable = %+v, %v", bulk, err)
	}
	var record model.ClientRecord
	if err := db.Where("email = ?", disabledEmail).First(&record).Error; err != nil || record.Enable {
		t.Fatalf("rejected client enable persisted: %t, %v", record.Enable, err)
	}
}
