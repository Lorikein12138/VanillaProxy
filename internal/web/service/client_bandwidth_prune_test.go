package service

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestClientBandwidthPruneRetiredNode(t *testing.T) {
	db := initNodeSnapshotDB(t, filepath.Join(t.TempDir(), "bandwidth-prune.db"))
	setTestBandwidthAuthorityPeer(t, 0)
	client := model.ClientRecord{Email: "prune@example.test"}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}
	const nodeKey, guid = "node:41", "retired-node-guid"
	const siblingKey, duplicateGUID = "node:42", "duplicate-physical-guid"
	const id = 41
	nodes := &NodeService{}
	node := createBandwidthIdentityTestNode(t, nodes, id, "retired", guid)
	createBandwidthIdentityTestNode(t, nodes, 42, "duplicate-a", duplicateGUID)
	createBandwidthIdentityTestNode(t, nodes, 43, "duplicate-b", duplicateGUID)
	row := model.ClientBandwidth{
		ClientID: client.Id, TotalBitsPerSecond: 30_000_000, ExplicitTotal: true,
		NodeBitsPerSecond: map[string]int64{nodeKey: 0, siblingKey: 12_000_000},
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	request, err := DecodeClientBandwidthPrune(strings.NewReader(fmt.Sprintf(
		`{"clientId":%d,"nodeKey":%q,"nodeId":41,"nodeGuid":%q,"expectedBitsPerSecond":0,"confirmation":"node-retired"}`, client.Id, nodeKey, guid)))
	if err != nil {
		t.Fatal(err)
	}
	svc := ClientBandwidthService{}
	assertFailed := func(request ClientBandwidthPrune, message string) {
		t.Helper()
		removed, err := svc.PruneNodeCap(t.Context(), nil, client.Email, request)
		if removed || err == nil || !strings.Contains(err.Error(), message) {
			t.Fatalf("cleanup returned %t, %v, expected %q", removed, err, message)
		}
		var saved model.ClientBandwidth
		if err := db.First(&saved, "client_id = ?", client.Id).Error; err != nil || !maps.Equal(saved.NodeBitsPerSecond, row.NodeBitsPerSecond) {
			t.Fatalf("rejected cleanup changed the stored policy: %+v, %v", saved, err)
		}
	}
	invalid := request
	invalid.ClientID++
	assertFailed(invalid, "not found")
	invalid = request
	invalid.Confirmation = ""
	assertFailed(invalid, "confirm verified")
	invalid = request
	rate := int64(10)
	invalid.ExpectedBitsPerSecond = &rate
	assertFailed(invalid, "cap changed")
	assertFailed(request, "no unique recorded node removal")

	bound := model.Inbound{Tag: "attached-to-retired", NodeID: &node.Id, Protocol: model.VLESS}
	if err := db.Create(&bound).Error; err != nil {
		t.Fatal(err)
	}
	if err := nodes.Delete(node.Id); err == nil || !strings.Contains(err.Error(), "still attached") {
		t.Fatalf("delete with assigned inbound returned %v", err)
	}
	var recorded int64
	if err := db.Model(&model.RemovedBandwidthNode{}).Where("node_id = ? AND retired", node.Id).Count(&recorded).Error; err != nil || recorded != 0 {
		t.Fatalf("rejected deletion marked %d identities retired: %v", recorded, err)
	}
	if err := db.Delete(&bound).Error; err != nil {
		t.Fatal(err)
	}
	const callback = "test:reject_bandwidth_retirement_identity"
	rejectArchive := errors.New("retirement archive insert refused")
	if err := db.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Model.(*model.RemovedBandwidthNode); ok {
			_ = tx.AddError(rejectArchive)
		}
	}); err != nil {
		t.Fatal(err)
	}
	failedRemoval := nodes.Delete(node.Id)
	if err := db.Callback().Update().Remove(callback); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(failedRemoval, rejectArchive) {
		t.Fatalf("failed archive insert returned %v", failedRemoval)
	}
	if err := db.Take(&model.Node{}, "id = ?", id).Error; err != nil {
		t.Fatalf("failed archive insert deleted the node: %v", err)
	}
	for range 2 {
		if err := nodes.Delete(node.Id); err != nil {
			t.Fatal(err)
		}
	}
	var identity model.RemovedBandwidthNode
	if err := db.Take(&identity, "node_id = ?", id).Error; err != nil || identity.GUID != guid || !identity.Continuous || !identity.Retired {
		t.Fatalf("recorded physical identity = %+v, %v", identity, err)
	}
	wrongGUID := request
	wrongGUID.NodeGUID = "unrelated-physical-guid"
	assertFailed(wrongGUID, "no unique recorded node removal")

	// A different direct node can claim the recorded GUID before a cleanup.
	alias := model.Node{Id: 52, Name: "live-alias"}
	if err := db.Create(&alias).Error; err != nil {
		t.Fatal(err)
	}
	if err := applyBandwidthTestHeartbeat(t, nodes, alias.Id, HeartbeatPatch{Guid: guid, Status: "online"}); err != nil {
		t.Fatal(err)
	}
	assertFailed(request, "still in the panel database")
	if err := db.Delete(&alias).Error; err != nil {
		t.Fatal(err)
	}
	remote := 52
	inbound := model.Inbound{Tag: "stale-mirror", NodeID: &remote, OriginNodeGuid: guid, Protocol: model.VLESS}
	if err := db.Create(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	link := model.ClientInbound{ClientId: client.Id, InboundId: inbound.Id}
	if err := db.Create(&link).Error; err != nil {
		t.Fatal(err)
	}
	assertFailed(request, "still has an inbound association")
	if err := db.Where("client_id = ? AND inbound_id = ?", client.Id, inbound.Id).Delete(&model.ClientInbound{}).Error; err != nil {
		t.Fatal(err)
	}
	projection := model.RemoteBandwidthProxyBinding{
		NodeID: remote, OriginGUID: guid, InboundID: inbound.Id, RemoteInboundID: 3,
		Bindings: fmt.Sprintf(`[{"clientId":%d,"ownerEmail":%q}]`, client.Id, client.Email),
	}
	if err := db.Create(&projection).Error; err != nil {
		t.Fatal(err)
	}
	assertFailed(request, "suspended proxy ownership")
	assertFailed(wrongGUID, "no unique recorded node removal")
	if err := db.Delete(&projection).Error; err != nil {
		t.Fatal(err)
	}
	StartTrafficWriter()
	t.Cleanup(StopTrafficWriter)
	linkStarted := make(chan struct{})
	linkContinue := make(chan struct{})
	linkResult := make(chan error, 1)
	go func() {
		linkResult <- runSerializedTx(func(tx *gorm.DB) error {
			close(linkStarted)
			<-linkContinue
			return tx.Create(&link).Error
		})
	}()
	<-linkStarted
	type pruneResult struct {
		removed bool
		err     error
	}
	pruneDone := make(chan pruneResult, 1)
	go func() {
		removed, err := svc.PruneNodeCap(t.Context(), nil, client.Email, request)
		pruneDone <- pruneResult{removed, err}
	}()
	close(linkContinue)
	if err := <-linkResult; err != nil {
		t.Fatal(err)
	}
	if result := <-pruneDone; result.removed || result.err == nil || !strings.Contains(result.err.Error(), "still has an inbound association") {
		t.Fatalf("queued cleanup after reattachment returned %+v", result)
	}
	if err := db.Where("client_id = ? AND inbound_id = ?", client.Id, inbound.Id).Delete(&model.ClientInbound{}).Error; err != nil {
		t.Fatal(err)
	}
	for _, duplicateID := range []int{42, 43} {
		if err := nodes.Delete(duplicateID); err != nil {
			t.Fatal(err)
		}
	}
	duplicateRequest := request
	duplicateCap := row.NodeBitsPerSecond[siblingKey]
	duplicateRequest.NodeKey, duplicateRequest.NodeID, duplicateRequest.NodeGUID = siblingKey, 42, duplicateGUID
	duplicateRequest.ExpectedBitsPerSecond = &duplicateCap
	assertFailed(duplicateRequest, "no unique recorded node removal")
	replacement := createBandwidthIdentityTestNode(t, nodes, duplicateRequest.NodeID, "replacement", "unrelated-replacement-guid")
	if err := nodes.Delete(replacement.Id); err != nil {
		t.Fatal(err)
	}
	duplicateRequest.NodeGUID = "unrelated-replacement-guid"
	assertFailed(duplicateRequest, "no unique recorded node removal")
	if removed, err := svc.PruneNodeCap(t.Context(), nil, client.Email, request); !removed || err != nil {
		t.Fatalf("cleanup returned %t, %v", removed, err)
	}
	if removed, err := svc.PruneNodeCap(t.Context(), nil, client.Email, request); removed || err != nil {
		t.Fatalf("cleanup retry returned %t, %v", removed, err)
	}
	var saved model.ClientBandwidth
	if err := db.First(&saved, "client_id = ?", client.Id).Error; err != nil || saved.TotalBitsPerSecond != row.TotalBitsPerSecond ||
		!saved.ExplicitTotal || !maps.Equal(saved.NodeBitsPerSecond, map[string]int64{siblingKey: 12_000_000}) {
		t.Fatalf("cleanup changed other policy fields: %+v, %v", saved, err)
	}
}

func applyBandwidthTestHeartbeat(t *testing.T, nodes *NodeService, id int, patch HeartbeatPatch) error {
	t.Helper()
	node, err := nodes.GetById(id)
	if err != nil {
		return err
	}
	updated, err := nodes.UpdateHeartbeatForManualProbe(t.Context(), node, patch)
	if err == nil && !updated {
		return ErrStaleNodeHeartbeat
	}
	return err
}

func createBandwidthIdentityTestNode(t *testing.T, nodes *NodeService, id int, name, guid string) model.Node {
	t.Helper()
	node := model.Node{Id: id, Name: name, Address: "bandwidth.test", Port: 2053}
	if err := nodes.Create(&node); err != nil {
		t.Fatal(err)
	}
	if err := applyBandwidthTestHeartbeat(t, nodes, id, HeartbeatPatch{Guid: guid, Status: "offline"}); err != nil {
		t.Fatal(err)
	}
	return node
}

func TestClientBandwidthPruneRejectsReplacedNodeIdentity(t *testing.T) {
	db := initNodeSnapshotDB(t, filepath.Join(t.TempDir(), "bandwidth-replaced.db"))
	setTestBandwidthAuthorityPeer(t, 0)
	nodes := &NodeService{}
	client := model.ClientRecord{Email: "replaced-node@example.test"}
	if err := db.Create(&client).Error; err != nil {
		t.Fatal(err)
	}
	const id, key, oldGUID, newGUID = 61, "node:61", "physical-original", "physical-replacement"
	createBandwidthIdentityTestNode(t, nodes, id, "replaced", oldGUID)
	cap := int64(30_000_000)
	row := model.ClientBandwidth{ClientID: client.Id, NodeBitsPerSecond: map[string]int64{key: cap, "node:64": 0}}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	// Routine and empty reports preserve the first identity. A later report of
	// the old GUID cannot restore continuity after the address served a replacement.
	for _, guid := range []string{"", oldGUID} {
		if err := applyBandwidthTestHeartbeat(t, nodes, id, HeartbeatPatch{Guid: guid, Status: "offline"}); err != nil {
			t.Fatal(err)
		}
	}
	var identity model.RemovedBandwidthNode
	if err := db.Take(&identity, "node_id = ?", id).Error; err != nil || !identity.Continuous || identity.GUID != oldGUID {
		t.Fatalf("routine heartbeat changed continuous identity: %+v, %v", identity, err)
	}
	const callback = "test:reject_node_identity_rotation"
	rejectRotation := errors.New("identity update refused")
	if err := db.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Model.(*model.RemovedBandwidthNode); ok {
			_ = tx.AddError(rejectRotation)
		}
	}); err != nil {
		t.Fatal(err)
	}
	failedRotation := applyBandwidthTestHeartbeat(t, nodes, id, HeartbeatPatch{Guid: newGUID, Status: "offline"})
	if err := db.Callback().Update().Remove(callback); err != nil {
		t.Fatal(err)
	}
	var actualNode model.Node
	if err := db.Take(&actualNode, "id = ?", id).Error; err != nil || !errors.Is(failedRotation, rejectRotation) || actualNode.Guid != oldGUID {
		t.Fatalf("failed history update changed the node: GUID %q, heartbeat error %v, read error %v", actualNode.Guid, failedRotation, err)
	}
	for _, guid := range []string{newGUID, oldGUID, newGUID} {
		if err := applyBandwidthTestHeartbeat(t, nodes, id, HeartbeatPatch{Guid: guid, Status: "offline"}); err != nil {
			t.Fatal(err)
		}
	}
	createBandwidthIdentityTestNode(t, nodes, 62, "original-still-exists", oldGUID)
	live := ClientBandwidthPrune{
		ClientID: client.Id, NodeKey: key, NodeID: id, NodeGUID: newGUID,
		ExpectedBitsPerSecond: &cap, Confirmation: bandwidthAccountRevoked,
	}
	if removed, err := (ClientBandwidthService{}).PruneNodeCap(t.Context(), nil, client.Email, live); removed || err == nil ||
		!strings.Contains(err.Error(), "no continuous identity history") {
		t.Fatalf("live cleanup after identity replacement returned %t, %v", removed, err)
	}
	for range 2 {
		if err := nodes.Delete(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Take(&identity, "node_id = ?", id).Error; err != nil || identity.Continuous || !identity.Retired || identity.GUID != oldGUID {
		t.Fatalf("node removal changed the ambiguous history: %+v, %v", identity, err)
	}
	for _, guid := range []string{newGUID, oldGUID, "unrelated-physical-guid"} {
		request := ClientBandwidthPrune{
			ClientID: client.Id, NodeKey: key, NodeID: id, NodeGUID: guid,
			ExpectedBitsPerSecond: &cap, Confirmation: bandwidthNodeRetired,
		}
		if removed, err := (ClientBandwidthService{}).PruneNodeCap(t.Context(), nil, client.Email, request); removed || err == nil ||
			!strings.Contains(err.Error(), "no unique recorded node removal") {
			t.Fatalf("cleanup for GUID %s returned %t, %v", guid, removed, err)
		}
	}
	var saved model.ClientBandwidth
	if err := db.First(&saved, "client_id = ?", client.Id).Error; err != nil || !maps.Equal(saved.NodeBitsPerSecond, row.NodeBitsPerSecond) {
		t.Fatalf("failed cleanup changed the policy: %+v, %v", saved, err)
	}
	legacy := model.Node{Id: 63, Name: "pre-upgrade", Guid: "legacy-unproven-guid"}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	if err := nodes.Delete(legacy.Id); err != nil {
		t.Fatal(err)
	}
	createBandwidthIdentityTestNode(t, nodes, legacy.Id, "reused-legacy-id", "replacement-for-legacy")
	if err := nodes.Delete(legacy.Id); err != nil {
		t.Fatal(err)
	}
	identity = model.RemovedBandwidthNode{}
	if err := db.Take(&identity, "node_id = ?", legacy.Id).Error; err != nil || identity.Continuous || !identity.Retired || identity.GUID != "" {
		t.Fatalf("deleting and reusing a legacy ID invented continuous identity: %+v, %v", identity, err)
	}
	const previouslyAllocatedID = 64
	createBandwidthIdentityTestNode(t, nodes, previouslyAllocatedID, "recycled-migration-id", "new-guid-for-old-cap")
	identity = model.RemovedBandwidthNode{}
	if err := db.Take(&identity, "node_id = ?", previouslyAllocatedID).Error; err != nil || identity.Continuous {
		t.Fatalf("a new lifecycle inherited a cap from an unrecorded previous node: %+v, %v", identity, err)
	}
}
