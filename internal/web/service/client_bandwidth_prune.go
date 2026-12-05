package service

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthruntime"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

const (
	bandwidthAccountRevoked = "account-revoked"
	bandwidthNodeRetired    = "node-retired"
)

type ClientBandwidthPrune struct {
	ClientID              int    `json:"clientId"`
	NodeKey               string `json:"nodeKey"`
	NodeID                int    `json:"nodeId"`
	NodeGUID              string `json:"nodeGuid"`
	ExpectedBitsPerSecond *int64 `json:"expectedBitsPerSecond"`
	Confirmation          string `json:"confirmation"`
}

func DecodeClientBandwidthPrune(body io.Reader) (ClientBandwidthPrune, error) {
	var request ClientBandwidthPrune
	err := jsonv2.UnmarshalRead(body, &request, jsonv2.RejectUnknownMembers(true))
	if err != nil {
		return request, errors.New("invalid bandwidth node cap cleanup request")
	}
	return request, request.validate()
}

func (request ClientBandwidthPrune) validate() error {
	if request.ClientID <= 0 || request.ExpectedBitsPerSecond == nil || *request.ExpectedBitsPerSecond < 0 ||
		*request.ExpectedBitsPerSecond > bandwidthruntime.MaxPanelBitsPerSecond || !bandwidthruntime.ValidPanelNodeKey(request.NodeKey) {
		return errors.New("cleanup requires a client ID, physical node key and the current node cap")
	}
	if strings.HasPrefix(request.NodeKey, "via:") {
		return errors.New("cleanup requires a directly verifiable physical node")
	}
	if request.Confirmation != bandwidthAccountRevoked && request.Confirmation != bandwidthNodeRetired {
		return errors.New("confirm verified account revocation or permanent node retirement before cleanup")
	}
	if request.NodeKey == "local" {
		if request.NodeID != 0 || request.NodeGUID != "" || request.Confirmation != bandwidthAccountRevoked {
			return errors.New("local cleanup requires confirmed account revocation and no remote node identity")
		}
		return nil
	}
	if request.NodeID <= 0 || (strings.HasPrefix(request.NodeKey, "node:") && request.NodeKey != synthNodeGuid(request.NodeID)) {
		return errors.New("cleanup requires the matching direct panel node ID")
	}
	if !bandwidthexchange.ValidIdentity(request.NodeGUID) ||
		(strings.HasPrefix(request.NodeKey, "guid:") && request.NodeKey != "guid:"+request.NodeGUID) {
		return errors.New("cleanup requires the physical node's verified GUID")
	}
	return nil
}

type bandwidthPruneTarget struct {
	nodeID   int
	nodeGUID string
	peerKey  string
}

func (request ClientBandwidthPrune) target(tx *gorm.DB, panel *bandwidthruntime.PanelRuntime) (bandwidthPruneTarget, error) {
	if request.NodeKey == "local" {
		return bandwidthPruneTarget{peerKey: "local"}, nil
	}
	target := bandwidthPruneTarget{nodeID: request.NodeID, nodeGUID: request.NodeGUID}
	if strings.HasPrefix(target.nodeGUID, "node:") && target.nodeGUID != synthNodeGuid(target.nodeID) {
		return target, errors.New("verified synthetic node GUID does not match the direct node ID")
	}
	var nodes []model.Node
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id, guid, enable, status, config_dirty, inbound_sync_mode").
		Where("id = ? OR guid = ?", target.nodeID, target.nodeGUID).Limit(2).Find(&nodes).Error; err != nil {
		return target, err
	}
	byGUID := panel.HasBandwidthPeer("guid:" + target.nodeGUID)
	byID := panel.HasBandwidthPeer(synthNodeGuid(target.nodeID))
	retired := request.Confirmation == bandwidthNodeRetired
	var identities []model.RemovedBandwidthNode
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("node_id = ? OR guid = ?", target.nodeID, target.nodeGUID).
		Limit(2).Find(&identities).Error; err != nil {
		return target, err
	}
	if len(identities) != 1 || identities[0].NodeID != target.nodeID || identities[0].GUID != target.nodeGUID ||
		!identities[0].Continuous || identities[0].Retired != retired {
		if retired {
			return target, errors.New("no unique recorded node removal matches the physical node ID and GUID")
		}
		return target, errors.New("no continuous identity history matches the physical node ID and GUID")
	}
	if retired {
		if len(nodes) != 0 || byGUID || byID {
			return target, errors.New("retired node is still in the panel database or authority topology")
		}
		return target, nil
	}
	if len(nodes) != 1 || nodes[0].Guid != target.nodeGUID || nodes[0].Id != target.nodeID {
		return target, errors.New("cannot uniquely verify the physical node")
	}
	node := nodes[0]
	if !node.Enable || node.Status != "online" || node.ConfigDirty || node.InboundSyncMode == "selected" {
		return target, errors.New("node is disabled, disconnected, pending synchronization or limited to selected inbounds")
	}
	if byGUID == byID {
		return target, errors.New("physical node must have exactly one automatic authority peer")
	}
	target.peerKey = "guid:" + target.nodeGUID
	if byID {
		target.peerKey = synthNodeGuid(target.nodeID)
	}
	return target, nil
}

func (target bandwidthPruneTarget) checkLinks(tx *gorm.DB, clientID int, email string) error {
	var ownerLinks int64
	var proxies []bandwidthProxyInbound
	inbounds := tx.Table("inbounds")
	if target.nodeGUID == "" {
		inbounds = inbounds.Where("inbounds.node_id IS NULL")
	} else {
		inbounds = inbounds.Where("(inbounds.node_id = ? OR inbounds.origin_node_guid IN ?)", target.nodeID,
			[]string{target.nodeGUID, synthNodeGuid(target.nodeID)})
	}
	if err := inbounds.Session(&gorm.Session{}).
		Joins("JOIN client_inbounds ON client_inbounds.inbound_id = inbounds.id").Where("client_inbounds.client_id = ?", clientID).
		Count(&ownerLinks).Error; err != nil {
		return err
	}
	if ownerLinks != 0 {
		return errors.New("client still has an inbound association on this physical node")
	}
	if err := inbounds.Select("protocol, settings").Where("protocol IN ('http', 'mixed')").Scan(&proxies).Error; err != nil {
		return err
	}
	for _, proxy := range proxies {
		accounts, err := bandwidthProxyAccounts(proxy.Protocol, []byte(proxy.Settings))
		if err != nil {
			return errors.New("cannot verify proxy credentials on this physical node")
		}
		for _, account := range accounts {
			if account.ClientID != nil && (*account.ClientID == clientID || target.nodeGUID != "") {
				return errors.New("proxy credentials still refer to a client on this physical node")
			}
		}
	}
	if target.nodeGUID == "" {
		return nil
	}
	var projections []string
	if err := tx.Model(&model.RemoteBandwidthProxyBinding{}).Where("node_id = ? OR origin_guid IN ?", target.nodeID,
		[]string{target.nodeGUID, synthNodeGuid(target.nodeID)}).Pluck("bindings", &projections).Error; err != nil {
		return err
	}
	for _, projection := range projections {
		var bindings []storedRemoteProxyBinding
		if err := json.Unmarshal([]byte(projection), &bindings); err != nil {
			return errors.New("cannot verify stored proxy ownership on this physical node")
		}
		for _, binding := range bindings {
			if binding.ClientID <= 0 || binding.ClientID == clientID || strings.EqualFold(binding.OwnerEmail, email) {
				return errors.New("active or suspended proxy ownership still refers to the client or is unverified")
			}
		}
	}
	return nil
}

// PruneNodeCap deletes one observed node cap after proving its related topology
// and checking the operator's separately verified data-plane revocation.
func (ClientBandwidthService) PruneNodeCap(ctx context.Context, panel *bandwidthruntime.PanelRuntime, email string, request ClientBandwidthPrune) (bool, error) {
	if err := request.validate(); err != nil {
		return false, err
	}
	if panel == nil {
		panel = clientBandwidthAuthority.Load()
	}
	if !panel.HasAutomaticBandwidthPolicy() {
		return false, errors.New("bandwidth node cap cleanup requires the automatic authority")
	}
	removed := false
	err := runSerializedTx(func(tx *gorm.DB) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var client model.ClientRecord
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id").Where("id = ? AND email = ?", request.ClientID, email).Take(&client).Error; err != nil {
			return err
		}
		var row model.ClientBandwidth
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&row, "client_id = ?", client.Id).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		current, present := row.NodeBitsPerSecond[request.NodeKey]
		if !present {
			return nil
		}
		if current != *request.ExpectedBitsPerSecond {
			return errors.New("node cap changed since it was verified; read and verify it again")
		}
		target, err := request.target(tx, panel)
		if err != nil {
			return err
		}
		if err := target.checkLinks(tx, client.Id, email); err != nil {
			return err
		}
		if request.Confirmation == bandwidthAccountRevoked && !panel.BandwidthPeerConfirmedRemoval(target.peerKey, client.Id, email) {
			return errors.New("automatic node has no current full confirmation of account removal")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		delete(row.NodeBitsPerSecond, request.NodeKey)
		result := tx.Model(&row).Select("node_bits_per_second").Updates(row)
		removed = result.RowsAffected == 1
		return result.Error
	})
	return removed && err == nil, err
}
