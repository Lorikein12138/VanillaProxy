package bandwidthruntime

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

// MaxPanelBitsPerSecond is the largest exact JavaScript integer.
const MaxPanelBitsPerSecond = 1<<53 - 1

type BandwidthTotalMode string

const (
	BandwidthTotalInherit   BandwidthTotalMode = "inherit"
	BandwidthTotalLimited   BandwidthTotalMode = "limited"
	BandwidthTotalUnlimited BandwidthTotalMode = "unlimited"
)

// ClientBandwidthPolicy contains the overrides for one persistent client ID.
type ClientBandwidthPolicy struct {
	TotalBitsPerSecond int64              `json:"totalBitsPerSecond"`
	NodeBitsPerSecond  map[string]int64   `json:"nodeBitsPerSecond"`
	TotalMode          BandwidthTotalMode `json:"totalMode,omitempty"`
}

func (policy ClientBandwidthPolicy) Mode() BandwidthTotalMode {
	if policy.TotalMode != "" {
		return policy.TotalMode
	}
	if policy.TotalBitsPerSecond > 0 {
		return BandwidthTotalLimited
	}
	return BandwidthTotalInherit
}

func (policy ClientBandwidthPolicy) ValidTotal() bool {
	switch policy.Mode() {
	case BandwidthTotalLimited:
		return policy.TotalBitsPerSecond > 0 && policy.TotalBitsPerSecond <= MaxPanelBitsPerSecond
	case BandwidthTotalInherit, BandwidthTotalUnlimited:
		return policy.TotalBitsPerSecond == 0
	default:
		return false
	}
}

// PolicyReader returns overrides for an existing client, or an error if its
// record cannot be read. An existing client without overrides inherits defaults.
type PolicyReader interface {
	ReadClientBandwidth(ctx context.Context, clientID int) (ClientBandwidthPolicy, error)
}

func (cfg *PanelConfig) registerPanelPeer(peer panelPeerFile) error {
	key := peer.PanelNodeKey
	if key == "" {
		return nil
	}
	if !validPanelNodeKey(key) {
		return errors.New("invalid bandwidth panel authority node binding")
	}
	if _, exists := cfg.panelPeers[key]; exists {
		return errors.New("duplicate bandwidth panel authority node binding")
	}
	if key == "local" && (cfg.node == nil || cfg.node.NodeID != peer.ID || cfg.node.Generation != peer.Generation) {
		return errors.New("local bandwidth panel authority node binding requires the matching node role")
	}
	cfg.panelPeers[key] = peer.ID
	return nil
}

func validPanelNodeKey(key string) bool {
	if key == "local" {
		return true
	}
	if guid, ok := strings.CutPrefix(key, "guid:"); ok {
		return bandwidthexchange.ValidIdentity(guid)
	}
	if rawID, ok := strings.CutPrefix(key, "node:"); ok {
		return validPanelNodeID(rawID)
	}
	if path, ok := strings.CutPrefix(key, "via:"); ok {
		parent, descendant, hasDescendant := strings.Cut(path, ":")
		return hasDescendant && validPanelNodeID(parent) && validPanelNodeID(descendant) && parent != descendant
	}
	return false
}

func validPanelNodeID(rawID string) bool {
	id, err := strconv.Atoi(rawID)
	return err == nil && id > 0 && strconv.Itoa(id) == rawID
}

func (cfg *PanelConfig) resolveLimits(ctx context.Context, nodeID, generation, clientID string, reader PolicyReader) (bandwidthlease.Limits, bool) {
	peer, configured := cfg.limits[nodeID]
	if ctx.Err() != nil || !configured || peer.generation != generation {
		return bandwidthlease.Limits{}, false
	}
	limits, eligible := peer.clients[clientID]
	if !eligible {
		return bandwidthlease.Limits{}, false
	}
	recordID, bound := cfg.panelClients[clientID]
	if !bound {
		return limits, true
	}
	if reader == nil {
		return bandwidthlease.Limits{}, false
	}
	policy, err := reader.ReadClientBandwidth(ctx, recordID)
	if err != nil || ctx.Err() != nil || !policy.ValidTotal() {
		return bandwidthlease.Limits{}, false
	}
	if policy.Mode() == BandwidthTotalUnlimited && peer.automaticPolicy {
		// Automatic peers renew only the account in the confirmed snapshot.
		// A static alias must not re-enable a removed or unmetered account.
		return bandwidthlease.Limits{}, false
	}
	if policy.TotalBitsPerSecond > 0 {
		limits.TotalBitsPerSecond = policy.TotalBitsPerSecond
	}
	if peer.panelNodeKey != "" {
		if rate, exists := policy.NodeBitsPerSecond[peer.panelNodeKey]; exists {
			if rate < 0 || rate > MaxPanelBitsPerSecond {
				return bandwidthlease.Limits{}, false
			}
			limits.NodeBitsPerSecond = rate
		}
	}
	limits.NodeBitsPerSecond = min(limits.NodeBitsPerSecond, limits.TotalBitsPerSecond)
	return limits, true
}

func (cfg *PanelConfig) inheritedBandwidthTotal(clientID int) int64 {
	if alias := cfg.panelCanonicalIDs[clientID]; alias != "" {
		for _, peer := range cfg.limits {
			if limits, exists := peer.clients[alias]; exists {
				return limits.TotalBitsPerSecond
			}
		}
	}
	return 0
}

func (peer panelPeerLimits) legacyAliasLimits(alias string) (bandwidthlease.Limits, bool) {
	limits, exists := peer.clients[alias]
	return limits, exists && !peer.automaticPolicy
}

// Every configured peer for an alias agrees on its startup total.
func (cfg *PanelConfig) legacyBandwidthTotal(alias string) int64 {
	for _, peer := range cfg.limits {
		if limits, exists := peer.legacyAliasLimits(alias); exists {
			return limits.TotalBitsPerSecond
		}
	}
	return 0
}

// ClientBandwidthStartupLimits describes configuration visible to this panel.
// An alias on a legacy peer can stay active even without a current DB attachment.
func (panel *PanelRuntime) ClientBandwidthStartupLimits(clientID int) (inherited int64, legacyNodes []string) {
	if panel == nil || panel.policyConfig == nil {
		return 0, nil
	}
	cfg := panel.policyConfig
	alias := cfg.panelCanonicalIDs[clientID]
	if alias == "" {
		return 0, nil
	}
	for nodeID, peer := range cfg.limits {
		if _, exists := peer.legacyAliasLimits(alias); !exists {
			continue
		}
		key := peer.panelNodeKey
		if key == "" {
			key = nodeID
		}
		legacyNodes = append(legacyNodes, key)
	}
	slices.Sort(legacyNodes)
	return cfg.inheritedBandwidthTotal(clientID), legacyNodes
}

// HasBandwidthPeer reports whether the physical panel node is configured for
// bandwidth enforcement, independently of its current connection or clients.
func (panel *PanelRuntime) HasBandwidthPeer(nodeKey string) bool {
	if panel == nil || panel.policyConfig == nil {
		return false
	}
	_, configured := panel.policyConfig.panelPeers[nodeKey]
	return configured
}

// ClientBandwidthAvailable reports whether each associated physical node has
// a startup binding that can enforce the database policy for this client.
func (panel *PanelRuntime) ClientBandwidthAvailable(clientID int, email string, nodeKeys map[string]struct{}) bool {
	if panel == nil || panel.policyConfig == nil || len(nodeKeys) == 0 {
		return false
	}
	cfg := panel.policyConfig
	canonicalID, bound := cfg.panelCanonicalIDs[clientID]
	if !bound {
		return false
	}
	for key := range nodeKeys {
		peerID := cfg.panelPeers[key]
		if _, eligible := cfg.limits[peerID].clients[canonicalID]; !eligible {
			return false
		}
		if key == "local" && cfg.accounts[email] != canonicalID {
			return false
		}
	}
	return true
}

// ClientBandwidthPolicyAvailable checks the committed policy and membership
// against acknowledged automatic enrollment or the legacy startup bindings.
func (panel *PanelRuntime) ClientBandwidthPolicyAvailable(row BandwidthAccount) bool {
	available, _ := panel.ClientBandwidthPolicyStatus(row)
	return available
}

// ClientBandwidthPolicyStatus reports readiness and whether automatic peers
// still need to confirm the saved policy.
func (panel *PanelRuntime) ClientBandwidthPolicyStatus(row BandwidthAccount) (available, pending bool) {
	if panel == nil {
		return false, false
	}
	if automatic := panel.automaticPolicy; automatic != nil {
		plan, err := automatic.enrollment(row)
		if err != nil {
			return false, false
		}
		automatic.mu.RLock()
		defer automatic.mu.RUnlock()
		ready := automatic.desired != nil && automatic.confirmed(row.ID, plan, true)
		return plan.available && ready, len(plan.peers) != 0 && !ready
	}
	keys := make(map[string]struct{}, len(row.Attachments))
	for key := range row.Attachments {
		keys[key] = struct{}{}
	}
	return panel.ClientBandwidthAvailable(row.ID, row.Email, keys), false
}
