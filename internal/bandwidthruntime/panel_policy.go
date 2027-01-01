package bandwidthruntime

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
)

// MaxPanelBitsPerSecond is the largest exact JavaScript integer.
const MaxPanelBitsPerSecond = 1<<53 - 1

type BandwidthTotalMode string

const (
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
	return BandwidthTotalUnlimited
}

func (policy ClientBandwidthPolicy) ValidTotal() bool {
	switch policy.Mode() {
	case BandwidthTotalLimited:
		return policy.TotalBitsPerSecond > 0 && policy.TotalBitsPerSecond <= MaxPanelBitsPerSecond
	case BandwidthTotalUnlimited:
		return policy.TotalBitsPerSecond == 0
	default:
		return false
	}
}

func (cfg *PanelConfig) registerPanelPeer(peer panelPeerFile) error {
	key := peer.PanelNodeKey
	if !ValidPanelNodeKey(key) || strings.HasPrefix(key, "via:") {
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

// ValidPanelNodeKey reports whether key identifies a physical node in a client policy.
func ValidPanelNodeKey(key string) bool {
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

// HasBandwidthPeer reports whether the physical panel node is configured for
// bandwidth enforcement, independently of its current connection or clients.
func (panel *PanelRuntime) HasBandwidthPeer(nodeKey string) bool {
	if !panel.HasAutomaticBandwidthPolicy() {
		return false
	}
	_, configured := panel.automaticPolicy.cfg.panelPeers[nodeKey]
	return configured
}

// BandwidthPeerReady requires both authenticated policy and live lease traffic.
func (panel *PanelRuntime) BandwidthPeerReady(key, instance string) bool {
	return instance != "" && panel.confirmedBandwidthProcess(key) == instance
}

// BandwidthPeerMismatch distinguishes an active policy on the wrong server
// from a peer still waiting for a new exchange after a restart.
func (panel *PanelRuntime) BandwidthPeerMismatch(key, instance string) bool {
	confirmed := panel.confirmedBandwidthProcess(key)
	return instance != "" && confirmed != "" && confirmed != instance
}

func (panel *PanelRuntime) confirmedBandwidthProcess(key string) string {
	if !panel.HasBandwidthPeer(key) || panel.poller == nil {
		return ""
	}
	a := panel.automaticPolicy
	id := a.cfg.panelPeers[key]
	a.mu.RLock()
	defer a.mu.RUnlock()
	ack := a.ack[id]
	if ack.current && !ack.degraded && panel.poller.leaseExchangeReady(id, ack.instance, time.Now()) {
		return ack.instance
	}
	return ""
}

// ManagedNodeKeys returns the physical targets offered for client edits.
// A nil slice preserves standalone panels without automatic distribution.
func (panel *PanelRuntime) ManagedNodeKeys() []string {
	if !panel.HasAutomaticBandwidthPolicy() {
		return nil
	}
	return slices.Sorted(maps.Keys(panel.automaticPolicy.cfg.panelPeers))
}

// ClientBandwidthPolicyAvailable checks the committed policy and membership
// against acknowledged automatic enrollment.
func (panel *PanelRuntime) ClientBandwidthPolicyAvailable(row BandwidthAccount) bool {
	available, _ := panel.ClientBandwidthPolicyStatus(row)
	return available
}

// ClientBandwidthPolicyStatus reports readiness and whether automatic peers
// still need to confirm the saved policy.
func (panel *PanelRuntime) ClientBandwidthPolicyStatus(row BandwidthAccount) (available, pending bool) {
	available, pending, _ = panel.ClientBandwidthPolicyReadiness(row)
	return available, pending
}

// ClientBandwidthPolicyReadiness reports the saved policy's status and the
// physical targets that cannot enforce it with the current configuration.
func (panel *PanelRuntime) ClientBandwidthPolicyReadiness(row BandwidthAccount) (available, pending bool, unavailableNodeKeys []string) {
	if panel == nil || panel.automaticPolicy == nil {
		return false, false, nil
	}
	automatic := panel.automaticPolicy
	plan, err := automatic.enrollment(row)
	if err != nil {
		return false, false, nil
	}
	shared := row.Policy.TotalBitsPerSecond > 0
	hasNodeCap := false
	for key := range row.Attachments {
		if row.Policy.NodeBitsPerSecond[key] > 0 {
			hasNodeCap = true
			break
		}
	}
	var cappedPeers []string
	for key, attach := range row.Attachments {
		if !shared && row.Policy.NodeBitsPerSecond[key] == 0 && hasNodeCap {
			continue
		}
		peerID := automatic.cfg.panelPeers[key]
		if !automatic.covers(key, attach) {
			unavailableNodeKeys = append(unavailableNodeKeys, key)
		} else if shared || hasNodeCap {
			cappedPeers = append(cappedPeers, peerID)
		}
	}
	slices.Sort(unavailableNodeKeys)
	nodeOnly := !shared && hasNodeCap
	automatic.mu.RLock()
	defer automatic.mu.RUnlock()
	ready := automatic.desired != nil && automatic.confirmed(row.ID, plan, !nodeOnly)
	if ready {
		if shared && len(unavailableNodeKeys) > 0 {
			return false, false, unavailableNodeKeys
		}
		// Uncapped peers still confirm membership and revocations above. Only
		// the capped peers need live bindings and a working lease exchange.
		now := time.Now()
		for _, peerID := range cappedPeers {
			ack := automatic.ack[peerID]
			if _, live := ack.readyEmails[row.Email]; !ack.current || !live ||
				(panel.poller != nil && !panel.poller.leaseExchangeReady(peerID, ack.instance, now)) {
				return false, true, unavailableNodeKeys
			}
		}
		if len(cappedPeers) > 0 && panel.poller != nil {
			perNode := make(map[string]int64, len(cappedPeers))
			for _, peerID := range cappedPeers {
				if rate := plan.peers[peerID].limits.NodeBitsPerSecond; rate > 0 {
					perNode[peerID] = rate
				}
			}
			if !panel.poller.authority.WithinLimits(automatic.canonicalID(row.ID), row.Policy.TotalBitsPerSecond, perNode) {
				return false, true, unavailableNodeKeys
			}
		}
		if nodeOnly {
			return len(unavailableNodeKeys) == 0, false, unavailableNodeKeys
		}
		return plan.available, false, unavailableNodeKeys
	}
	if len(plan.peers) != 0 {
		return false, true, unavailableNodeKeys
	}
	// The final attachment can be removed before its old node receives the
	// revocation. Show pending while there is evidence of an outstanding policy.
	for _, ack := range automatic.ack {
		_, applied := ack.accounts[row.ID]
		_, emailApplied := ack.emailIDs[row.Email]
		_, uncertain := ack.uncertain[row.ID]
		_, emailUncertain := ack.uncertainEmails[row.Email]
		if applied || emailApplied || uncertain || emailUncertain {
			return false, true, unavailableNodeKeys
		}
	}
	return false, false, unavailableNodeKeys
}
