package bandwidthruntime

import (
	"maps"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
)

type bandwidthCapacityPeer struct {
	usage    bandwidthexchange.PolicyCapacityUsage
	accounts map[int]enrolledAccount
}

// BandwidthPolicyCapacity captures the peer policies projected from one
// committed or transactional inventory.
type BandwidthPolicyCapacity map[string]bandwidthCapacityPeer

// HasAutomaticBandwidthPolicy reports whether writes need capacity checks.
func (panel *PanelRuntime) HasAutomaticBandwidthPolicy() bool {
	return panel != nil && panel.automaticPolicy != nil
}

// ProjectBandwidthPolicyCapacity only uses immutable configuration and the
// supplied rows. It does not acquire authority state locks or contact peers.
func (panel *PanelRuntime) ProjectBandwidthPolicyCapacity(rows []BandwidthAccount) (BandwidthPolicyCapacity, error) {
	if !panel.HasAutomaticBandwidthPolicy() {
		return nil, nil
	}
	a := panel.automaticPolicy
	desired, err := a.enroll(rows)
	if err != nil {
		return nil, err
	}
	projected := make(BandwidthPolicyCapacity, len(a.endpoints))
	for _, target := range a.cfg.targets {
		if !a.manages(target.NodeID) {
			continue
		}
		accounts := policyPeerAccounts(target.NodeID, desired)
		candidate, err := makePolicyCandidate(target, accounts)
		if err != nil {
			return nil, err
		}
		projected[target.NodeID] = bandwidthCapacityPeer{usage: candidate.usage, accounts: accounts}
	}
	return projected, nil
}

// ValidateTransition rejects new capacity failures. Existing over-limit
// peers may retain an identical policy or make progress toward all limits.
func (after BandwidthPolicyCapacity) ValidateTransition(before BandwidthPolicyCapacity) error {
	for nodeID, peer := range after {
		if err := peer.usage.Check(nodeID); err != nil {
			old, known := before[nodeID]
			if known && old.usage.Check(nodeID) != nil &&
				(maps.EqualFunc(old.accounts, peer.accounts, enrolledAccount.equal) || reducesExceededCapacity(old.usage, peer.usage)) {
				continue
			}
			return err
		}
	}
	return nil
}

func reducesExceededCapacity(old, next bandwidthexchange.PolicyCapacityUsage) bool {
	if next.ClientIDs > old.ClientIDs || next.Accounts > old.Accounts || next.BodyBytes > old.BodyBytes {
		return false
	}
	return (old.ClientIDs > bandwidthexchange.MaxClients && next.ClientIDs < old.ClientIDs) ||
		(old.Accounts > bandwidthexchange.MaxPolicyAccounts && next.Accounts < old.Accounts) ||
		(old.BodyBytes > bandwidthexchange.MaxPolicyBody && next.BodyBytes < old.BodyBytes)
}
