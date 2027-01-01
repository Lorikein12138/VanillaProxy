package bandwidthruntime

import (
	"fmt"
	"maps"
	"slices"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
)

type bandwidthCapacityPeer struct {
	usage            bandwidthexchange.PolicyCapacityUsage
	accounts         map[int]enrolledAccount
	incompleteShared map[int]struct{}
}

// BandwidthPolicyCapacity captures the peer policies projected from one
// committed or transactional inventory.
type BandwidthPolicyCapacity map[string]bandwidthCapacityPeer

// HasAutomaticBandwidthPolicy reports whether writes need capacity checks.
func (panel *PanelRuntime) HasAutomaticBandwidthPolicy() bool {
	return panel != nil && panel.automaticPolicy != nil
}

// ValidateBandwidthCoverage prevents a new inbound from escaping an existing
// shared cap, or a new limit from being saved without an enforcement point.
// Existing gaps must still allow unrelated edits and removal of the bad link.
func (panel *PanelRuntime) ValidateBandwidthCoverage(before, after []BandwidthAccount) error {
	if !panel.HasAutomaticBandwidthPolicy() {
		return nil
	}
	a := panel.automaticPolicy
	old := make(map[int]BandwidthAccount, len(before))
	for _, row := range before {
		old[row.ID] = row
	}
	for _, row := range after {
		previous := old[row.ID]
		var missing []string
		for key, attach := range row.Attachments {
			// Even an unlimited account must be enrolled before it can use a
			// new physical node. Protocol support is required for capped traffic.
			capped := row.Policy.TotalBitsPerSecond > 0 || row.Policy.NodeBitsPerSecond[key] > 0
			if !capped && panel.HasBandwidthPeer(key) {
				continue
			}
			if a.covers(key, attach) {
				continue
			}
			was, attached := previous.Attachments[key]
			if attached && !a.covers(key, was) && retainedCoverageGap(previous.Policy, row.Policy, key, was, attach) {
				continue
			}
			missing = append(missing, key)
		}
		if len(missing) != 0 {
			slices.Sort(missing)
			return fmt.Errorf("bandwidth cannot be enforced on %v: verify node enrollment and protocol support", missing)
		}
	}
	return nil
}

func retainedCoverageGap(old, next ClientBandwidthPolicy, key string, was, current BandwidthAttachment) bool {
	if next.TotalBitsPerSecond > 0 && old.TotalBitsPerSecond != next.TotalBitsPerSecond {
		return false
	}
	if rate := next.NodeBitsPerSecond[key]; rate > 0 && old.NodeBitsPerSecond[key] != rate {
		return false
	}
	for _, id := range current.InboundIDs {
		if !slices.Contains(was.InboundIDs, id) {
			return false
		}
	}
	if current.Unsupported && !was.Unsupported {
		return false
	}
	for _, binding := range current.Bindings {
		if !slices.Contains(was.Bindings, binding) {
			return false
		}
	}
	return true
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
		// A healthy binding remains in the wire policy when another attachment
		// cannot enforce the shared total. Detaching that peer can make the
		// shared policy fully effective without changing any encoded bytes.
		incomplete := make(map[int]struct{})
		for id, account := range accounts {
			plan := desired[id]
			if account.account.ClientID != "" && !plan.independentCaps && !plan.available {
				incomplete[id] = struct{}{}
			}
		}
		projected[target.NodeID] = bandwidthCapacityPeer{
			usage: candidate.usage, accounts: accounts, incompleteShared: incomplete,
		}
	}
	return projected, nil
}

func (peer bandwidthCapacityPeer) equal(other bandwidthCapacityPeer) bool {
	return maps.Equal(peer.incompleteShared, other.incompleteShared) && maps.EqualFunc(peer.accounts, other.accounts, enrolledAccount.equal)
}

// SamePolicy compares effective bindings and rates, including protocols
// carried by the same physical node and changes to a shared total.
func (after BandwidthPolicyCapacity) SamePolicy(before BandwidthPolicyCapacity) bool {
	return maps.EqualFunc(after, before, bandwidthCapacityPeer.equal)
}

// ValidateTransition rejects new capacity failures. Existing over-limit
// peers may retain an identical policy or make progress toward all limits.
func (after BandwidthPolicyCapacity) ValidateTransition(before BandwidthPolicyCapacity) error {
	for nodeID, peer := range after {
		if err := peer.usage.Check(nodeID); err != nil {
			old, known := before[nodeID]
			if known && old.usage.Check(nodeID) != nil {
				if old.equal(peer) || reducesExceededCapacity(old.usage, peer.usage) {
					continue
				}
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
