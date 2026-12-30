package bandwidthruntime

import (
	"bytes"
	"maps"
	"slices"
	"strings"
)

// Optional status header on authenticated exchanges. The digest binds the
// compact per-ID decisions to one verified policy (sorted managed IDs).
// No credentials or account names appear in HTTP headers.
const (
	warmupStatus    = "warmup"
	normalStatus    = 'N'
	localStatus     = 'L'
	withdrawnStatus = 'W'
)

func (a *automaticAuthority) exchangeStatus(nodeID string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	ack := a.ack[nodeID]
	if ack.digest == "" || len(ack.clientIDs) == 0 {
		return ""
	}
	var peerFailure bool
	for other, peer := range a.ack {
		if other != nodeID && peer.failed {
			peerFailure = true
			break
		}
	}
	if !ack.failed && !peerFailure && a.desired != nil {
		return ""
	}
	modes := make([]byte, 0, len(ack.clientIDs))
	affected := false
	for _, key := range slices.Sorted(maps.Keys(ack.clientIDs)) {
		id := ack.canonicalIDs[key]
		old := ack.accounts[id]
		plan := a.desired[id]
		wanted, attached := plan.peers[nodeID]
		_, changing := ack.uncertain[id]
		_, changingEmail := ack.uncertainEmails[old.account.Email]
		mode := byte(normalStatus)
		switch {
		case a.desired != nil && (!attached || !old.sameIdentity(wanted)):
			// The full policy did not reach the node. Fence the old identity
			// even if it still holds a positive grant.
			mode = withdrawnStatus
		case a.desired == nil && (changing || changingEmail):
			// A failed read cannot resolve an ambiguous identity transition.
			mode = withdrawnStatus
		case ack.failed || a.desired == nil || (peerFailure && !a.confirmed(id, plan, false)):
			mode = localStatus
		}
		modes = append(modes, mode)
		affected = affected || mode != normalStatus
	}
	if !affected {
		return ""
	}
	return ack.digest + "." + string(modes)
}

func (n *Node) unavailableLocked(id string) bool {
	return n.warmingUp || n.controls[id] == localStatus
}

func (n *Node) applyExchangeStatusLocked(status string) error {
	n.warmingUp = status == warmupStatus
	// A previously received withdrawal is lifted only by a verified full
	// policy publication, never by a blank exchange or another outage.
	for id, mode := range n.controls {
		if mode != withdrawnStatus {
			delete(n.controls, id)
		}
	}
	if n.policy == nil || n.policy.state == nil {
		return nil
	}
	digest, modes, ok := strings.Cut(status, ".")
	if !ok || digest != n.policy.state.digest || len(modes) != len(n.clientIDs) ||
		strings.Trim(modes, "NLW") != "" {
		return nil
	}
	if n.controls == nil {
		n.controls = make(map[string]byte)
	}
	mask := bytes.Repeat([]byte{normalStatus}, len(n.clientIDs))
	revoked := false
	for index, id := range n.clientIDs {
		if n.controls[id] == withdrawnStatus {
			mask[index] = withdrawnStatus
			revoked = true
			continue
		}
		n.controls[id] = modes[index]
		if modes[index] == withdrawnStatus {
			n.revokeClientLocked(id)
			mask[index] = withdrawnStatus
			revoked = true
		}
	}
	if revoked && n.policy.savedWithdrawals != string(mask) {
		n.policy.durableDigest = ""
		if _, err := n.policy.file.save(n.policy.state.snapshot, string(mask)); err != nil {
			return err
		}
		n.policy.savedWithdrawals = string(mask)
	}
	return nil
}
