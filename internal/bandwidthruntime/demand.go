package bandwidthruntime

import (
	"context"
	"math"
	"time"
)

const (
	demandWindow    = time.Second
	demandProbeRate = 64_000
)

// A clientDemand is owned by the node lock. Policy withdrawal retires this
// entire instance so waiters cannot affect a replacement with the same ID.
type clientDemand struct {
	pending      int
	pendingBytes int64
	waiters      map[context.Context]context.CancelFunc

	lastAdmitted    time.Time
	window          time.Time
	admittedBytes   int64
	previousBytes   int64
	olderBytes      int64
	admittedPermits uint8
	previousPermits uint8
	pressureUntil   time.Time
}

func (d *clientDemand) clearHistory() {
	d.lastAdmitted = time.Time{}
	d.window = time.Time{}
	d.admittedBytes = 0
	d.previousBytes = 0
	d.olderBytes = 0
	d.admittedPermits = 0
	d.previousPermits = 0
	d.pressureUntil = time.Time{}
}

func (d *clientDemand) advance(now time.Time) {
	window := now.Truncate(demandWindow)
	if d.window.Equal(window) {
		return
	}
	if d.window.Add(demandWindow).Equal(window) {
		d.olderBytes = d.previousBytes
		d.previousBytes = d.admittedBytes
		d.previousPermits = d.admittedPermits
	} else {
		d.olderBytes = 0
		d.previousBytes = 0
		d.previousPermits = 0
	}
	d.window = window
	d.admittedBytes = 0
	d.admittedPermits = 0
}

func (d *clientDemand) admit(now time.Time, size int) {
	d.advance(now)
	d.admittedBytes += min(int64(size), math.MaxInt64/8-d.admittedBytes)
	d.admittedPermits = min(d.admittedPermits+1, 2)
	d.lastAdmitted = now
}

func (d *clientDemand) request(now time.Time, capRate, grantRate int64, idle time.Duration) int64 {
	d.advance(now)
	currentRate, previousRate := d.admittedBytes*8, d.previousBytes*8
	if d.pending == 0 && !now.Before(d.lastAdmitted.Add(idle)) && currentRate == 0 && previousRate == 0 {
		return 0
	}

	probeRate := min(demandProbeRate, max(1, capRate/32))
	backlogRate := min(d.pendingBytes, math.MaxInt64/8) * 8
	if grantRate > 0 {
		threshold := max(grantRate, probeRate)
		threshold -= threshold / 4
		maintaining := now.Before(d.pressureUntil) &&
			(d.pendingBytes >= 2*1024 || backlogRate >= max(1, grantRate/4))
		if maintaining {
			// Keep established pressure when a substantial request is still
			// queued and real traffic continues, even if scheduling limits goodput.
			threshold = max(probeRate, grantRate/4)
		}
		// Require sustained work to enter pressure: multiple successful
		// permits in one busy window, or two adjacent busy windows. Keep the
		// last two completed rates as evidence when polling at the bucket boundary.
		var evidenceUntil time.Time
		switch {
		case currentRate >= threshold && (maintaining || d.admittedPermits >= 2 || previousRate >= threshold):
			evidenceUntil = d.window.Add(3 * demandWindow)
		case previousRate >= threshold && (maintaining || d.previousPermits >= 2 || d.olderBytes*8 >= threshold):
			evidenceUntil = d.window.Add(2 * demandWindow)
		}
		if evidenceUntil.After(d.pressureUntil) {
			d.pressureUntil = evidenceUntil
		}
	}
	if now.Before(d.pressureUntil) {
		return capRate
	}

	// A whole pending chunk that needs at least one full window at the
	// current rate keeps that rate in demand while the bucket fills.
	return min(capRate, max(probeRate, backlogRate, currentRate, previousRate))
}
