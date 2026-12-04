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

	lastAdmitted  time.Time
	window        time.Time
	admittedBytes int64
	previousBytes int64
	pressureUntil time.Time
}

func (d *clientDemand) clearHistory() {
	d.lastAdmitted = time.Time{}
	d.window = time.Time{}
	d.admittedBytes = 0
	d.previousBytes = 0
	d.pressureUntil = time.Time{}
}

func (d *clientDemand) advance(now time.Time) {
	window := now.Truncate(demandWindow)
	if d.window.Equal(window) {
		return
	}
	d.previousBytes = 0
	if d.window.Add(demandWindow).Equal(window) {
		d.previousBytes = d.admittedBytes
	}
	d.window = window
	d.admittedBytes = 0
}

func (d *clientDemand) admit(now time.Time, size int) {
	d.advance(now)
	d.admittedBytes += min(int64(size), math.MaxInt64/8-d.admittedBytes)
	d.lastAdmitted = now
}

func (d *clientDemand) request(now time.Time, capRate, grantRate int64, idle time.Duration) int64 {
	d.advance(now)
	currentRate, previousRate := d.admittedBytes*8, d.previousBytes*8
	if d.pending == 0 && !now.Before(d.lastAdmitted.Add(idle)) && currentRate == 0 && previousRate == 0 {
		return 0
	}

	// Require most of one second of authorized capacity and enough real traffic
	// to saturate the startup probe. A small packet cannot saturate a tiny grant.
	probeRate := min(demandProbeRate, max(1, capRate/32))
	if grantRate > 0 {
		threshold := max(grantRate, probeRate)
		threshold -= threshold / 4
		if now.Before(d.pressureUntil) && d.pendingBytes >= 2*1024 {
			// Keep established pressure when a substantial request is still
			// queued and real traffic continues, even if scheduling limits goodput.
			threshold = max(probeRate, grantRate/4)
		}
		threshold = max(16, threshold)
		var evidenceUntil time.Time
		switch {
		case currentRate >= threshold:
			evidenceUntil = d.window.Add(3 * demandWindow)
		case previousRate >= threshold:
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
	backlogRate := min(d.pendingBytes, math.MaxInt64/8) * 8
	return min(capRate, max(probeRate, backlogRate, currentRate, previousRate))
}
