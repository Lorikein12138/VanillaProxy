package bandwidthruntime

import (
	"context"
	"math"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidth"
)

const (
	demandWindow          = time.Second
	demandProbeRate       = 64_000
	maxColdBacklog        = 8 * bandwidth.MaxChunkBytes
	demandProbeApplyLimit = 6 * demandWindow
	demandReductionApply  = 6 * demandWindow
	demandReductionSample = 5 * demandWindow
)

type demandSample struct {
	bytes   int64
	grant   int64
	permits uint8
}

type demandReduction struct {
	grant      int64
	admitted   int64
	target     int64
	applied    int64
	deadline   time.Time
	retryAfter time.Time
}

// A clientDemand is owned by the node lock. Policy withdrawal retires this
// entire instance so waiters cannot affect a replacement with the same ID.
type clientDemand struct {
	// A fresh competing flow needs one fair trial even if a probe grant itself
	// depresses throughput below the saturation threshold.
	competitiveTrialUntil time.Time
	pending               int
	pendingBytes          int64
	waiters               map[context.Context]context.CancelFunc
	fallback              *localFallback

	lastAdmitted time.Time
	window       time.Time
	current      demandSample
	previous     demandSample
	older        demandSample
	grant        int64
	requested    int64
	probedGrant  int64
	probeTarget  int64
	probeUntil   time.Time
	reduction    demandReduction
}

func (d *clientDemand) clearHistory() {
	*d = clientDemand{pending: d.pending, pendingBytes: d.pendingBytes, waiters: d.waiters, fallback: d.fallback}
}

func (d *clientDemand) advance(now time.Time) {
	window := now.Truncate(demandWindow)
	if d.window.Equal(window) {
		return
	}
	switch window.Sub(d.window) {
	case demandWindow:
		d.older, d.previous = d.previous, d.current
	case 2 * demandWindow:
		d.older, d.previous = d.current, demandSample{}
		d.probeUntil = time.Time{}
		d.reduction = demandReduction{}
	default:
		d.older, d.previous = demandSample{}, demandSample{}
		d.probeUntil = time.Time{}
		d.reduction = demandReduction{}
	}
	d.window = window
	d.current = demandSample{grant: d.grant}
}

// A window that straddles an applied rate change cannot prove saturation.
func (d *clientDemand) observeGrant(now time.Time, rate int64) {
	d.advance(now)
	if d.grant == rate {
		return
	}
	if rate > d.grant && d.grant == d.probedGrant && now.Before(d.probeUntil) {
		// The speculative target has served its purpose. Hold only the applied
		// rate while two complete windows can measure it after this change.
		d.probeTarget = rate
		d.probeUntil = d.window.Add(3 * demandWindow)
	} else if rate < d.grant {
		d.probeUntil = time.Time{}
	}
	r := &d.reduction
	if r.grant > 0 && r.retryAfter.IsZero() && rate < r.grant {
		if !r.matches(rate) {
			*r = demandReduction{}
		} else {
			if r.applied == 0 {
				// Start observation at actual application. The transition window
				// is partial, and the next exchange can be later than the samples.
				r.deadline = now.Add(demandReductionSample)
			}
			r.applied = rate
		}
	}
	d.grant = rate
	d.current.grant = 0
	if now.Equal(d.window) && d.current.permits == 0 {
		d.current.grant = rate
	}
	if rate == 0 {
		d.probeUntil = time.Time{}
		d.probedGrant = 0
		d.reduction = demandReduction{}
	}
}

func (d *clientDemand) stopProbe() {
	d.probeUntil = time.Time{}
	d.probedGrant = d.grant
	d.reduction = demandReduction{}
}

func (d *clientDemand) admit(now time.Time, size int) {
	d.advance(now)
	d.current.bytes += min(int64(size), math.MaxInt64/8-d.current.bytes)
	d.current.permits = min(d.current.permits+1, 2)
	d.lastAdmitted = now
}

func (d *clientDemand) request(now time.Time, capRate, grantRate int64, idle time.Duration) int64 {
	d.observeGrant(now, grantRate)
	if d.pending == 0 && !now.Before(d.lastAdmitted.Add(idle)) {
		return 0
	}

	probeRate := min(demandProbeRate, max(1, capRate/32))
	backlogLimit := int64(bandwidth.MaxChunkBytes)
	if grantRate == 0 && d.lastAdmitted.IsZero() {
		backlogLimit = maxColdBacklog
	}
	backlogRate := min(d.pendingBytes, backlogLimit) * 8
	if d.pending == 0 && d.current.permits == 0 && d.previous.permits == 0 {
		d.probeUntil = time.Time{}
		d.reduction = demandReduction{}
	}

	measured := max(d.previous.bytes, d.older.bytes) * 8
	admitted := min(capRate, measured)
	if d.previous.permits+d.older.permits >= 2 {
		admitted += min(admitted/4, capRate-admitted)
	}
	// A permit can finish between polls and briefly leave no pending work.
	// Bytes from this partial window provide a floor, never growth evidence.
	wanted := max(probeRate, backlogRate, admitted, min(grantRate, d.current.bytes*8))
	if grantRate > 0 && grantRate <= backlogRate && admitted == 0 {
		// Let a large pending grant finish accumulating credit at low rates.
		wanted = grantRate
	}
	if d.pending > 0 && d.previous.grant == grantRate && d.previous.permits > 0 && d.older.grant != grantRate {
		wanted = max(wanted, grantRate)
	}
	if d.previous.saturated(grantRate) {
		if d.older.saturated(grantRate) {
			wanted = max(wanted, grantRate)
			if grantRate < capRate && grantRate != d.probedGrant {
				d.probedGrant = grantRate
				d.probeTarget = grantRate + min(capRate-grantRate, 3*min(grantRate, math.MaxInt64/3))
				if grantRate <= maxColdBacklog*8 {
					// A measured, saturated startup grant can make one larger
					// step without spending several seconds on interim rates.
					d.probeTarget = capRate
				}
				// Reassignment may require another peer to apply and acknowledge
				// a smaller grant before this peer can receive the reserved rate.
				d.probeUntil = d.window.Add(demandProbeApplyLimit)
			}
		} else {
			// Give a newly saturated grant another full sample before growing.
			wanted = grantRate
		}
	}
	if now.Before(d.probeUntil) {
		wanted = max(wanted, d.probeTarget)
	} else {
		wanted = d.tryReduction(now, grantRate, measured, wanted)
	}
	if grantRate > 0 && admitted > 0 && d.requested > 0 &&
		wanted >= d.requested-d.requested/10 && wanted <= d.requested+min(d.requested/10, math.MaxInt64-d.requested) {
		wanted = d.requested
	}
	d.requested = min(capRate, wanted)
	return d.requested
}

// A local reduction that also reduces admitted traffic is worth undoing.
// A stable offered rate survives the reduction and needs no protection.
func (d *clientDemand) tryReduction(now time.Time, grant, measured, wanted int64) int64 {
	r := &d.reduction
	sameGrant := grant > 0 && d.previous.grant == grant && d.older.grant == grant
	settled := sameGrant && d.previous.permits > 0 && d.older.permits > 0
	if !r.retryAfter.IsZero() {
		restored := grant >= r.grant-r.grant/10
		usageDropped := restored && sameGrant && measured < r.admitted-r.admitted/6
		if now.Before(r.retryAfter) && (restored || now.Before(r.deadline)) && !usageDropped {
			return max(wanted, r.grant)
		}
		*r = demandReduction{}
	}
	if r.grant > 0 {
		atReducedRate := r.applied != 0 && grant == r.applied && grant < r.grant
		if now.Before(r.deadline) && (!atReducedRate || !settled) {
			return max(wanted, r.target)
		}
		if atReducedRate && d.pending > 0 && measured > 0 && measured < r.admitted-r.admitted/6 {
			// A settled sample can prove the loss. If observation timed out with
			// continued low admissions, try the previously useful rate once.
			r.deadline = now.Add(4 * demandWindow)
			r.retryAfter = now.Add(30 * demandWindow)
			return max(wanted, r.grant)
		}
		*r = demandReduction{}
	}
	if settled && d.pending > 0 && wanted < grant-grant/6 {
		*r = demandReduction{grant: grant, admitted: measured, target: wanted, deadline: now.Add(demandReductionApply)}
	}
	return wanted
}

// A smaller allocation due to another node's demand is not a local rate trial.
func (r demandReduction) matches(rate int64) bool {
	return rate >= r.target-r.target/10 && rate-r.target <= r.target/10
}

func (s demandSample) saturated(rate int64) bool {
	if rate <= 0 || s.grant != rate || s.permits == 0 {
		return false
	}
	// Each successful byte represents eight bits at this sampling interval.
	return rate < 16 || s.bytes*8 >= rate-rate/8
}
