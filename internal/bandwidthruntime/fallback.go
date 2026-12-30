package bandwidthruntime

import (
	"context"
	"log"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidth"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

// localFallback is shared by all protocols and both directions of one
// enrolled account. It never creates a grant or extends a reservation.
type localFallback struct {
	scheduler  bandwidth.Scheduler
	turn       *semaphore.Weighted
	ctx        context.Context
	cancel     context.CancelFunc
	started    time.Time
	recovering time.Time
	bytes      uint64
}

// awaitActivationLocked returns with n.mu held. A retry re-enters the normal
// lease gate. Never hold the node lock while waiting for a poll or credit.
func (n *Node) awaitActivationLocked(ctx context.Context, id string, size int, demand *clientDemand, activation time.Time) (bool, error) {
	delay := time.Until(activation)
	if demand != nil && n.policy != nil && n.policy.state != nil && len(n.policy.state.owners[id]) != 0 {
		grant, remaining := n.leases.Decision(id)
		switch {
		case grant.BitsPerSecond > 0:
			// A grant raced Wait's negative result.
			return true, nil
		case remaining > 0:
			// A live zero is a decision, including while disconnected.
			delay = remaining
		default:
			if !n.lastExchange.IsZero() {
				delay = n.activationWait - time.Since(n.lastExchange)
			}
			if delay <= 0 || n.unavailableLocked(id) || demand.fallback != nil {
				return n.waitLocalLocked(ctx, id, size, demand)
			}
		}
	}
	if delay <= 0 {
		return false, bandwidthlease.ErrNoActiveLease
	}
	changed := n.changed
	n.mu.Unlock()
	timer := time.NewTimer(delay)
	select {
	case <-ctx.Done():
	case <-timer.C:
	case <-changed:
	}
	timer.Stop()
	n.mu.Lock()
	return true, nil
}

func (n *Node) waitLocalLocked(ctx context.Context, id string, size int, demand *clientDemand) (bool, error) {
	f := demand.fallback
	if f == nil {
		// The enrolled request ceiling is already the smaller of any
		// configured node cap and total. A partition cannot enforce a
		// shared total across nodes, but can still enforce this ceiling.
		f = &localFallback{started: time.Now(), turn: semaphore.NewWeighted(1)}
		rate := n.clientRates[id]
		if err := f.scheduler.SetPolicy(id, bandwidth.Policy{TotalBitsPerSecond: rate}); err != nil {
			return false, err
		}
		f.ctx, f.cancel = context.WithCancel(context.Background())
		demand.fallback = f
		reason := "exchange timeout"
		if n.unavailableLocked(id) {
			reason = "authority unavailable"
		}
		log.Printf("bandwidth node=%q local fallback reason=%q bps=%d, shared total not guaranteed", n.id, reason, rate)
	}
	n.mu.Unlock()
	wait, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.ctx, cancel)
	err := f.turn.Acquire(wait, 1)
	if err == nil {
		err = f.scheduler.Wait(wait, id, n.id, size)
		f.turn.Release(1)
	}
	stop()
	cancel()
	n.mu.Lock()
	if demand.fallback != f {
		return true, nil
	}
	if err == nil {
		f.bytes += uint64(size)
	}
	return false, err
}

func (n *Node) stopFallbackLocked(id, reason string) {
	demand := n.demand[id]
	if demand == nil || demand.fallback == nil {
		return
	}
	f := demand.fallback
	demand.fallback = nil
	f.cancel()
	log.Printf("bandwidth node=%q local fallback ended reason=%q duration=%s bytes=%d", n.id, reason, time.Since(f.started), f.bytes)
}
