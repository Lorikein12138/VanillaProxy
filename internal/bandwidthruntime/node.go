// Package bandwidthruntime composes the distributed bandwidth lease pieces
// for explicitly configured nodes and their root controller.
package bandwidthruntime

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidth"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthtrace"
)

const (
	defaultDemandIdle = 15 * time.Second
	maxActivationWait = 5 * time.Second
)

// NodeConfig describes one opt-in node. ClientRates maps configured canonical
// IDs to their requested rate and hard local ceiling, in bits per second.
// Zero DemandIdle and ActivationWait use 15 seconds and up to five seconds,
// respectively. Root polling must fit two exchanges into the activation wait
// to grant the first attempt.
// Use a new generation when the client set or its configuration changes.
type NodeConfig struct {
	NodeID          string
	Generation      string
	ClientRates     map[string]int64
	Authorize       bandwidthexchange.Authorize
	DemandIdle      time.Duration
	ActivationWait  time.Duration
	automaticPolicy *nodePolicyFile
}

// Node owns one local lease gate shared by its private IPC server and HTTPS
// handler. The caller controls where, or whether, the HTTPS handler is mounted.
type Node struct {
	leases         *bandwidthlease.Node
	ipc            *bandwidthipc.Server
	handler        http.Handler
	id             string
	traceAdmitted  uint64 // Cumulative bytes since node startup for the selected account, protected by mu.
	generation     string
	clientRates    map[string]int64
	clientIDs      []string
	demandIdle     time.Duration
	activationWait time.Duration
	policy         *automaticNodePolicy

	mu           sync.Mutex
	lastWall     time.Time
	lastExchange time.Time
	warmingUp    bool
	controls     map[string]byte
	demand       map[string]*clientDemand
	now          func() time.Time
	changed      chan struct{}
	closed       bool
	close        sync.Once
	closeErr     error
}

var errNodeClosed = errors.New("bandwidth node runtime is closed")

// StartNode opens only a private loopback IPC listener. Pass IPCInfo to the
// managed data-plane child over its private startup channel.
func StartNode(config NodeConfig) (*Node, error) {
	if !bandwidthexchange.ValidIdentity(config.NodeID) || !bandwidthexchange.ValidIdentity(config.Generation) ||
		config.Authorize == nil || (len(config.ClientRates) == 0 && config.automaticPolicy == nil) || len(config.ClientRates) > bandwidthexchange.MaxClients {
		return nil, errors.New("invalid bandwidth node configuration")
	}
	if config.automaticPolicy != nil && len(config.ClientRates) != 0 {
		return nil, errors.New("automatic bandwidth policy requires an empty startup client list")
	}
	if config.DemandIdle == 0 {
		config.DemandIdle = defaultDemandIdle
	}
	if config.ActivationWait == 0 {
		config.ActivationWait = min(maxActivationWait, config.DemandIdle)
	}
	if config.DemandIdle <= 0 || config.DemandIdle >= bandwidthlease.Lifetime || config.ActivationWait <= 0 ||
		config.ActivationWait > min(maxActivationWait, config.DemandIdle) {
		return nil, errors.New("invalid bandwidth demand or activation timing")
	}
	node := &Node{
		id:             config.NodeID,
		generation:     config.Generation,
		clientRates:    make(map[string]int64, len(config.ClientRates)),
		clientIDs:      make([]string, 0, len(config.ClientRates)),
		demandIdle:     config.DemandIdle,
		activationWait: config.ActivationWait,
		demand:         make(map[string]*clientDemand),
		now:            time.Now,
		changed:        make(chan struct{}),
	}
	for clientID, rate := range config.ClientRates {
		if !bandwidthexchange.ValidIdentity(clientID) || rate <= 0 {
			return nil, errors.New("invalid managed bandwidth client")
		}
		node.clientRates[clientID] = rate
		node.clientIDs = append(node.clientIDs, clientID)
	}
	slices.Sort(node.clientIDs)
	var err error
	node.leases, err = bandwidthlease.NewNode(config.NodeID)
	if err != nil {
		return nil, err
	}
	if config.automaticPolicy != nil {
		if err := node.startAutomaticPolicy(config); err != nil {
			return nil, err
		}
	}
	node.handler, err = bandwidthexchange.NewHandler(node.leases, config.NodeID, config.Authorize, node.withSnapshot)
	if err != nil {
		return nil, err
	}
	node.ipc, err = bandwidthipc.Listen(node.acquire)
	if err != nil {
		return nil, err
	}
	return node, nil
}

// Handler returns the exchange endpoint for explicit mounting on HTTPS.
func (n *Node) Handler() http.Handler { return n.handler }

// IPCInfo returns the current private startup capability.
func (n *Node) IPCInfo() bandwidthipc.Info { return n.ipc.Info() }

// Acquire admits sidecar payload against the same lease gate used by IPC.
func (n *Node) Acquire(ctx context.Context, clientID string, payloadBytes int) error {
	return n.acquire(ctx, clientID, payloadBytes)
}

// Close disables exchanges and cancels outstanding local permits.
func (n *Node) Close() error {
	n.close.Do(func() {
		n.mu.Lock()
		n.closed = true
		close(n.changed)
		for clientID := range n.clientRates {
			n.revokeClientLocked(clientID)
		}
		n.mu.Unlock()
		n.closeErr = n.ipc.Close()
	})
	return n.closeErr
}

func (n *Node) acquire(ctx context.Context, clientID string, payloadBytes int) error {
	n.mu.Lock()
	if err := ctx.Err(); err != nil {
		n.mu.Unlock()
		return err
	}
	if n.closed {
		n.mu.Unlock()
		return errNodeClosed
	}
	if _, managed := n.clientRates[clientID]; !managed || n.controls[clientID] == withdrawnStatus {
		n.mu.Unlock()
		return bandwidthlease.ErrNoActiveLease
	}
	if payloadBytes < 0 || payloadBytes > bandwidth.MaxChunkBytes {
		n.mu.Unlock()
		return bandwidth.ErrInvalidChunk
	}
	var demand *clientDemand
	var permit context.Context
	if payloadBytes > 0 {
		demand = n.demand[clientID]
		if demand == nil {
			demand = &clientDemand{}
			n.demand[clientID] = demand
		}
		demand.pending++
		demand.pendingBytes += int64(payloadBytes)
		if n.policy != nil {
			// Revoke must also stop waiters that could retry into a replacement lease.
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			permit = ctx
			if demand.waiters == nil {
				demand.waiters = make(map[context.Context]context.CancelFunc)
			}
			demand.waiters[permit] = cancel
		}
	}
	n.mu.Unlock()

	var activation time.Time
	var err error
	for {
		err = n.leases.Wait(ctx, clientID, payloadBytes)
		n.mu.Lock()
		_, managed := n.clientRates[clientID]
		if n.closed || !managed || (demand != nil && n.demand[clientID] != demand) ||
			!errors.Is(err, bandwidthlease.ErrNoActiveLease) {
			break
		}
		if activation.IsZero() {
			activation = time.Now().Add(n.activationWait)
		}
		retry, result := n.awaitActivationLocked(ctx, clientID, payloadBytes, demand, activation)
		if !retry {
			err = result
			break
		}
		n.mu.Unlock()
	}
	defer n.mu.Unlock()
	currentDemand := demand != nil && n.demand[clientID] == demand
	if n.closed {
		err = errNodeClosed
	} else if _, managed := n.clientRates[clientID]; !managed || (demand != nil && !currentDemand) {
		err = bandwidthlease.ErrNoActiveLease
	} else if ctx.Err() != nil {
		err = ctx.Err()
	}
	if demand != nil {
		delete(demand.waiters, permit)
		demand.pending--
		demand.pendingBytes -= int64(payloadBytes)
		if err == nil {
			now := n.observeTimeLocked()
			demand.admit(now, payloadBytes)
			if bandwidthtrace.Selected(clientID) {
				n.traceAdmitted += uint64(payloadBytes)
			}
		} else if demand.pending == 0 {
			demand.stopProbe()
		}
		if currentDemand && demand.pending == 0 && demand.lastAdmitted.IsZero() {
			n.stopFallbackLocked(clientID, "demand canceled")
			delete(n.demand, clientID)
		}
	}
	return err
}

func (n *Node) withSnapshot(ctx context.Context, _ string, use func(bandwidthexchange.Snapshot) error) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return errNodeClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := n.observeTimeLocked()
	var activeCeilings map[string]int64
	clients := make([]bandwidthexchange.ClientDemand, 0, len(n.demand))
	for _, clientID := range n.clientIDs {
		grant, active := n.leases.Current(clientID)
		if bandwidthtrace.Selected(clientID) && bandwidthtrace.Enabled() {
			log.Printf("bw_trace leaf node=%q seq=%d applied=%d admitted_bytes=%d", n.id, grant.Challenge.Sequence, grant.BitsPerSecond, n.traceAdmitted)
		}
		var requested int64
		var fullShare bool
		if demand := n.demand[clientID]; demand != nil {
			requested = demand.request(now, n.clientRates[clientID], grant.BitsPerSecond, n.demandIdle)
			if requested > 0 && (demand.pending > 0 || now.Before(demand.lastAdmitted.Add(2*demandWindow))) {
				if activeCeilings == nil {
					activeCeilings = make(map[string]int64)
				}
				activeCeilings[clientID] = n.clientRates[clientID]
				// A populated window at its own grant establishes competition for spare
				// capacity, even when the next grant is already being applied.
				if demand.competitiveTrialUntil.IsZero() && demand.pending > 0 &&
					(demand.pending > 1 || demand.older.permits+demand.previous.permits+demand.current.permits >= 2) {
					demand.competitiveTrialUntil = now.Add(demandProbeApplyLimit)
				}
				fullShare = now.Before(demand.competitiveTrialUntil) || demand.previous.saturated(demand.previous.grant) || demand.older.saturated(demand.older.grant)
			}
		}
		if requested == 0 {
			n.stopFallbackLocked(clientID, "idle")
			delete(n.demand, clientID)
		}
		if requested > 0 || active {
			clients = append(clients, bandwidthexchange.ClientDemand{ClientID: clientID, RequestedBitsPerSecond: requested, FullShare: fullShare})
		}
	}
	var status string
	err := use(bandwidthexchange.Snapshot{
		Generation: n.generation, Clients: clients, ActiveCeilings: activeCeilings,
		ReportStatus: func(value string) { status = value },
	})
	// Snapshot processing can apply a grant. Record the change before another
	// permit can be counted, without looking up the rate on each permit.
	appliedAt := n.observeTimeLocked()
	var persistErr error
	if err == nil {
		n.lastExchange = time.Now()
		persistErr = n.applyExchangeStatusLocked(status)
	}
	for clientID, demand := range n.demand {
		grant, remaining := n.leases.Decision(clientID)
		if remaining > 0 {
			n.stopFallbackLocked(clientID, "lease applied")
		} else if f := demand.fallback; f != nil && err == nil {
			switch {
			case n.unavailableLocked(clientID):
				f.recovering = time.Time{}
			case f.recovering.IsZero():
				f.recovering = n.lastExchange
			case n.lastExchange.Sub(f.recovering) >= n.activationWait:
				n.stopFallbackLocked(clientID, "controller awaiting allocation")
			}
		}
		demand.observeGrant(appliedAt, grant.BitsPerSecond)
	}
	if err != nil {
		return err
	}
	close(n.changed)
	n.changed = make(chan struct{})
	return persistErr
}

func (n *Node) observeTimeLocked() time.Time {
	now := n.now()
	wall := now.Round(0)
	if wall.Before(n.lastWall) {
		for _, demand := range n.demand {
			demand.clearHistory()
		}
	}
	n.lastWall = wall
	return now
}

func (n *Node) revokeClientLocked(clientID string) {
	if demand := n.demand[clientID]; demand != nil {
		n.stopFallbackLocked(clientID, "withdrawn")
		for _, cancel := range demand.waiters {
			cancel()
		}
		delete(n.demand, clientID)
	}
	n.leases.Revoke(clientID)
}
