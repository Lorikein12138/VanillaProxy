package bandwidthruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/util/wirecodec"
)

// BandwidthAttachment is the set of credential bindings on one physical node.
type BandwidthAttachment struct {
	// InboundIDs distinguish routes that reuse the same protocol and credential.
	InboundIDs  []int
	Bindings    []bandwidthexchange.PolicyBinding
	Unsupported bool
}

// BandwidthAccount is the committed account, policy and physical membership.
type BandwidthAccount struct {
	ID          int
	Email       string
	Policy      ClientBandwidthPolicy
	Attachments map[string]BandwidthAttachment
}

func (attachment BandwidthAttachment) policyAccount(email string) bandwidthexchange.PolicyAccount {
	account := bandwidthexchange.PolicyAccount{Email: email}
	bindings := normalizedPolicyBindings(attachment.Bindings)
	counts := make(map[string]int)
	for _, binding := range bindings {
		counts[binding.Protocol]++
	}
	for _, binding := range bindings {
		// Keep the original wire fields when they can express the whole protocol.
		if counts[binding.Protocol] == 1 {
			switch binding.Protocol {
			case "vless":
				account.VLESSFingerprint = binding.Fingerprint
				continue
			case "hysteria":
				account.HysteriaFingerprint = binding.Fingerprint
				continue
			}
		}
		account.Bindings = append(account.Bindings, binding)
	}
	return account
}

// BandwidthInventoryReader returns committed account policies and physical memberships.
type BandwidthInventoryReader interface {
	ReadBandwidthInventory(context.Context) ([]BandwidthAccount, error)
}

type enrolledAccount struct {
	account bandwidthexchange.PolicyAccount
	limits  bandwidthlease.Limits
}

func (e enrolledAccount) equal(other enrolledAccount) bool {
	return e.limits == other.limits &&
		e.account.RequestedBitsPerSecond == other.account.RequestedBitsPerSecond &&
		e.sameIdentity(other)
}

func (e enrolledAccount) sameIdentity(other enrolledAccount) bool {
	return e.account.Email == other.account.Email &&
		e.account.ClientID == other.account.ClientID &&
		slices.Equal(normalizedPolicyBindings(e.account.EffectiveBindings()), normalizedPolicyBindings(other.account.EffectiveBindings()))
}

func normalizedPolicyBindings(bindings []bandwidthexchange.PolicyBinding) []bandwidthexchange.PolicyBinding {
	bindings = slices.Clone(bindings)
	slices.SortFunc(bindings, func(a, b bandwidthexchange.PolicyBinding) int {
		if protocol := strings.Compare(a.Protocol, b.Protocol); protocol != 0 {
			return protocol
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
	return slices.Compact(bindings)
}

type automaticEnrollment struct {
	email           string
	peers           map[string]enrolledAccount
	available       bool
	independentCaps bool
}

type acknowledgedBandwidthPolicy struct {
	instance        string
	digest          string
	accounts        map[int]enrolledAccount
	emailIDs        map[string]int
	readyEmails     map[string]struct{}
	clientIDs       map[string]struct{}
	canonicalIDs    map[string]int
	uncertain       map[int]struct{}
	uncertainEmails map[string]struct{}
	firstUnmetered  map[int]enrolledAccount
	failed          bool
	current         bool
	degraded        bool
	appliedAt       time.Time
}

type automaticAuthority struct {
	cfg       *PanelConfig
	reader    BandwidthInventoryReader
	client    *http.Client
	endpoints map[string]string

	inventoryMu sync.Mutex
	unenrolled  map[string]struct{}
	mu          sync.RWMutex
	desired     map[int]automaticEnrollment
	ack         map[string]acknowledgedBandwidthPolicy
	capacity    map[string]bandwidthexchange.PolicyCapacityError
}

func startAutomaticAuthority(cfg *PanelConfig, reader BandwidthInventoryReader, client *http.Client) (*automaticAuthority, error) {
	endpoints := make(map[string]string)
	for _, target := range cfg.targets {
		if err := target.Validate(); err != nil {
			return nil, err
		}
		endpoint, _ := url.Parse(target.URL)
		prefix, ok := strings.CutSuffix(endpoint.Path, "/exchange")
		if !ok {
			return nil, errors.New("automatic bandwidth requires an HTTPS exchange path ending in /exchange")
		}
		endpoint.Path = prefix + "/policy"
		if endpoint.RawPath != "" {
			rawPrefix, ok := strings.CutSuffix(endpoint.RawPath, "/exchange")
			if !ok {
				return nil, errors.New("automatic bandwidth requires an unescaped /exchange suffix")
			}
			endpoint.RawPath = rawPrefix + "/policy"
		}
		endpoints[target.NodeID] = endpoint.String()
	}
	if len(endpoints) == 0 {
		return nil, nil
	}
	if reader == nil || client == nil {
		return nil, errors.New("automatic bandwidth requires a client inventory and HTTPS transport")
	}
	transport := client.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	standard, ok := transport.(*http.Transport)
	if !ok || standard == nil || (standard.TLSClientConfig != nil && standard.TLSClientConfig.InsecureSkipVerify) ||
		standard.DialTLSContext != nil ||
		standard.DialTLS != nil { //nolint:staticcheck // net/http still honours this legacy dialer, which can bypass TLS verification.
		return nil, errors.New("automatic bandwidth requires transport TLS verification")
	}
	return &automaticAuthority{
		cfg: cfg, reader: reader, endpoints: endpoints,
		ack: make(map[string]acknowledgedBandwidthPolicy, len(endpoints)),
		client: &http.Client{Transport: standard, Timeout: client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func (a *automaticAuthority) manages(nodeID string) bool {
	return a != nil && a.endpoints[nodeID] != ""
}

const bandwidthDatabaseIDPrefix = "panel-db:"

// Independent node caps share an account ID for safe lease transitions but
// have no finite shared ceiling.
const noSharedBandwidthCap = math.MaxInt64

func bandwidthDatabaseID(id int) string {
	return bandwidthDatabaseIDPrefix + strconv.Itoa(id)
}

func (a *automaticAuthority) canonicalID(clientID int) string {
	if alias := a.cfg.panelCanonicalIDs[clientID]; alias != "" {
		return alias
	}
	// Both databases allocate stable IDs independently of email and timestamps.
	return bandwidthDatabaseID(clientID)
}

func (a *automaticAuthority) covers(key string, attach BandwidthAttachment) bool {
	return a.manages(a.cfg.panelPeers[key]) && len(attach.Bindings) > 0 && !attach.Unsupported
}

func (a *automaticAuthority) enrollment(row BandwidthAccount) (automaticEnrollment, error) {
	plan := automaticEnrollment{email: row.Email, peers: make(map[string]enrolledAccount), available: len(row.Attachments) > 0}
	if row.ID <= 0 || !row.Policy.ValidTotal() {
		return plan, errors.New("invalid committed bandwidth account or total")
	}
	canonical := a.canonicalID(row.ID)
	total := row.Policy.TotalBitsPerSecond
	for key, attach := range row.Attachments {
		plan.available = plan.available && a.covers(key, attach)
		peerID := a.cfg.panelPeers[key]
		if !a.manages(peerID) || len(attach.Bindings) == 0 {
			continue
		}
		rate := row.Policy.NodeBitsPerSecond[key]
		if rate < 0 || rate > MaxPanelBitsPerSecond {
			return plan, errors.New("invalid committed bandwidth node limit")
		}
		if (total > 0 || rate > 0) && attach.Unsupported {
			continue
		}
		account := enrolledAccount{account: attach.policyAccount(row.Email)}
		if total > 0 || rate > 0 {
			// Metered peers sharing an alias use the same total for
			// reservations. Nodes with no cap still get an empty ID.
			grantTotal := total
			if grantTotal == 0 {
				// Only the per-node limit should bind; the allocator still needs
				// a positive total and must account for retained reservations.
				grantTotal = noSharedBandwidthCap
			}
			rate = min(rate, grantTotal)
			account.limits = bandwidthlease.Limits{TotalBitsPerSecond: grantTotal, NodeBitsPerSecond: rate}
			account.account.ClientID = canonical
			account.account.RequestedBitsPerSecond = grantTotal
			if rate > 0 {
				account.account.RequestedBitsPerSecond = rate
				plan.independentCaps = total == 0
			}
		}
		plan.peers[peerID] = account
	}
	return plan, nil
}

func (a *automaticAuthority) readDesired(ctx context.Context) (map[int]automaticEnrollment, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	a.inventoryMu.Lock()
	defer a.inventoryMu.Unlock()
	rows, err := a.reader.ReadBandwidthInventory(ctx)
	var desired map[int]automaticEnrollment
	if err == nil {
		desired, err = a.enroll(rows)
		if err == nil {
			a.reportMissingPeers(rows)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		desired = nil
	}
	a.mu.Lock()
	a.desired = desired
	a.mu.Unlock()
	return desired, err
}

// The inventory lock serializes reports across publishers. Existing
// installations can have routes that predate admission checks. Report the
// affected physical nodes once per transition, without identifying clients.
func (a *automaticAuthority) reportMissingPeers(rows []BandwidthAccount) {
	var missing map[string]struct{}
	for _, row := range rows {
		for key := range row.Attachments {
			if a.manages(a.cfg.panelPeers[key]) {
				continue
			}
			if missing == nil {
				missing = make(map[string]struct{})
			}
			missing[key] = struct{}{}
			if _, known := a.unenrolled[key]; !known {
				logger.Warningf("Bandwidth enrollment missing for active routes on %q", key)
			}
		}
	}
	for key := range a.unenrolled {
		if _, remains := missing[key]; !remains {
			logger.Infof("Bandwidth enrollment gap cleared for %q", key)
		}
	}
	a.unenrolled = missing
}

func (a *automaticAuthority) enroll(rows []BandwidthAccount) (map[int]automaticEnrollment, error) {
	desired := make(map[int]automaticEnrollment, len(rows))
	for _, row := range rows {
		if _, exists := desired[row.ID]; exists {
			return nil, errors.New("duplicate committed bandwidth account")
		}
		plan, err := a.enrollment(row)
		if err != nil {
			return nil, err
		}
		desired[row.ID] = plan
	}
	return desired, nil
}

func (a *automaticAuthority) prepare(ctx context.Context, target bandwidthexchange.Target) (map[string]struct{}, bool, error) {
	desired, err := a.readDesired(ctx)
	if err == nil {
		return a.publish(ctx, target, desired)
	}
	return a.unconfirmed(target.NodeID, errors.New("cannot read committed bandwidth inventory"))
}

func policyPeerAccounts(nodeID string, desired map[int]automaticEnrollment) map[int]enrolledAccount {
	accounts := make(map[int]enrolledAccount)
	for id, plan := range desired {
		if account, attached := plan.peers[nodeID]; attached {
			accounts[id] = account
		}
	}
	return accounts
}

type policyCandidate struct {
	snapshot     bandwidthexchange.PolicySnapshot
	data         []byte
	usage        bandwidthexchange.PolicyCapacityUsage
	emailIDs     map[string]int
	clientIDs    map[string]struct{}
	canonicalIDs map[string]int
}

func makePolicyCandidate(target bandwidthexchange.Target, accounts map[int]enrolledAccount) (policyCandidate, error) {
	candidate := policyCandidate{
		snapshot: bandwidthexchange.PolicySnapshot{
			NodeID: target.NodeID, Generation: target.Generation,
			Accounts: make([]bandwidthexchange.PolicyAccount, 0, len(accounts)),
		},
		emailIDs:     make(map[string]int, len(accounts)),
		clientIDs:    make(map[string]struct{}, len(accounts)),
		canonicalIDs: make(map[string]int, len(accounts)),
	}
	for id, account := range accounts {
		candidate.emailIDs[account.account.Email] = id
		candidate.snapshot.Accounts = append(candidate.snapshot.Accounts, account.account)
		if account.account.ClientID != "" {
			if _, duplicate := candidate.canonicalIDs[account.account.ClientID]; duplicate {
				return policyCandidate{}, errors.New("ambiguous canonical bandwidth account")
			}
			candidate.canonicalIDs[account.account.ClientID] = id
			candidate.clientIDs[account.account.ClientID] = struct{}{}
		}
	}
	slices.SortFunc(candidate.snapshot.Accounts, func(x, y bandwidthexchange.PolicyAccount) int {
		return strings.Compare(x.Email, y.Email)
	})
	var err error
	candidate.data, candidate.usage, err = candidate.snapshot.EncodeForPublish(nil)
	return candidate, err
}

func (a *automaticAuthority) stablePolicyAccounts(nodeID string, desired map[int]enrolledAccount) (map[int]enrolledAccount, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	previous := a.ack[nodeID]
	if previous.clientIDs == nil {
		return nil, false
	}
	stable := make(map[int]enrolledAccount, len(previous.accounts))
	for id, old := range previous.accounts {
		wanted, exists := desired[id]
		_, uncertain := previous.uncertain[id]
		_, uncertainEmail := previous.uncertainEmails[old.account.Email]
		if exists && !uncertain && !uncertainEmail && old.equal(wanted) {
			stable[id] = wanted
		}
	}
	return stable, true
}

func (a *automaticAuthority) publish(ctx context.Context, target bandwidthexchange.Target, desired map[int]automaticEnrollment) (map[string]struct{}, bool, error) {
	accounts := policyPeerAccounts(target.NodeID, desired)
	candidate, err := makePolicyCandidate(target, accounts)
	if err != nil {
		return a.unconfirmed(target.NodeID, err)
	}
	degraded := false
	if err := candidate.usage.Check(target.NodeID); err != nil {
		var capacity *bandwidthexchange.PolicyCapacityError
		if !errors.As(err, &capacity) {
			return a.unconfirmed(target.NodeID, err)
		}
		a.recordCapacity(target.NodeID, capacity)
		var known bool
		accounts, known = a.stablePolicyAccounts(target.NodeID, accounts)
		if !known {
			return a.unconfirmed(target.NodeID, err)
		}
		candidate, err = makePolicyCandidate(target, accounts)
		if err == nil {
			err = candidate.usage.Check(target.NodeID)
		}
		if err != nil {
			return a.unconfirmed(target.NodeID, err)
		}
		degraded = true
	}
	a.beginPublish(target.NodeID, accounts)
	ack, err := a.post(ctx, target, candidate)
	if err != nil {
		return a.unconfirmed(target.NodeID, err)
	}
	ready := make(map[string]struct{}, len(ack.ReadyEmails))
	for _, email := range ack.ReadyEmails {
		if _, enrolled := candidate.emailIDs[email]; !enrolled {
			return a.unconfirmed(target.NodeID, errors.New("automatic bandwidth policy acknowledgement names an unknown account"))
		}
		ready[email] = struct{}{}
	}
	a.mu.Lock()
	a.ack[target.NodeID] = acknowledgedBandwidthPolicy{
		instance: ack.instance,
		digest:   ack.Digest,
		accounts: accounts, emailIDs: candidate.emailIDs, readyEmails: ready,
		clientIDs: candidate.clientIDs, canonicalIDs: candidate.canonicalIDs, current: true, degraded: degraded, appliedAt: time.Now(),
	}
	a.mu.Unlock()
	if !degraded {
		a.recordCapacity(target.NodeID, nil)
	}
	return candidate.clientIDs, true, nil
}

func (a *automaticAuthority) recordCapacity(nodeID string, capacity *bandwidthexchange.PolicyCapacityError) {
	a.mu.Lock()
	previous, exists := a.capacity[nodeID]
	if capacity == nil {
		delete(a.capacity, nodeID)
	} else {
		if a.capacity == nil {
			a.capacity = make(map[string]bandwidthexchange.PolicyCapacityError)
		}
		a.capacity[nodeID] = *capacity
	}
	a.mu.Unlock()
	if capacity != nil && (!exists || previous.Dimension != capacity.Dimension) {
		logger.Warning(capacity.Error())
	} else if capacity == nil && exists {
		logger.Infof("Bandwidth policy on node %q is within capacity again", nodeID)
	}
}

func (a *automaticAuthority) beginPublish(nodeID string, accounts map[int]enrolledAccount) {
	a.mu.Lock()
	defer a.mu.Unlock()
	previous := a.ack[nodeID]
	if previous.uncertain == nil {
		previous.uncertain = make(map[int]struct{})
		previous.uncertainEmails = make(map[string]struct{})
	}
	// A single uninterrupted first publication may be retried. Removal,
	// reassignment or rollback must not inherit this exception.
	for id, first := range previous.firstUnmetered {
		if !first.equal(accounts[id]) {
			delete(previous.firstUnmetered, id)
		}
	}
	for id, account := range accounts {
		if !previous.accounts[id].equal(account) {
			_, priorID := previous.uncertain[id]
			_, priorEmail := previous.uncertainEmails[account.account.Email]
			if previous.clientIDs == nil && account.account.ClientID == "" && !priorID && !priorEmail {
				if previous.firstUnmetered == nil {
					previous.firstUnmetered = make(map[int]enrolledAccount)
				}
				previous.firstUnmetered[id] = account
			}
			previous.uncertain[id] = struct{}{}
			previous.uncertainEmails[account.account.Email] = struct{}{}
		}
	}
	for id, account := range previous.accounts {
		if !accounts[id].equal(account) {
			previous.uncertain[id] = struct{}{}
			previous.uncertainEmails[account.account.Email] = struct{}{}
		}
	}
	a.ack[nodeID] = previous
}

func (a *automaticAuthority) unconfirmed(nodeID string, err error) (map[string]struct{}, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	previous := a.ack[nodeID]
	previous.current = false
	previous.failed = true
	a.ack[nodeID] = previous
	return previous.clientIDs, false, err
}

// The panel process ID travels in the existing node identity header, outside
// the versioned policy payload. It is used only for admission after the
// authenticated leaf has acknowledged the exact policy digest.
type publishedPolicyAck struct {
	bandwidthexchange.PolicyAck
	instance string
}

func (a *automaticAuthority) post(ctx context.Context, target bandwidthexchange.Target, candidate policyCandidate) (publishedPolicyAck, error) {
	ctx, cancel := context.WithTimeout(ctx, bandwidthexchange.PolicyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoints[target.NodeID], bytes.NewReader(candidate.data))
	if err != nil {
		return publishedPolicyAck{}, errors.New("cannot build automatic bandwidth policy request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", target.Authorization)
	response, err := a.client.Do(req)
	if err != nil {
		return publishedPolicyAck{}, fmt.Errorf("automatic bandwidth policy request failed: %w", err)
	}
	defer response.Body.Close()
	if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		return publishedPolicyAck{}, errors.New("automatic bandwidth policy response lacks verified TLS identity")
	}
	if response.StatusCode != http.StatusOK {
		return publishedPolicyAck{}, fmt.Errorf("automatic bandwidth policy returned HTTP %d", response.StatusCode)
	}
	ack, err := bandwidthexchange.ReadPolicyAck(response.Body)
	if err != nil || ack.Digest != candidate.snapshot.Digest() {
		return publishedPolicyAck{}, errors.New("automatic bandwidth policy acknowledgement does not match the sent snapshot")
	}
	return publishedPolicyAck{PolicyAck: ack, instance: response.Header.Get(wirecodec.InstanceHeader)}, nil
}

// confirmed checks all related automatic peers, including any prior member
// whose last acknowledged policy still contains the account. A shared total
// waits for every peer before issuing grants because an earlier authority may
// have enrolled the account there. Independent caps can proceed when an
// uncapped or unattached peer has no evidence of prior enrollment.
// The caller holds a.mu for reading.
func (a *automaticAuthority) confirmed(id int, plan automaticEnrollment, requireLiveReady bool) bool {
	for nodeID := range a.endpoints {
		ack := a.ack[nodeID]
		wanted, attached := plan.peers[nodeID]
		applied, enrolled := ack.accounts[id]
		_, uncertain := ack.uncertain[id]
		_, uncertainEmail := ack.uncertainEmails[plan.email]
		otherID, present := ack.emailIDs[plan.email]
		if ack.clientIDs == nil && plan.independentCaps && attached && wanted.account.ClientID == "" &&
			!present && !enrolled && ack.firstUnmetered[id].equal(wanted) {
			continue
		}
		if uncertain || uncertainEmail || (present && (!attached || otherID != id)) {
			return false
		}
		if ack.clientIDs == nil {
			if plan.independentCaps && wanted.account.ClientID == "" && !present && !enrolled {
				continue
			}
			return false
		}
		if attached != enrolled || !applied.equal(wanted) {
			return false
		}
		if attached && (requireLiveReady || ack.degraded) {
			if _, ready := ack.readyEmails[plan.email]; !ready || !ack.current {
				return false
			}
		}
	}
	return true
}

// BandwidthPeerConfirmedRemoval requires a fresh full publication that excludes
// this client from the identified peer. The caller separately verifies revocation
// from that peer's live account and proxy configuration.
func (panel *PanelRuntime) BandwidthPeerConfirmedRemoval(key string, clientID int, email string) bool {
	if !panel.HasAutomaticBandwidthPolicy() {
		return false
	}
	a := panel.automaticPolicy
	nodeID := a.cfg.panelPeers[key]
	a.mu.RLock()
	defer a.mu.RUnlock()
	plan, desired := a.desired[clientID]
	ack := a.ack[nodeID]
	if !desired || plan.email != email || !ack.current || ack.degraded || time.Since(ack.appliedAt) > bandwidthlease.Retention {
		return false
	}
	_, wanted := plan.peers[nodeID]
	_, applied := ack.accounts[clientID]
	_, emailApplied := ack.emailIDs[email]
	_, uncertain := ack.uncertain[clientID]
	_, emailUncertain := ack.uncertainEmails[email]
	return !wanted && !applied && !emailApplied && !uncertain && !emailUncertain
}

func (a *automaticAuthority) resolveLimits(ctx context.Context, nodeID, generation, clientID string) (bandwidthlease.Limits, bool) {
	if ctx.Err() != nil || clientID == "" || !a.manages(nodeID) || a.cfg.peerGenerations[nodeID] != generation {
		return bandwidthlease.Limits{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	ack := a.ack[nodeID]
	if !ack.current {
		return bandwidthlease.Limits{}, false
	}
	id, indexed := ack.canonicalIDs[clientID]
	if !indexed {
		return bandwidthlease.Limits{}, false
	}
	account := ack.accounts[id]
	plan, exists := a.desired[id]
	eligible := exists && a.confirmed(id, plan, false)
	return account.limits, eligible
}
