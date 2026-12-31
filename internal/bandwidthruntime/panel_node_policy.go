package bandwidthruntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
)

type nodePolicyFile struct {
	directory string
	name      string
}

func configureNodePolicyFile(dir *os.Root, path string) (*nodePolicyFile, error) {
	if !filepath.IsLocal(path) || filepath.Clean(path) == "." {
		return nil, errors.New("automaticPolicyFile must name a relative file")
	}
	path = filepath.Clean(path)
	parent, err := dir.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("cannot open automatic bandwidth policy directory")
	}
	defer parent.Close()
	directory, err := filepath.Abs(parent.Name())
	if err != nil {
		return nil, err
	}
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	return &nodePolicyFile{directory: directory, name: filepath.Base(path)}, nil
}

type nodePolicyState struct {
	digest   string
	snapshot bandwidthexchange.PolicySnapshot
	accounts map[string]nodePolicyAccount
	rates    map[string]int64
	owners   map[string]map[string]nodePolicyAccount // all enrolled aliases of each managed ID
}

type nodePolicyAccount struct {
	clientID string
	bindings map[bandwidthexchange.PolicyBinding]struct{}
}

func sameNodeAccount(a, b nodePolicyAccount) bool {
	return a.clientID == b.clientID && maps.Equal(a.bindings, b.bindings)
}

type automaticNodePolicy struct {
	file      nodePolicyFile
	nodeID    string
	authorize bandwidthexchange.Authorize

	applyMu sync.Mutex
	// The immutable state pointer is protected by Node.mu.
	state *nodePolicyState
	// Shared by full policy writes and exchange withdrawals under Node.mu.
	durableDigest    string
	savedWithdrawals string
}

func (n *Node) startAutomaticPolicy(config NodeConfig) error {
	policy := &automaticNodePolicy{
		file: *config.automaticPolicy, nodeID: config.NodeID,
		authorize: config.Authorize,
	}
	n.policy = policy
	saved, err := policy.file.load()
	if err != nil || saved == nil {
		return err
	}
	state, err := n.buildPolicyState(saved.Snapshot)
	if err != nil {
		return err
	}
	n.installPolicyLocked(state)
	if saved.Withdrawals == "" {
		policy.durableDigest = state.digest
	} else {
		if len(saved.Withdrawals) != len(n.clientIDs) || strings.Trim(saved.Withdrawals, "NW") != "" {
			return errors.New("invalid stored bandwidth withdrawals")
		}
		policy.savedWithdrawals = saved.Withdrawals
		n.controls = make(map[string]byte)
		for i, id := range n.clientIDs {
			if saved.Withdrawals[i] == withdrawnStatus {
				n.controls[id] = withdrawnStatus
			}
		}
	}
	return nil
}

// HasAutomaticNodePolicy reports the configured mode without copying the account view.
// It is true even before the node receives its first policy snapshot.
func (panel *PanelRuntime) HasAutomaticNodePolicy() bool {
	n := panel.Node()
	return n != nil && n.policy != nil
}

// AutomaticAccountLookup freezes the current automatic account view for a
// generated Xray config build. An empty ID explicitly authorizes unrestricted
// service. An opted-in node requires the exact email and protocol credential.
func (panel *PanelRuntime) AutomaticAccountLookup() func(protocol, email, credential string) (string, bool) {
	if !panel.HasAutomaticNodePolicy() {
		return nil
	}
	n := panel.Node()
	n.mu.Lock()
	state := n.policy.state
	controls := maps.Clone(n.controls)
	n.mu.Unlock()
	if state == nil {
		return func(string, string, string) (string, bool) { return "", false }
	}
	return func(protocol, email, credential string) (string, bool) {
		account, ok := state.accounts[email]
		if !ok || controls[account.clientID] == withdrawnStatus {
			return "", false
		}
		binding := bandwidthexchange.PolicyBinding{
			Protocol: protocol, Fingerprint: bandwidthexchange.CredentialFingerprint(protocol, credential),
		}
		if _, allowed := account.bindings[binding]; !allowed {
			return "", false
		}
		return account.clientID, true
	}
}

func (panel *PanelRuntime) XrayAutomaticAccounts() func(protocol, email, credential string) (string, bool) {
	return panel.AutomaticAccountLookup()
}

// PolicyHandler serves the optional node-only endpoint. activate calls install
// while holding the child lifecycle lock, then activates the resulting config.
// install's bool reports whether account bindings changed, including when a
// failure happened after the policy file was atomically replaced. Rate-only
// changes are live at the shared gate and need no child reactivation.
func (panel *PanelRuntime) PolicyHandler(activate func(context.Context, func() (bool, error)) (XrayPolicyLiveAccounts, error)) http.Handler {
	n := panel.Node()
	if n == nil || n.policy == nil || activate == nil {
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			http.Error(w, "HTTPS required", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if authority, allowed := n.policy.authorize(r); !allowed || authority == "" {
			http.Error(w, "authority authorization required", http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), bandwidthexchange.PolicyTimeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(deadline)
		_ = controller.SetWriteDeadline(deadline)
		body := http.MaxBytesReader(w, r.Body, bandwidthexchange.MaxPolicyBody)
		snapshot, err := bandwidthexchange.ReadPolicySnapshot(body)
		if err != nil {
			status := http.StatusBadRequest
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, "invalid bandwidth policy", status)
			return
		}
		if snapshot.NodeID != n.policy.nodeID || snapshot.Generation != n.generation {
			http.Error(w, "bandwidth policy node or generation mismatch", http.StatusConflict)
			return
		}
		state, err := n.buildPolicyState(snapshot)
		if err != nil {
			http.Error(w, "invalid bandwidth policy bindings", http.StatusBadRequest)
			return
		}
		if !n.policy.applyMu.TryLock() {
			http.Error(w, "bandwidth policy activation busy", http.StatusServiceUnavailable)
			return
		}
		defer n.policy.applyMu.Unlock()
		if ctx.Err() != nil {
			http.Error(w, "bandwidth policy activation unavailable", http.StatusServiceUnavailable)
			return
		}
		live, err := activate(ctx, func() (bool, error) { return n.applyPolicy(ctx, snapshot, state) })
		if err != nil || ctx.Err() != nil {
			http.Error(w, "bandwidth policy activation unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.MarshalWrite(w, bandwidthexchange.PolicyAck{Digest: state.digest, ReadyEmails: live.readyEmails(snapshot.Accounts)})
	})
}

// XrayPolicyLiveAccounts describes authorized generated accounts in the live child.
type XrayPolicyLiveAccounts map[string]map[bandwidthexchange.PolicyBinding]struct{}

func (live XrayPolicyLiveAccounts) Add(email string, binding bandwidthexchange.PolicyBinding) {
	bindings := live[email]
	if bindings == nil {
		bindings = make(map[bandwidthexchange.PolicyBinding]struct{})
		live[email] = bindings
	}
	bindings[binding] = struct{}{}
}

func (live XrayPolicyLiveAccounts) readyEmails(accounts []bandwidthexchange.PolicyAccount) []string {
	var ready []string
	for _, account := range accounts {
		bindings := live[account.Email]
		if !slices.ContainsFunc(account.EffectiveBindings(), func(binding bandwidthexchange.PolicyBinding) bool {
			_, exists := bindings[binding]
			return !exists
		}) {
			ready = append(ready, account.Email)
		}
	}
	slices.Sort(ready)
	return ready
}

func (n *Node) buildPolicyState(snapshot bandwidthexchange.PolicySnapshot) (*nodePolicyState, error) {
	if snapshot.NodeID != n.policy.nodeID || snapshot.Generation != n.generation {
		return nil, errors.New("stored bandwidth policy node or generation mismatch")
	}
	state := &nodePolicyState{
		snapshot: snapshot,
		digest:   snapshot.Digest(), accounts: make(map[string]nodePolicyAccount, len(snapshot.Accounts)),
		rates: make(map[string]int64), owners: make(map[string]map[string]nodePolicyAccount),
	}
	for _, account := range snapshot.Accounts {
		bindings := account.EffectiveBindings()
		allowed := make(map[bandwidthexchange.PolicyBinding]struct{}, len(bindings))
		for _, binding := range bindings {
			allowed[binding] = struct{}{}
		}
		state.accounts[account.Email] = nodePolicyAccount{clientID: account.ClientID, bindings: allowed}
		if account.ClientID == "" {
			continue
		}
		if state.owners[account.ClientID] == nil {
			state.owners[account.ClientID] = make(map[string]nodePolicyAccount)
		}
		state.owners[account.ClientID][account.Email] = state.accounts[account.Email]
		state.rates[account.ClientID] = account.RequestedBitsPerSecond
	}
	if state.digest == "" || len(state.rates) > bandwidthexchange.MaxClients {
		return nil, errors.New("invalid stored bandwidth policy bindings")
	}
	return state, nil
}

func (n *Node) applyPolicy(ctx context.Context, snapshot bandwidthexchange.PolicySnapshot, state *nodePolicyState) (bool, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false, errNodeClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	var err error
	if n.policy.durableDigest != state.digest {
		var replaced bool
		replaced, err = n.policy.file.save(snapshot, "")
		if !replaced {
			return false, err
		}
		// Even if the directory sync failed, the file now has no markers.
		n.policy.savedWithdrawals = ""
		if err == nil {
			n.policy.durableDigest = state.digest
		} else {
			n.policy.durableDigest = ""
		}
	}
	// A full authenticated publication can reauthorize an ID omitted from
	// the running child, even if only a rate changed or a policy rolled back.
	restored := false
	for id, mode := range n.controls {
		if mode == withdrawnStatus {
			delete(n.controls, id)
			restored = true
		}
	}
	if n.policy.state != nil && n.policy.state.digest == state.digest {
		return restored, err
	}
	changed := restored || n.policy.state == nil || !maps.EqualFunc(n.policy.state.accounts, state.accounts, sameNodeAccount)
	n.installPolicyLocked(state)
	return changed, err
}

func (n *Node) installPolicyLocked(state *nodePolicyState) {
	for id, oldRate := range n.clientRates {
		old := n.policy.state
		if old == nil || len(state.owners[id]) == 0 || !maps.EqualFunc(old.owners[id], state.owners[id], sameNodeAccount) {
			n.revokeClientLocked(id)
			continue
		}
		if rate := state.rates[id]; rate != oldRate {
			n.stopFallbackLocked(id, "rate changed")
			if rate < oldRate {
				// The old ceiling and pending challenge are invalid, but the
				// exact same authenticated account can keep waiting.
				n.leases.Reduce(id)
			}
		}
	}
	n.clientRates = state.rates
	n.controls = nil
	n.warmingUp = false
	n.clientIDs = slices.Sorted(maps.Keys(state.rates))
	n.policy.state = state
	close(n.changed)
	n.changed = make(chan struct{})
}

// A normal policy file keeps the original wire format. After an authenticated
// withdrawal the same atomic private file also records the revoked positions.
// Keeping the exact original snapshot lets a restarted node process further
// withdrawals against the authority's last acknowledged digest.
type storedNodePolicy struct {
	Snapshot    bandwidthexchange.PolicySnapshot `json:"snapshot"`
	Withdrawals string                           `json:"withdrawals"`
}

const maxStoredPolicy = bandwidthexchange.MaxPolicyBody + bandwidthexchange.MaxClients + 64

func (file nodePolicyFile) load() (*storedNodePolicy, error) {
	dir, err := os.OpenRoot(file.directory)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Lstat(file.name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid automatic bandwidth policy file")
	}
	f, err := dir.Open(file.name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !isPrivatePanelTokenFile(f, opened) {
		return nil, errors.New("automatic bandwidth policy file requires private permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxStoredPolicy+1))
	if err != nil || len(data) > maxStoredPolicy {
		return nil, errors.New("cannot read stored automatic bandwidth policy")
	}
	if snapshot, err := bandwidthexchange.ReadPolicySnapshot(bytes.NewReader(data)); err == nil {
		return &storedNodePolicy{Snapshot: snapshot}, nil
	}
	var stored storedNodePolicy
	if err := json.Unmarshal(data, &stored, json.RejectUnknownMembers(true)); err != nil ||
		stored.Snapshot.Validate() != nil || !strings.Contains(stored.Withdrawals, "W") {
		return nil, errors.New("invalid stored automatic bandwidth policy")
	}
	return &stored, nil
}

func (file nodePolicyFile) save(snapshot bandwidthexchange.PolicySnapshot, withdrawals string) (bool, error) {
	var record any = snapshot
	maxBytes := bandwidthexchange.MaxPolicyBody
	if withdrawals != "" {
		record = storedNodePolicy{Snapshot: snapshot, Withdrawals: withdrawals}
		maxBytes = maxStoredPolicy
	}
	data, err := json.Marshal(record)
	if err != nil || len(data) > maxBytes {
		return false, errors.New("invalid automatic bandwidth policy size")
	}
	dir, err := os.OpenRoot(file.directory)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, err
	}
	tmp := ".bandwidth-policy-" + hex.EncodeToString(nonce[:]) + ".tmp"
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	defer func() { _ = dir.Remove(tmp) }() // The temporary name is gone after a successful replacement.
	if err := protectNodePolicyFile(f, filepath.Join(file.directory, tmp)); err != nil {
		_ = f.Close()
		return false, err
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return false, err
	}
	if err := replaceNodePolicyFile(dir, tmp, file.name); err != nil {
		return false, err
	}
	return true, syncNodePolicyDirectory(dir)
}
