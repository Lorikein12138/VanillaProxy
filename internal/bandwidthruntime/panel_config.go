package bandwidthruntime

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthexchange"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

// PanelConfigEnv specifies the path to the opt-in panel configuration file.
const PanelConfigEnv = "XUI_BANDWIDTH_CONFIG"

const (
	maxPanelConfigBytes = 4 << 20
	panelTokenLength    = 64
	bearerPrefix        = "Bearer "
)

type panelFile struct {
	Node      *panelNodeFile      `json:"node"`
	Authority *panelAuthorityFile `json:"authority"`
}

type panelNodeFile struct {
	ID                         string                    `json:"id"`
	Generation                 string                    `json:"generation"`
	AuthorityID                string                    `json:"authorityID"`
	TokenFile                  string                    `json:"tokenFile"`
	Accounts                   map[string]jsontext.Value `json:"accounts"`
	AllowUnmeteredXrayAccounts bool                      `json:"allowUnmeteredXrayAccounts"`
	AutomaticPolicyFile        string                    `json:"automaticPolicyFile"`
}

type panelAuthorityFile struct {
	Nodes        []panelPeerFile `json:"nodes"`
	PanelClients map[string]int  `json:"panelClients"`
}

type panelPeerFile struct {
	ID              string                    `json:"id"`
	Generation      string                    `json:"generation"`
	URL             string                    `json:"url"`
	TokenFile       string                    `json:"tokenFile"`
	Clients         map[string]jsontext.Value `json:"clients"`
	PanelNodeKey    string                    `json:"panelNodeKey"`
	AutomaticPolicy bool                      `json:"automaticPolicy"`
}

// PanelConfig holds the validated startup settings for the configured roles.
type PanelConfig struct {
	allowUnmeteredXrayAccounts bool
	node                       *NodeConfig
	targets                    []bandwidthexchange.Target
	peerGenerations            map[string]string
	panelCanonicalIDs          map[int]string
	panelPeers                 map[string]string
}

// String and GoString keep credentials out of formatted startup diagnostics.
func (cfg PanelConfig) String() string   { return "bandwidth panel configuration" }
func (cfg PanelConfig) GoString() string { return cfg.String() }

// LoadPanelConfig validates both roles and reads their private token files.
// An empty path keeps distributed bandwidth disabled.
func LoadPanelConfig(path string) (*PanelConfig, error) {
	if path == "" {
		return nil, nil
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, errors.New("cannot open bandwidth panel configuration directory")
	}
	defer root.Close()
	data, err := readPanelFile(root, filepath.Base(path), maxPanelConfigBytes, false)
	if err != nil {
		return nil, errors.New("cannot read bandwidth panel configuration file")
	}
	var spec panelFile
	if err := json.Unmarshal(data, &spec, json.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("invalid bandwidth panel configuration JSON")
	}
	if spec.Node == nil && spec.Authority == nil {
		return nil, errors.New("bandwidth panel configuration requires a node or authority role")
	}
	cfg := &PanelConfig{}
	if spec.Node != nil {
		if spec.Node.AutomaticPolicyFile != "" && (strings.EqualFold(filepath.Clean(spec.Node.AutomaticPolicyFile), filepath.Base(path)) ||
			strings.EqualFold(filepath.Clean(spec.Node.AutomaticPolicyFile), filepath.Clean(spec.Node.TokenFile))) {
			return nil, errors.New("automaticPolicyFile must be separate from the panel configuration and token")
		}
		if err := cfg.loadNode(root, spec.Node); err != nil {
			return nil, err
		}
	}
	if spec.Authority != nil {
		if err := cfg.loadAuthority(root, spec.Authority); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

func (cfg *PanelConfig) loadNode(dir *os.Root, spec *panelNodeFile) error {
	if len(spec.Accounts) != 0 {
		return errors.New("bandwidth node.accounts contains static accounts; verify their database policies and automatic enrollment before clearing it")
	}
	if spec.AutomaticPolicyFile == "" {
		return errors.New("bandwidth node requires automaticPolicyFile; migrate static accounts to automatic policy before starting")
	}
	if !bandwidthexchange.ValidIdentity(spec.ID) || !bandwidthexchange.ValidIdentity(spec.Generation) ||
		!bandwidthexchange.ValidIdentity(spec.AuthorityID) {
		return errors.New("invalid bandwidth panel node configuration")
	}
	token, err := loadPanelToken(dir, spec.TokenFile)
	if err != nil {
		return err
	}
	file, err := configureNodePolicyFile(dir, spec.AutomaticPolicyFile)
	if err != nil {
		return err
	}
	cfg.node = &NodeConfig{
		NodeID: spec.ID, Generation: spec.Generation,
		Authorize: panelBearerAuth(spec.AuthorityID, token), automaticPolicy: file,
	}
	cfg.allowUnmeteredXrayAccounts = spec.AllowUnmeteredXrayAccounts
	return nil
}

func (cfg *PanelConfig) loadAuthority(dir *os.Root, spec *panelAuthorityFile) error {
	if len(spec.Nodes) == 0 {
		return errors.New("bandwidth panel authority requires configured nodes")
	}
	cfg.targets = make([]bandwidthexchange.Target, 0, len(spec.Nodes))
	cfg.peerGenerations = make(map[string]string, len(spec.Nodes))
	cfg.panelPeers = make(map[string]string, len(spec.Nodes))
	for index, peer := range spec.Nodes {
		if len(peer.Clients) != 0 {
			return fmt.Errorf("bandwidth authority.nodes[%d].clients contains static limits; migrate effective limits to the database before clearing it", index)
		}
		if !peer.AutomaticPolicy {
			return fmt.Errorf("bandwidth authority.nodes[%d] requires automaticPolicy: true; migrate static accounts before starting", index)
		}
		target := bandwidthexchange.Target{URL: peer.URL, NodeID: peer.ID, Generation: peer.Generation}
		if err := target.Validate(); err != nil {
			return err
		}
		if _, found := cfg.peerGenerations[peer.ID]; found {
			return errors.New("duplicate bandwidth panel authority node")
		}
		if err := cfg.registerPanelPeer(peer); err != nil {
			return err
		}
		token, err := loadPanelToken(dir, peer.TokenFile)
		if err != nil {
			return err
		}
		target.Authorization = bearerPrefix + string(token[:])
		cfg.targets = append(cfg.targets, target)
		cfg.peerGenerations[peer.ID] = peer.Generation
	}
	cfg.panelCanonicalIDs = make(map[int]string, len(spec.PanelClients))
	for canonicalID, recordID := range spec.PanelClients {
		if _, duplicate := cfg.panelCanonicalIDs[recordID]; recordID <= 0 || !bandwidthexchange.ValidIdentity(canonicalID) || duplicate ||
			(strings.HasPrefix(canonicalID, bandwidthDatabaseIDPrefix) && canonicalID != bandwidthDatabaseID(recordID)) {
			return errors.New("invalid bandwidth panel authority client binding")
		}
		cfg.panelCanonicalIDs[recordID] = canonicalID
	}
	return nil
}

func readPanelFile(dir *os.Root, path string, limit int64, private bool) ([]byte, error) {
	info, err := dir.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid bandwidth configuration or token file")
	}
	file, err := dir.Open(path)
	if err != nil {
		return nil, errors.New("cannot open bandwidth configuration or token file")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || (private && !isPrivatePanelTokenFile(file, info)) {
		return nil, errors.New("invalid bandwidth configuration or token file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("cannot read bandwidth configuration or token file within its size limit")
	}
	return data, nil
}

func loadPanelToken(dir *os.Root, path string) ([panelTokenLength]byte, error) {
	var token [panelTokenLength]byte
	if !filepath.IsLocal(path) || filepath.Clean(path) == "." {
		return token, errors.New("bandwidth panel tokenFile must name a relative file")
	}
	data, err := readPanelFile(dir, filepath.Clean(path), panelTokenLength+2, true)
	if err != nil {
		return token, errors.New("cannot read private bandwidth panel tokenFile")
	}
	if withoutLF, ok := bytes.CutSuffix(data, []byte("\n")); ok {
		data = bytes.TrimSuffix(withoutLF, []byte("\r"))
	}
	var decoded [panelTokenLength / 2]byte
	if len(data) != len(token) {
		return token, errors.New("bandwidth panel tokenFile must contain 64 hexadecimal characters")
	}
	if _, err := hex.Decode(decoded[:], data); err != nil {
		return token, errors.New("bandwidth panel tokenFile must contain 64 hexadecimal characters")
	}
	copy(token[:], data)
	return token, nil
}

func panelBearerAuth(authorityID string, token [panelTokenLength]byte) bandwidthexchange.Authorize {
	return func(r *http.Request) (string, bool) {
		headers := r.Header.Values("Authorization")
		if len(headers) != 1 {
			return "", false
		}
		value := headers[0]
		if len(value) != len(bearerPrefix)+len(token) || !strings.EqualFold(value[:len(bearerPrefix)], bearerPrefix) ||
			subtle.ConstantTimeCompare([]byte(value[len(bearerPrefix):]), token[:]) != 1 {
			return "", false
		}
		return authorityID, true
	}
}

// PanelRuntime owns the configured local lease node and authority poller.
// Its account bindings and accessors remain safe to read concurrently with Close.
type PanelRuntime struct {
	allowUnmeteredXrayAccounts bool
	node                       *Node
	automaticPolicy            *automaticAuthority
	poller                     *Poller
	transport                  *http.Transport
	cancel                     context.CancelFunc
	done                       chan struct{}
	close                      sync.Once
	closeErr                   error
}

// StartPanelRuntime starts the validated roles without mounting any HTTP routes.
func StartPanelRuntime(cfg *PanelConfig) (*PanelRuntime, error) {
	return StartPanelRuntimeWithPolicy(cfg, nil)
}

// StartPanelRuntimeWithPolicy connects the automatic authority to its client inventory.
func StartPanelRuntimeWithPolicy(cfg *PanelConfig, reader BandwidthInventoryReader) (*PanelRuntime, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.node == nil && len(cfg.targets) == 0 {
		return nil, errors.New("bandwidth panel requires a configured role")
	}
	panel := &PanelRuntime{allowUnmeteredXrayAccounts: cfg.allowUnmeteredXrayAccounts}
	var poller *Poller
	if len(cfg.targets) != 0 {
		// A dedicated transport uses system certificate roots and verifies the
		// configured host before sending the credential.
		panel.transport = &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}
		client := &http.Client{Transport: panel.transport}
		automatic, err := startAutomaticAuthority(cfg, reader, client)
		if err != nil {
			_ = panel.Close()
			return nil, err
		}
		panel.automaticPolicy = automatic
		targets := make([]RootTarget, 0, len(cfg.targets))
		for _, target := range cfg.targets {
			targets = append(targets, RootTarget{Target: target, Client: client, Prepare: automatic.prepare, status: automatic.exchangeStatus})
		}
		poller, err = NewPoller(bandwidthlease.NewAuthority(nil), targets, automatic.resolveLimits)
		if err != nil {
			return nil, errors.New("cannot configure bandwidth panel authority")
		}
		panel.poller = poller
	}
	if cfg.node != nil {
		node, err := StartNode(*cfg.node)
		if err != nil {
			_ = panel.Close()
			return nil, errors.New("cannot start bandwidth panel node")
		}
		panel.node = node
	}
	if poller != nil {
		var ctx context.Context
		ctx, panel.cancel = context.WithCancel(context.Background())
		panel.done = make(chan struct{})
		go func() {
			defer close(panel.done)
			_ = poller.Run(ctx, 0, nil)
		}()
	}
	return panel, nil
}

// RequestPolicyRefresh schedules a fresh committed inventory read on each peer.
// A commit during an exchange leaves one follow-up queued. The regular tick
// still repairs missed events and drives lease renewals.
func (panel *PanelRuntime) RequestPolicyRefresh() {
	if panel == nil || panel.poller == nil {
		return
	}
	for _, peer := range panel.poller.peers {
		select {
		case peer.refresh <- struct{}{}:
		default:
		}
	}
}

// Node returns the configured local lease node, if enabled.
func (panel *PanelRuntime) Node() *Node {
	if panel == nil {
		return nil
	}
	return panel.node
}

// ExchangeHandler returns the local HTTPS exchange handler, if enabled.
func (panel *PanelRuntime) ExchangeHandler() http.Handler {
	if node := panel.Node(); node != nil {
		return node.Handler()
	}
	return nil
}

// AccountID is the fallback for data-plane paths that require a static binding.
// Panel configuration uses automatic policy, so these paths have no binding.
func (panel *PanelRuntime) AccountID(string) (string, bool) {
	return "", false
}

// AllowsUnmeteredXrayAccounts reports the node's opt-in for generated Xray inbounds.
func (panel *PanelRuntime) AllowsUnmeteredXrayAccounts() bool {
	return panel != nil && panel.allowUnmeteredXrayAccounts
}

// Close stops authority polling and closes the local node once.
func (panel *PanelRuntime) Close() error {
	if panel == nil {
		return nil
	}
	panel.close.Do(func() {
		if panel.cancel != nil {
			panel.cancel()
			<-panel.done
		}
		if panel.transport != nil {
			panel.transport.CloseIdleConnections()
		}
		if panel.node != nil {
			panel.closeErr = panel.node.Close()
		}
	})
	return panel.closeErr
}
