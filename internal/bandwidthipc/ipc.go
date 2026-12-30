// Package bandwidthipc shares a node's byte-permission gate with local child processes.
package bandwidthipc

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxPermitBytes = 65_536
	maxClientID    = 256
	tokenBytes     = 32
	timestampBytes = 8
	requestIDBytes = timestampBytes + 16
	headerBytes    = requestIDBytes + 4
	maxBodyBytes   = headerBytes + maxClientID
	maxReplayIDs   = 65_536
	maxPending     = 1_024
	permitWindow   = 10 * time.Second
	requestTimeout = permitWindow + 5*time.Second
	replayAge      = 5 * time.Second
	clockAllowance = time.Second
	permitPath     = "/v1/permit"
	contentType    = "application/octet-stream"
	permitProof    = "X-Bandwidth-Permit"
)

var errPermitWindowElapsed = errors.New("bandwidth ipc: permit wait window elapsed")

// ErrPermitDenied is an authenticated refusal by the gate. A lost or
// unverifiable response remains an error and is never a permit.
var ErrPermitDenied = errors.New("bandwidth ipc: permit denied by gate")

// Gate grants bytes for one client. Implementations should honor cancellation.
type Gate func(context.Context, string, int) error

// Info is a capability intended only for the local child process.
type Info struct {
	Address string
	Token   string
}

const (
	// Leave room for other accounts on each connection and across child processes.
	clientAccountSlots = sessionSlots / 4
	nodeAccountSlots   = maxPending / 8
	capacityRetry      = 200 * time.Millisecond
)

func waitForCapacity(ctx context.Context) error {
	timer := time.NewTimer(capacityRetry)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

var errAccountBusy = errors.New("bandwidth ipc: account permit queue is full")

type Server struct {
	reading     chan struct{}
	busyReplies chan struct{}
	permitMu    sync.Mutex
	accounts    map[string]int
	inflight    int
	info        Info
	secret      [tokenBytes]byte
	gate        Gate
	legacyOnly  bool
	ctx         context.Context
	window      time.Duration
	listener    net.Listener
	http        *http.Server
	cancel      context.CancelFunc
	sessions    chan struct{}

	replayMu   sync.Mutex
	seen       map[[requestIDBytes]byte]int64
	lastNow    int64
	pruneAfter int64
}

// Listen serves the gate on an ephemeral IPv4 loopback port.
func Listen(gate Gate) (*Server, error) {
	return listen(gate, permitWindow)
}

func listen(gate Gate, window time.Duration) (*Server, error) {
	if gate == nil {
		return nil, errors.New("bandwidth ipc: gate is required")
	}
	var secret [tokenBytes]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, fmt.Errorf("bandwidth ipc: create capability: %w", err)
	}
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bandwidth ipc: listen: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &Server{
		info:        Info{Address: listener.Addr().String(), Token: base64.RawURLEncoding.EncodeToString(secret[:])},
		secret:      secret,
		gate:        gate,
		legacyOnly:  os.Getenv("VANILLA_BANDWIDTH_IPC_LEGACY") == "1",
		ctx:         ctx,
		window:      window,
		listener:    listener,
		cancel:      cancel,
		sessions:    make(chan struct{}, sessionSlots),
		reading:     make(chan struct{}, maxPending),
		busyReplies: make(chan struct{}, maxPending),
		accounts:    make(map[string]int),
		seen:        make(map[[requestIDBytes]byte]int64),
	}
	server.http = &http.Server{
		Handler:           http.HandlerFunc(server.servePermit),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      window + 3*time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    2_048,
	}
	go func() {
		defer cancel()
		_ = server.http.Serve(listener)
	}()
	return server, nil
}

func (s *Server) Info() Info { return s.info }

// Close stops accepting requests and cancels outstanding gate calls.
func (s *Server) Close() error {
	s.cancel()
	err := s.http.Close()
	// Cover Close being called before Serve registers the listener.
	_ = s.listener.Close()
	return err
}

func (s *Server) takePermit(id string) bool {
	s.permitMu.Lock()
	defer s.permitMu.Unlock()
	if s.inflight >= maxPending || s.accounts[id] >= nodeAccountSlots {
		return false
	}
	s.inflight++
	s.accounts[id]++
	return true
}

func (s *Server) releasePermit(id string) {
	s.permitMu.Lock()
	defer s.permitMu.Unlock()
	s.inflight--
	s.accounts[id]--
	if s.accounts[id] == 0 {
		delete(s.accounts, id)
	}
}

func (s *Server) servePermit(w http.ResponseWriter, r *http.Request) {
	if !s.legacyOnly && r.RequestURI == sessionPath && r.Method == http.MethodGet {
		s.serveSession(w, r)
		return
	}
	if r.RequestURI != permitPath || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	authorization := r.Header.Values("Authorization")
	if len(authorization) != 1 || !strings.HasPrefix(authorization[0], "Bearer ") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	media := r.Header.Values("Content-Type")
	if len(media) != 1 || media[0] != contentType || r.ContentLength < headerBytes+1 || r.ContentLength > maxBodyBytes {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case s.reading <- struct{}{}:
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	<-s.reading
	if err != nil || int64(len(body)) != r.ContentLength {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !hmac.Equal([]byte(authorization[0]), []byte("Bearer "+authenticate(s.secret, "request", body))) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	clientID := string(body[headerBytes:])
	size := int(binary.BigEndian.Uint32(body[requestIDBytes:headerBytes]))
	if !validPermit(clientID, size) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.useRequestID([requestIDBytes]byte(body[:requestIDBytes]), time.Now().UnixMilli()) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	// Advertise on a verified pending response too: the first low-rate datagram
	// can then stay queued across legacy retry windows on the new session.
	if !s.legacyOnly {
		w.Header().Set(sessionHeader, "1")
	}
	if !s.takePermit(clientID) {
		// Pace legacy clients here: older releases immediately repeat a signed
		// pending response. These waiters do not occupy gate slots.
		select {
		case s.busyReplies <- struct{}{}:
			defer func() { <-s.busyReplies }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if waitForCapacity(r.Context()) == nil {
			w.Header().Set(permitProof, authenticate(s.secret, "pending", body))
			w.WriteHeader(http.StatusAccepted)
		}
		return
	}
	defer s.releasePermit(clientID)
	ctx, cancel := context.WithTimeoutCause(r.Context(), s.window, errPermitWindowElapsed)
	defer cancel()
	if r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	err = s.gate(ctx, clientID, size)
	switch {
	case r.Context().Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	case err == nil:
		// The gate already charged the bytes, even if the local timer just fired.
		w.Header().Set(permitProof, authenticate(s.secret, "permit", body))
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(ctx), errPermitWindowElapsed):
		w.Header().Set(permitProof, authenticate(s.secret, "pending", body))
		w.WriteHeader(http.StatusAccepted)
	default:
		w.Header().Set(permitProof, authenticate(s.secret, "denied", body))
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (s *Server) useRequestID(id [requestIDBytes]byte, now int64) bool {
	issued := int64(binary.BigEndian.Uint64(id[:timestampBytes]))
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	// A system clock adjustment must not make an expired request valid again.
	now = max(now, s.lastNow)
	s.lastNow = now
	oldest := now - replayAge.Milliseconds()
	if issued < oldest || issued > now+clockAllowance.Milliseconds() {
		return false
	}
	if now >= s.pruneAfter {
		for usedID, usedAt := range s.seen {
			if usedAt < oldest {
				delete(s.seen, usedID)
			}
		}
		s.pruneAfter = now + time.Second.Milliseconds()
	}
	if _, duplicate := s.seen[id]; duplicate || len(s.seen) >= maxReplayIDs {
		return false
	}
	s.seen[id] = issued
	return true
}

type accountQueue struct {
	slots chan struct{}
	users int // active plus queued callers
}
type Client struct {
	queueMu         sync.Mutex
	queues          map[string]*accountQueue
	supportsSession atomic.Bool
	sessionMu       sync.Mutex
	session         *permitSession
	dialing         chan struct{}
	address         string
	secret          [tokenBytes]byte
	transport       *http.Transport
	ctx             context.Context
	cancel          context.CancelFunc
}

// Dial validates a local capability and prepares a reusable client. It does
// not consume a permit or open a connection until Acquire is called.
func Dial(info Info) (*Client, error) {
	addr, err := netip.ParseAddrPort(info.Address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return nil, errors.New("bandwidth ipc: endpoint must be a literal loopback address and port")
	}
	if len(info.Token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return nil, errors.New("bandwidth ipc: invalid capability")
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(info.Token)
	if err != nil || len(secret) != tokenBytes {
		return nil, errors.New("bandwidth ipc: invalid capability")
	}
	ctx, cancel := context.WithCancel(context.Background())
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return &Client{
		queues:  make(map[string]*accountQueue),
		address: info.Address,
		secret:  [tokenBytes]byte(secret),
		transport: &http.Transport{
			DialContext:         dialer.DialContext,
			MaxConnsPerHost:     512,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     30 * time.Second,
		},
		ctx:    ctx,
		cancel: cancel,
	}, nil
}

// Wait for an account slot before touching shared transport capacity. Waiters
// hold no socket or node budget and honor context cancellation immediately.
func (c *Client) enterAccount(ctx context.Context, id string) (*accountQueue, error) {
	c.queueMu.Lock()
	q := c.queues[id]
	if q == nil {
		q = &accountQueue{slots: make(chan struct{}, clientAccountSlots)}
		c.queues[id] = q
	}
	if q.users >= clientAccountSlots+sessionSlots {
		c.queueMu.Unlock()
		return nil, errAccountBusy
	}
	q.users++
	c.queueMu.Unlock()
	select {
	case q.slots <- struct{}{}:
		return q, nil
	case <-ctx.Done():
		c.leaveAccount(id, q)
		return nil, ctx.Err()
	}
}

func (c *Client) leaveAccount(id string, q *accountQueue) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	q.users--
	if q.users == 0 {
		delete(c.queues, id)
	}
}

// Acquire returns nil only when the server grants the requested bytes.
func (c *Client) Acquire(ctx context.Context, clientID string, size int) error {
	if !validPermit(clientID, size) {
		return errors.New("bandwidth ipc: invalid permit request")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	q, err := c.enterAccount(ctx, clientID)
	for errors.Is(err, errAccountBusy) {
		if err = waitForCapacity(ctx); err != nil {
			return err
		}
		q, err = c.enterAccount(ctx, clientID)
	}
	if err != nil {
		return err
	}
	defer func() { <-q.slots; c.leaveAccount(clientID, q) }()
	reconnected := false
	for {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.supportsSession.Load() {
			err := c.acquireSession(ctx, clientID, size)
			if err != nil && c.ctx.Err() != nil {
				return c.ctx.Err()
			}
			if !reconnected && errors.Is(err, errBeforeSubmit) {
				// No frame was written. Reconnect over the same authenticated
				// protocol once; never replay a submitted or ambiguous charge.
				reconnected = true
				continue
			}
			if !errors.Is(err, errAccountBusy) {
				return err
			}
			if err = waitForCapacity(ctx); err != nil {
				return err
			}
			continue
		}
		pending, err := c.requestPermit(ctx, clientID, size)
		if err != nil {
			return err
		}
		if !pending {
			if err := c.ctx.Err(); err != nil {
				return err
			}
			return ctx.Err()
		}
	}
}

func (c *Client) requestPermit(ctx context.Context, clientID string, size int) (pending bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	body := make([]byte, headerBytes+len(clientID))
	binary.BigEndian.PutUint64(body, uint64(time.Now().UnixMilli()))
	if _, err := rand.Read(body[timestampBytes:requestIDBytes]); err != nil {
		return false, fmt.Errorf("bandwidth ipc: create request ID: %w", err)
	}
	binary.BigEndian.PutUint32(body[requestIDBytes:headerBytes], uint32(size))
	copy(body[headerBytes:], clientID)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+c.address+permitPath, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	request.Header.Set("Authorization", "Bearer "+authenticate(c.secret, "request", body))
	request.Header.Set("Content-Type", contentType)
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return false, fmt.Errorf("bandwidth ipc: request permit: %w", err)
	}
	defer response.Body.Close()
	var purpose string
	switch response.StatusCode {
	case http.StatusNoContent:
		purpose = "permit"
	case http.StatusAccepted:
		purpose = "pending"
	case http.StatusServiceUnavailable:
		purpose = "denied"
	default:
		return false, fmt.Errorf("bandwidth ipc: permit denied (HTTP %d)", response.StatusCode)
	}
	proof := response.Header.Values(permitProof)
	if len(proof) != 1 || !hmac.Equal([]byte(proof[0]), []byte(authenticate(c.secret, purpose, body))) {
		return false, fmt.Errorf("bandwidth ipc: server did not authenticate the %s response", purpose)
	}
	if purpose == "denied" {
		return false, ErrPermitDenied
	}
	if response.Header.Get(sessionHeader) == "1" {
		c.supportsSession.Store(true)
	}
	return response.StatusCode == http.StatusAccepted, nil
}

// Close cancels outstanding requests and discards the client's idle connections.
func (c *Client) Close() error {
	c.cancel()
	c.sessionMu.Lock()
	if c.session != nil {
		c.session.conn.Close()
	}
	c.sessionMu.Unlock()
	c.transport.CloseIdleConnections()
	return nil
}

func validPermit(clientID string, size int) bool {
	return size > 0 && size <= MaxPermitBytes && len(clientID) > 0 && len(clientID) <= maxClientID &&
		utf8.ValidString(clientID) && strings.TrimSpace(clientID) == clientID && strings.IndexFunc(clientID, unicode.IsControl) == -1
}

// A process that binds a stale endpoint can see the request proof. Only the
// peer with the original capability can authenticate a grant or pending response.
func authenticate(secret [tokenBytes]byte, purpose string, body []byte) string {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(purpose))
	mac.Write(body)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
