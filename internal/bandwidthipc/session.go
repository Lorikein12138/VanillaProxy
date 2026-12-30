package bandwidthipc

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// The authenticated v1 permit advertises this optional protocol. Old processes
// continue using v1. A lost response never retries a charge in either protocol.
const (
	sessionPath          = "/v2/permit-session"
	sessionHeader        = "X-Bandwidth-Session"
	busyHeader           = "X-Bandwidth-Session-Busy"
	upgradeProtocol      = "bandwidth-permit-v2"
	sessionSlots         = 256
	submit          byte = 1
	cancelPermit    byte = 2
	granted         byte = 3
	denied          byte = 4
	busy            byte = 5
	frameHeader          = 15 // opcode, sequence, size, account length
	tagLength            = 16
)

var (
	errSession      = errors.New("bandwidth ipc: permit session unavailable")
	errBeforeSubmit = errors.New("bandwidth ipc: session closed before submission")
)

// The client and server both contribute a fresh nonce. Direction-specific
// keys bind every frame to this exact authenticated session.
func frameMAC(secret [tokenBytes]byte, purpose string, nonces []byte) hash.Hash {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(purpose))
	mac.Write(nonces)
	return hmac.New(sha256.New, mac.Sum(nil))
}

type sessionWire struct {
	conn       net.Conn
	reader     *bufio.Reader
	send, recv hash.Hash
}

func (s *sessionWire) write(op byte, seq uint64, size int, id string) error {
	var data [frameHeader + maxClientID + sha256.Size]byte
	data[0] = op
	binary.BigEndian.PutUint64(data[1:9], seq)
	binary.BigEndian.PutUint32(data[9:13], uint32(size))
	binary.BigEndian.PutUint16(data[13:15], uint16(len(id)))
	n := frameHeader + copy(data[frameHeader:], id)
	s.send.Reset()
	s.send.Write(data[:n])
	s.send.Sum(data[n:n])
	if err := s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	_, err := s.conn.Write(data[:n+tagLength])
	return err
}

func (s *sessionWire) read() (op byte, seq uint64, size int, id string, err error) {
	var data [frameHeader + maxClientID + tagLength]byte
	if _, err = io.ReadFull(s.reader, data[:frameHeader]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(data[13:15]))
	if n > maxClientID {
		err = errSession
		return
	}
	end := frameHeader + n
	if _, err = io.ReadFull(s.reader, data[frameHeader:end+tagLength]); err != nil {
		return
	}
	var tag [sha256.Size]byte
	s.recv.Reset()
	s.recv.Write(data[:end])
	s.recv.Sum(tag[:0])
	if !hmac.Equal(tag[:tagLength], data[end:end+tagLength]) {
		err = errSession
		return
	}
	return data[0], binary.BigEndian.Uint64(data[1:9]), int(binary.BigEndian.Uint32(data[9:13])), string(data[frameHeader:end]), nil
}

func (s *Server) serveSession(w http.ResponseWriter, r *http.Request) {
	proof := r.Header.Get("Authorization")
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(r.Header.Get(sessionHeader))
	if err != nil || len(nonce) != requestIDBytes || r.Header.Get("Upgrade") != upgradeProtocol || !hmac.Equal([]byte(proof), []byte("Bearer "+authenticate(s.secret, "session-open", nonce))) || !s.useRequestID([requestIDBytes]byte(nonce), time.Now().UnixMilli()) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// Bound idle authenticated channels as well as outstanding gate requests.
	select {
	case s.sessions <- struct{}{}:
		defer func() { <-s.sessions }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	serverNonce := make([]byte, 16)
	if _, err = rand.Read(serverNonce); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	nonces := append(nonce, serverNonce...)
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(s.ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return
	}
	_, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + upgradeProtocol + "\r\n" + sessionHeader + ": " + base64.RawURLEncoding.EncodeToString(serverNonce) + "\r\n" + permitProof + ": " + authenticate(s.secret, "session-ready", nonces) + "\r\n\r\n")
	if err != nil || rw.Flush() != nil || conn.SetDeadline(time.Time{}) != nil {
		return
	}
	wire := sessionWire{conn: conn, reader: rw.Reader, send: frameMAC(s.secret, "reply", nonces), recv: frameMAC(s.secret, "call", nonces)}
	ctx, end := context.WithCancel(s.ctx)
	defer end()
	var mu, writeMu sync.Mutex
	pending := make(map[uint64]context.CancelFunc)
	// Only send the additional response opcode to a client that understands it.
	overload := denied
	if r.Header.Get(busyHeader) == "1" {
		overload = busy
	}
	var last uint64
	for {
		op, seq, size, id, err := wire.read()
		if err != nil {
			return
		}
		if op == cancelPermit && seq > 0 && seq <= last && size == 0 && id == "" {
			mu.Lock()
			if cancel := pending[seq]; cancel != nil {
				cancel()
			}
			mu.Unlock()
			continue
		}
		if op != submit || seq <= last || !validPermit(id, size) {
			return
		}
		last = seq
		mu.Lock()
		if len(pending) >= sessionSlots || !s.takePermit(id) {
			mu.Unlock()
			writeMu.Lock()
			err = wire.write(overload, seq, 0, "")
			writeMu.Unlock()
			if err != nil {
				return
			}
			continue
		}
		permitCtx, cancel := context.WithCancel(ctx)
		pending[seq] = cancel
		mu.Unlock()
		go func() {
			// A live session propagates cancellations directly. Low-rate datagrams
			// can retain their queue position across v1's ten-second retry window.
			err := s.gate(permitCtx, id, size)
			mu.Lock()
			delete(pending, seq)
			mu.Unlock()
			result := denied
			if err == nil && permitCtx.Err() == nil {
				result = granted
			}
			cancel()
			defer s.releasePermit(id)
			writeMu.Lock()
			defer writeMu.Unlock()
			if ctx.Err() == nil && wire.write(result, seq, 0, "") != nil {
				conn.Close()
			}
		}()
	}
}

type permitSession struct {
	sessionWire
	done     chan struct{}
	mu       sync.Mutex
	sequence uint64 // allocated under writer, in wire order
	writer   chan struct{}
	pending  map[uint64]chan byte
	slots    chan struct{}
}

func (c *Client) dialSession(ctx context.Context) (*permitSession, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", c.address)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	deadline, _ := dialCtx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	nonce := make([]byte, requestIDBytes)
	binary.BigEndian.PutUint64(nonce, uint64(time.Now().UnixMilli()))
	if _, err = rand.Read(nonce[timestampBytes:]); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(dialCtx, http.MethodGet, "http://"+c.address+sessionPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", upgradeProtocol)
	req.Header.Set(busyHeader, "1")
	req.Header.Set(sessionHeader, base64.RawURLEncoding.EncodeToString(nonce))
	req.Header.Set("Authorization", "Bearer "+authenticate(c.secret, "session-open", nonce))
	if err = req.Write(conn); err != nil {
		return nil, err
	}
	// Bound untrusted handshake headers before accepting this endpoint's proof.
	bounded := &io.LimitedReader{R: conn, N: 4096}
	reader := bufio.NewReader(bounded)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	sn, err := base64.RawURLEncoding.Strict().DecodeString(resp.Header.Get(sessionHeader))
	if err != nil || len(sn) != 16 || resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != upgradeProtocol {
		return nil, errSession
	}
	nonces := append(nonce, sn...)
	if !hmac.Equal([]byte(resp.Header.Get(permitProof)), []byte(authenticate(c.secret, "session-ready", nonces))) {
		return nil, errSession
	}
	// Server sends no frames until it has received an authenticated submit.
	if reader.Buffered() != 0 || conn.SetDeadline(time.Time{}) != nil {
		return nil, errSession
	}
	reader.Reset(conn)
	session := &permitSession{sessionWire: sessionWire{conn: conn, reader: reader, send: frameMAC(c.secret, "call", nonces), recv: frameMAC(c.secret, "reply", nonces)}, done: make(chan struct{}), pending: make(map[uint64]chan byte), slots: make(chan struct{}, sessionSlots), writer: make(chan struct{}, 1)}
	ok = true
	go session.receive()
	return session, nil
}

func (s *permitSession) receive() {
	defer s.conn.Close()
	defer close(s.done)
	for {
		op, seq, size, id, err := s.read()
		if err != nil || seq == 0 || size != 0 || id != "" || (op != granted && op != denied && op != busy) {
			return
		}
		s.mu.Lock()
		ch := s.pending[seq]
		delete(s.pending, seq)
		s.mu.Unlock()
		if ch != nil {
			ch <- op
		}
	}
}

func (c *Client) getSession(ctx context.Context) (*permitSession, error) {
	for {
		c.sessionMu.Lock()
		if err := c.ctx.Err(); err != nil {
			c.sessionMu.Unlock()
			return nil, err
		}
		if s := c.session; s != nil {
			select {
			case <-s.done:
				c.session = nil
			default:
				c.sessionMu.Unlock()
				return s, nil
			}
		}
		if wait := c.dialing; wait != nil {
			c.sessionMu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-wait:
				continue
			}
		}
		c.dialing = make(chan struct{})
		c.sessionMu.Unlock()
		s, err := c.dialSession(ctx)
		c.sessionMu.Lock()
		if err == nil {
			if c.ctx.Err() != nil {
				s.conn.Close()
				err = c.ctx.Err()
			} else {
				c.session = s
			}
		}
		close(c.dialing)
		c.dialing = nil
		c.sessionMu.Unlock()
		return s, err
	}
}

func (c *Client) acquireSession(ctx context.Context, id string, size int) error {
	s, err := c.getSession(ctx)
	if err != nil {
		return err
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-s.done:
		return errBeforeSubmit
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case s.writer <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return errBeforeSubmit
	}
	if err := ctx.Err(); err != nil {
		<-s.writer
		return err
	}
	select {
	case <-s.done:
		<-s.writer
		return errBeforeSubmit
	default:
	}
	s.sequence++
	seq := s.sequence
	result := make(chan byte, 1)
	s.mu.Lock()
	s.pending[seq] = result
	s.mu.Unlock()
	err = s.write(submit, seq, size, id)
	<-s.writer
	defer func() { s.mu.Lock(); delete(s.pending, seq); s.mu.Unlock() }()
	if err != nil {
		s.conn.Close()
		return err
	}
	select {
	case op := <-result:
		if op == busy {
			return errAccountBusy
		}
		if op != granted {
			return ErrPermitDenied
		}
		return ctx.Err()
	case <-s.done:
		return errSession
	case <-ctx.Done():
		// Bound cancellation even when another writer is stalled on this socket.
		abort := time.AfterFunc(2*time.Second, func() { _ = s.conn.Close() })
		defer abort.Stop()
		select {
		case s.writer <- struct{}{}:
		case <-s.done:
			return ctx.Err()
		}
		if s.write(cancelPermit, seq, 0, "") != nil {
			s.conn.Close()
		}
		<-s.writer
		return ctx.Err()
	}
}
