package bandwidthipc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLegacyIPCDoesNotNegotiateSession(t *testing.T) {
	t.Setenv("VANILLA_BANDWIDTH_IPC_LEGACY", "1")
	var count atomic.Int64
	_, client := startGate(t, func(_ context.Context, _ string, size int) error { count.Add(int64(size)); return nil })
	for range 5 {
		if err := client.Acquire(t.Context(), "test", 3); err != nil {
			t.Fatal(err)
		}
	}
	if client.supportsSession.Load() || count.Load() != 15 {
		t.Fatal("legacy permits were not charged individually")
	}
}

func TestMultiplexedSessionCancellationAndAccounting(t *testing.T) {
	blocked := make(chan struct{})
	canceled := make(chan struct{})
	var total atomic.Int64
	_, client := startGate(t, func(ctx context.Context, id string, bytes int) error {
		if id == "slow" {
			close(blocked)
			<-ctx.Done()
			close(canceled)
			return ctx.Err()
		}
		total.Add(int64(bytes))
		return nil
	})
	ctx, end := context.WithTimeout(t.Context(), 5*time.Second)
	defer end()
	if err := client.Acquire(ctx, "fast", 1); err != nil {
		t.Fatal(err)
	}
	slow, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() { result <- client.Acquire(slow, "slow", 17) }()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal("slow permit did not reach gate")
	}
	var wg sync.WaitGroup
	for i := 1; i <= 32; i++ {
		wg.Go(func() {
			if err := client.Acquire(ctx, "fast", i); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := total.Load(); got != 529 {
		t.Fatalf("charged %d bytes; expected 529", got)
	}
	stop()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("canceled permit granted")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case <-canceled:
	case <-ctx.Done():
		t.Fatal("gate did not receive cancellation")
	}
	session, err := client.getSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if session.sequence != 33 {
		t.Fatalf("session submitted %d requests; expected 33", session.sequence)
	}
}

func TestSessionQueuedWriteHonorsCancellation(t *testing.T) {
	_, c := startGate(t, func(context.Context, string, int) error { return nil })
	if err := c.Acquire(t.Context(), "warm", 1); err != nil {
		t.Fatal(err)
	}
	s, err := c.getSession(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.writer <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Acquire(ctx, "queued", 1) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("write queue returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled request blocked waiting for the socket writer")
	}
	<-s.writer
	if err := c.Acquire(t.Context(), "fast", 1); err != nil {
		t.Fatal(err)
	}
}

func TestSessionDisconnectBeforeSubmissionReconnectsOnce(t *testing.T) {
	var charged atomic.Int64
	_, c := startGate(t, func(_ context.Context, id string, size int) error {
		if id == "queued" {
			charged.Add(int64(size))
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := c.Acquire(ctx, "warm", 1); err != nil {
		t.Fatal(err)
	}
	session, err := c.getSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	session.writer <- struct{}{}
	defer func() { <-session.writer }()
	result := make(chan error, 1)
	go func() { result <- c.Acquire(ctx, "queued", 41) }()
	for len(session.slots) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("queued call never reached the session")
		case <-time.After(time.Millisecond):
		}
	}
	session.conn.Close()
	if err := <-result; err != nil || charged.Load() != 41 {
		t.Fatalf("queued permit after reconnect = %v, charged %d", err, charged.Load())
	}
}

func TestExplicitDenialIsDistinctFromLostSession(t *testing.T) {
	var deniedCalls atomic.Int64
	_, c := startGate(t, func(_ context.Context, id string, _ int) error {
		if id == "warm" {
			return nil
		}
		deniedCalls.Add(1)
		return errors.New("revoked account")
	})
	if err := c.Acquire(t.Context(), "denied", 1); !errors.Is(err, ErrPermitDenied) {
		t.Fatalf("first permit denial = %v", err)
	}
	if err := c.Acquire(t.Context(), "warm", 1); err != nil {
		t.Fatal(err)
	}
	if err := c.Acquire(t.Context(), "denied", 1); !errors.Is(err, ErrPermitDenied) || deniedCalls.Load() != 2 {
		t.Fatalf("session denial = %v, calls %d", err, deniedCalls.Load())
	}
}

func TestNodePendingLimitAcrossAccounts(t *testing.T) {
	server, _ := startGate(t, func(context.Context, string, int) error { return nil })
	for i := 0; i < maxPending/nodeAccountSlots; i++ {
		id := fmt.Sprint(i)
		for range nodeAccountSlots {
			if !server.takePermit(id) {
				t.Fatal("node limit reached prematurely")
			}
		}
		if server.takePermit(id) {
			t.Fatal("account limit exceeded")
		}
	}
	if server.takePermit("other") {
		t.Fatal("aggregate pending limit exceeded")
	}
	server.releasePermit("0")
	if !server.takePermit("other") {
		t.Fatal("released slot was not reusable by another account")
	}
}

func TestAccountIsolationAcrossSessionLegacyAndProcesses(t *testing.T) {
	started := make(chan struct{}, nodeAccountSlots)
	server, first := startGate(t, func(ctx context.Context, id string, _ int) error {
		if id != "slow" {
			return nil
		}
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	slow, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	if err := first.Acquire(ctx, "warm", 1); err != nil {
		t.Fatal(err)
	}
	launch := func(c *Client, n int) {
		for range n {
			wg.Go(func() { _ = c.Acquire(slow, "slow", 1) })
		}
	}
	waitStarted := func(n int) {
		t.Helper()
		for range n {
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("slow permits never reached the node")
			}
		}
	}
	launch(first, clientAccountSlots)
	waitStarted(clientAccountSlots)
	// Queue another session's worth of slow work locally, with no additional
	// session slots or node permits. All callers share the same client.
	launch(first, sessionSlots)
	for {
		first.queueMu.Lock()
		q := first.queues["slow"]
		users := q.users
		first.queueMu.Unlock()
		if users == clientAccountSlots+sessionSlots {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("slow account did not fill its own queue")
		case <-time.After(time.Millisecond):
		}
	}
	mustWaitForCapacity := func(c *Client) {
		t.Helper()
		limited, stop := context.WithTimeout(ctx, 50*time.Millisecond)
		defer stop()
		if err := c.Acquire(limited, "slow", 1); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected cancelable backpressure, got %v", err)
		}
	}
	mustWaitForCapacity(first)
	if err := first.Acquire(ctx, "fast", 1); err != nil {
		t.Fatalf("fast account behind slow queue on same session: %v", err)
	}
	// The second process has no successful v1 response yet. Its slow v1
	// requests and the first process's v2 requests must share one node limit.
	second, err := Dial(server.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	launch(second, nodeAccountSlots-clientAccountSlots)
	waitStarted(nodeAccountSlots - clientAccountSlots)
	third, err := Dial(server.Info())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	mustWaitForCapacity(third)
	if err := third.Acquire(ctx, "fast", 1); err != nil {
		t.Fatal(err)
	}
	mustWaitForCapacity(third)
	if err := first.Acquire(ctx, "fast", 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("queued or in-flight requests failed to cancel")
	}
}

func TestCapacityRetryGrantsOnceAfterRelease(t *testing.T) {
	for _, mode := range []string{"v1", "v2"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "v1" {
				t.Setenv("VANILLA_BANDWIDTH_IPC_LEGACY", "1")
			}
			var charged atomic.Int64
			server, c := startGate(t, func(_ context.Context, id string, n int) error {
				if id == "held" {
					charged.Add(int64(n))
				}
				return nil
			})
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			if err := c.Acquire(ctx, "warm", 1); err != nil {
				t.Fatal(err)
			}
			for range nodeAccountSlots {
				if !server.takePermit("held") {
					t.Fatal("could not fill account")
				}
			}
			result := make(chan error, 1)
			go func() { result <- c.Acquire(ctx, "held", 17) }()
			select {
			case err := <-result:
				t.Fatalf("capacity busy ended a stream: %v", err)
			case <-time.After(2 * capacityRetry):
			}
			if charged.Load() != 0 {
				t.Fatal("busy reply charged bytes")
			}
			server.releasePermit("held")
			if err := <-result; err != nil || charged.Load() != 17 {
				t.Fatalf("retry result=%v charged=%d", err, charged.Load())
			}
		})
	}
}

func TestFirstPendingPermitUpgradesAndKeepsItsPlace(t *testing.T) {
	var calls, charged atomic.Int64
	_, c := startGateWithWindow(t, func(ctx context.Context, _ string, n int) error {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			return ctx.Err()
		}
		// Spend several v1 retry windows at the head of the new session's gate.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(75 * time.Millisecond):
			charged.Add(int64(n))
			return nil
		}
	}, 10*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := c.Acquire(ctx, "slow", MaxPermitBytes); err != nil {
		t.Fatal(err)
	}
	if !c.supportsSession.Load() || calls.Load() != 2 || charged.Load() != MaxPermitBytes {
		t.Fatalf("first slow permit attempted %d times; charged %d", calls.Load(), charged.Load())
	}
}

func TestSessionDisconnectionCancelsWork(t *testing.T) {
	for _, shutdown := range []string{"client", "server", "socket"} {
		t.Run(shutdown, func(t *testing.T) {
			started := make(chan struct{})
			stopped := make(chan struct{})
			server, client := startGate(t, func(ctx context.Context, id string, _ int) error {
				if id == "warm" {
					return nil
				}
				close(started)
				<-ctx.Done()
				close(stopped)
				return ctx.Err()
			})
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			if err := client.Acquire(ctx, "warm", 1); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() { result <- client.Acquire(ctx, "slow", 42) }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			switch shutdown {
			case "client":
				client.Close()
			case "server":
				server.Close()
			default:
				s, err := client.getSession(ctx)
				if err != nil {
					t.Fatal(err)
				}
				s.conn.Close()
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("ambiguous permit was accepted")
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			select {
			case <-stopped:
			case <-ctx.Done():
				t.Fatal("session shutdown did not reach gate")
			}
		})
	}
}

// Isolate transport overhead at a realistic small permit size. The benchmark
// uses the same node gate and eight synchronous data flows in both modes.
func BenchmarkPermitTransport(b *testing.B) {
	for _, mode := range []string{"http", "session"} {
		b.Run(mode, func(b *testing.B) {
			server, err := Listen(func(context.Context, string, int) error { return nil })
			if err != nil {
				b.Fatal(err)
			}
			defer server.Close()
			client, err := Dial(server.Info())
			if err != nil {
				b.Fatal(err)
			}
			defer client.Close()
			if mode == "session" {
				if err := client.Acquire(b.Context(), "account", 1); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			b.SetBytes(2048)
			b.ResetTimer()
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Go(func() {
					for n := i; n < b.N; n += 8 {
						var err error
						if mode == "http" {
							_, err = client.requestPermit(b.Context(), "account", 2048)
						} else {
							err = client.Acquire(b.Context(), "account", 2048)
						}
						if err != nil {
							b.Error(fmt.Errorf("acquire %s: %w", mode, err))
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}
