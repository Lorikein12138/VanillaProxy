package xraybandwidthcore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"

	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthipc"
	"github.com/mhsanaei/3x-ui/v3/internal/bandwidthlease"
)

// BenchmarkWireSharedBandwidth measures payload goodput across eight concurrent
// VLESS and Hysteria2 TCP streams, including the actual lease and IPC gate.
func BenchmarkWireSharedBandwidth(b *testing.B) {
	const email = "benchmark@client.test"
	const account = "benchmark-account"
	const streams = 8
	payload := make([]byte, 8<<20)
	for _, test := range []struct {
		name  string
		nodes int
		rate  int64
	}{
		{"unlimited", 1, 0},
		{"single-node-100Mbps", 1, 100_000_000},
		{"two-nodes-100Mbps", 2, 100_000_000},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.SetBytes(int64(streams * len(payload)))
			for b.Loop() {
				b.StopTimer()
				clock := time.Now()
				authority := bandwidthlease.NewAuthority(func() time.Time { return clock })
				clock = clock.Add(bandwidthlease.Retention)
				clients := make([]*core.Instance, 0, test.nodes*2)
				var resources []io.Closer
				for i := range test.nodes {
					serverConfig, vl, hy, releasePorts := wireConfigs(b, email)
					var server *core.Instance
					var err error
					if test.rate == 0 {
						server, err = core.New(serverConfig)
					} else {
						node, err := bandwidthlease.NewNode(fmt.Sprintf("node-%d", i))
						if err != nil {
							b.Fatal(err)
						}
						challenge, err := node.Issue(account)
						if err != nil {
							b.Fatal(err)
						}
						grant, err := authority.Issue(challenge, test.rate/int64(test.nodes), bandwidthlease.Limits{TotalBitsPerSecond: test.rate})
						if err != nil {
							b.Fatal(err)
						}
						if err = node.Apply(grant); err != nil {
							b.Fatal(err)
						}
						ipc, err := bandwidthipc.Listen(node.Wait)
						if err != nil {
							b.Fatal(err)
						}
						resources = append(resources, ipc)
						gate, err := bandwidthipc.Dial(ipc.Info())
						if err != nil {
							b.Fatal(err)
						}
						resources = append(resources, gate)
						server, err = NewWithManagedInbounds(b.Context(), serverConfig, func(_ context.Context, user *protocol.MemoryUser) (string, bool, error) {
							if user == nil || user.Account == nil || user.Email != email {
								return "", false, fmt.Errorf("unexpected authenticated account")
							}
							return account, true, nil
						}, gate.Acquire, ManagedInboundTags{VLESS: []string{"vless"}, Hysteria: []string{"hysteria"}})
						if err != nil {
							b.Fatal(err)
						}
					}
					if err != nil {
						b.Fatal(err)
					}
					releasePorts()
					if err := server.Start(); err != nil {
						b.Fatal(err)
					}
					resources = append(resources, server)
					for _, config := range []*core.Config{vl, hy} {
						client, err := core.New(config)
						if err != nil {
							b.Fatal(err)
						}
						if err := client.Start(); err != nil {
							b.Fatal(err)
						}
						clients = append(clients, client)
						resources = append(resources, client)
					}
				}
				ctx, cancel := context.WithTimeout(b.Context(), 25*time.Second)
				results := make(chan error, streams)
				b.StartTimer()
				for i := range streams {
					go func() { results <- benchmarkWireDownload(ctx, clients[i%len(clients)], payload) }()
				}
				var failure error
				for range streams {
					if err := <-results; err != nil {
						failure = err
						cancel()
					}
				}
				b.StopTimer()
				cancel()
				for i := len(resources) - 1; i >= 0; i-- {
					_ = resources[i].Close()
				}
				if failure != nil {
					b.Fatal(failure)
				}
				b.StartTimer()
			}
			b.ReportMetric(float64(b.N*streams*len(payload))*8/b.Elapsed().Seconds()/1e6, "Mbps")
		})
	}
}

func benchmarkWireDownload(ctx context.Context, client *core.Instance, payload []byte) error {
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: xnet.LocalHostIP.IP()})
	if err != nil {
		return err
	}
	defer target.Close()
	deadline, _ := ctx.Deadline()
	if err := target.SetDeadline(deadline); err != nil {
		return err
	}
	result := make(chan error, 1)
	go func() {
		backend, err := target.AcceptTCP()
		if err != nil {
			result <- err
			return
		}
		defer backend.Close()
		if err := backend.SetDeadline(deadline); err != nil {
			result <- err
			return
		}
		if _, err := io.CopyN(io.Discard, backend, 1); err != nil {
			result <- err
			return
		}
		_, err = io.Copy(backend, bytes.NewReader(payload))
		result <- err
	}()
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(target.Addr().(*net.TCPAddr).Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}
	if _, err := io.CopyN(io.Discard, conn, int64(len(payload))); err != nil {
		return err
	}
	return <-result
}
