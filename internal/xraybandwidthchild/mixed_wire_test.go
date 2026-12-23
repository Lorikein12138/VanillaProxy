package xraybandwidthchild

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/mhsanaei/3x-ui/v3/internal/xraybandwidthchild/launch"
	"github.com/mhsanaei/3x-ui/v3/internal/xraybandwidthcore"
)

func TestGeneratedMixedBandwidthOverLoopback(t *testing.T) {
	testGeneratedProxyBandwidthOverLoopback(t, "mixed", []string{"socks5", "http"})
}

func TestGeneratedHTTPBandwidthOverLoopback(t *testing.T) {
	testGeneratedProxyBandwidthOverLoopback(t, "http", []string{"http"})
}

func testGeneratedProxyBandwidthOverLoopback(t *testing.T, protocol string, schemes []string) {
	t.Helper()
	const (
		tag       = "generated-proxy"
		unlimited = "unlimited-user"
		limited   = "limited-user"
		denied    = "denied-user"
		deniedID  = "denied-client"
		password  = "wire-test-password"
		upload    = "test upload"
		download  = "test download"
	)
	var targetRequests atomic.Int64
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetRequests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != upload {
			http.Error(w, "unexpected upload", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, download)
	}))
	defer target.Close()

	reservation := listenTCP(t)
	addr := reservation.Addr().(*net.TCPAddr)
	config, err := serial.LoadJSONConfig(strings.NewReader(fmt.Sprintf(`{
		"log":{"loglevel":"none"},
		"inbounds":[{"tag":%q,"listen":"127.0.0.1","port":%d,"protocol":%q,"settings":{
			"auth":"password","accounts":[{"user":%q,"pass":%q},{"user":%q,"pass":%q},{"user":%q,"pass":%q}]
		}}],
		"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]
	}`, tag, addr.Port, protocol, unlimited, password, limited, password, denied, password)))
	if err != nil {
		t.Fatal(err)
	}
	bound, tags, err := bindClients(config, map[string]map[string]string{tag: {
		unlimited: launch.UnmeteredXrayAccountID, limited: clientID, denied: deniedID,
	}}, map[string]bool{tag: true})
	if err != nil {
		t.Fatal(err)
	}
	var allowedBytes, deniedBytes, unexpectedCalls atomic.Int64
	instance, err := xraybandwidthcore.NewWithManagedInbounds(t.Context(), config, bound.resolve, func(_ context.Context, id string, size int) error {
		switch id {
		case clientID:
			allowedBytes.Add(int64(size))
			return nil
		case deniedID:
			deniedBytes.Add(int64(size))
			return errors.New("no bandwidth permit")
		default:
			unexpectedCalls.Add(1)
			return fmt.Errorf("unexpected bandwidth account %q", id)
		}
	}, tags)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}

	for _, scheme := range schemes {
		t.Run(scheme, func(t *testing.T) {
			for _, tc := range []struct {
				name, user, pass string
				wantTarget       bool
				permit           *atomic.Int64
			}{
				{name: "unlimited", user: unlimited, pass: password, wantTarget: true},
				{name: "limited", user: limited, pass: password, wantTarget: true, permit: &allowedBytes},
				{name: "no permit", user: denied, pass: password, permit: &deniedBytes},
				{name: "no credentials"},
				{name: "wrong password", user: unlimited, pass: "invalid"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var permitBytes int64
					if tc.permit != nil {
						permitBytes = tc.permit.Load()
					}
					totalPermitBytes := allowedBytes.Load() + deniedBytes.Load()
					requests := targetRequests.Load()
					unexpected := unexpectedCalls.Load()
					proxyURL := &url.URL{Scheme: scheme, Host: addr.String()}
					if tc.user != "" {
						proxyURL.User = url.UserPassword(tc.user, tc.pass)
					}
					transport := &http.Transport{
						Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true,
						TLSClientConfig: target.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
					}
					defer transport.CloseIdleConnections()
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, strings.NewReader(upload))
					if err != nil {
						t.Fatal(err)
					}
					response, err := (&http.Client{Transport: transport}).Do(req)
					if response != nil {
						defer response.Body.Close()
					}
					if tc.wantTarget {
						if err != nil {
							t.Fatalf("HTTPS through generated proxy failed: %v (unexpected permit calls: %d)", err, unexpectedCalls.Load()-unexpected)
						}
						body, err := io.ReadAll(response.Body)
						if err != nil || response.StatusCode != http.StatusOK || string(body) != download {
							t.Fatalf("HTTPS status = %d, body = %q, error = %v", response.StatusCode, body, err)
						}
						requests++
					} else if err == nil || ctx.Err() != nil {
						t.Fatalf("expected prompt rejection, request error = %v, context error = %v", err, ctx.Err())
					}
					if got := targetRequests.Load(); got != requests {
						t.Fatalf("HTTPS target requests = %d, want %d", got, requests)
					}
					if tc.permit != nil && tc.permit.Load() <= permitBytes {
						t.Fatal("managed proxy did not request a bandwidth permit")
					}
					if tc.permit == nil && allowedBytes.Load()+deniedBytes.Load() != totalPermitBytes {
						t.Fatal("proxy unexpectedly requested a bandwidth permit")
					}
					if got := unexpectedCalls.Load() - unexpected; got != 0 {
						t.Fatalf("unexpected bandwidth permit calls = %d", got)
					}
				})
			}
		})
	}
}
