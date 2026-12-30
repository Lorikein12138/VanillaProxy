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

const (
	wireUnlimitedUser = "unlimited-user"
	wireLimitedUser   = "limited-user"
	wireDeniedUser    = "denied-user"
	wirePassword      = "wire-test-password"
)

func testGeneratedProxyBandwidthOverLoopback(t *testing.T, protocol string, schemes []string) {
	t.Helper()
	for _, scheme := range schemes {
		t.Run(scheme, func(t *testing.T) {
			for _, tc := range []struct {
				name, user, pass string
				wantTarget       bool
				wantPermit       bool
			}{
				{name: "unlimited", user: wireUnlimitedUser, pass: wirePassword, wantTarget: true},
				{name: "limited", user: wireLimitedUser, pass: wirePassword, wantTarget: true, wantPermit: true},
				{name: "no permit", user: wireDeniedUser, pass: wirePassword, wantPermit: true},
				{name: "no credentials"},
				{name: "wrong password", user: wireUnlimitedUser, pass: "invalid"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// A preceding connection can still flush metered data after its HTTP request finishes.
					testGeneratedProxyBandwidthCase(t, protocol, scheme, tc.user, tc.pass, tc.wantTarget, tc.wantPermit)
				})
			}
		})
	}
}

func testGeneratedProxyBandwidthCase(t *testing.T, protocol, scheme, user, pass string, wantTarget, wantPermit bool) {
	t.Helper()
	const (
		tag      = "generated-proxy"
		deniedID = "denied-client"
		upload   = "test upload"
		download = "test download"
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
	}`, tag, addr.Port, protocol, wireUnlimitedUser, wirePassword, wireLimitedUser, wirePassword, wireDeniedUser, wirePassword)))
	if err != nil {
		t.Fatal(err)
	}
	bound, tags, err := bindClients(config, map[string]map[string]string{tag: {
		wireUnlimitedUser: launch.UnmeteredXrayAccountID, wireLimitedUser: clientID, wireDeniedUser: deniedID,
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

	proxyURL := &url.URL{Scheme: scheme, Host: addr.String()}
	if user != "" {
		proxyURL.User = url.UserPassword(user, pass)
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
	var requests int64
	if wantTarget {
		if err != nil {
			t.Fatalf("HTTPS through generated proxy failed: %v (unexpected permit calls: %d)", err, unexpectedCalls.Load())
		}
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK || string(body) != download {
			t.Fatalf("HTTPS status = %d, body = %q, error = %v", response.StatusCode, body, err)
		}
		requests = 1
	} else if err == nil || ctx.Err() != nil {
		t.Fatalf("expected prompt rejection, request error = %v, context error = %v", err, ctx.Err())
	}
	if got := targetRequests.Load(); got != requests {
		t.Fatalf("HTTPS target requests = %d, want %d", got, requests)
	}
	allowed, denied := allowedBytes.Load(), deniedBytes.Load()
	switch {
	case !wantPermit && (allowed != 0 || denied != 0):
		t.Fatal("proxy unexpectedly requested a bandwidth permit")
	case user == wireLimitedUser && (allowed == 0 || denied != 0):
		t.Fatal("limited proxy did not request permits only for the expected account")
	case user == wireDeniedUser && (denied == 0 || allowed != 0):
		t.Fatal("denied proxy did not request permits only for the expected account")
	}
	if got := unexpectedCalls.Load(); got != 0 {
		t.Fatalf("unexpected bandwidth permit calls = %d", got)
	}
}
