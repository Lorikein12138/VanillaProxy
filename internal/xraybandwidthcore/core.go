// Package xraybandwidthcore constructs a metered instance of the pinned Xray core.
package xraybandwidthcore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/mhsanaei/3x-ui/v3/internal/xraybandwidth"
)

// New returns an unstarted Xray instance with the native dispatcher wrapped.
// The data paths that bypass Xray routing need their own enforcement before a
// caller can offer a client-wide guarantee.
func New(ctx context.Context, config *core.Config, resolve xraybandwidth.ResolveClient, wait xraybandwidth.Gate) (*core.Instance, error) {
	return NewWithManagedVLESS(ctx, config, resolve, wait, nil)
}

// NewWithManagedVLESS wraps the native dispatcher and guards the listed VLESS
// inbounds against reverse and fallback paths. Only exempt accounts may use mux.
// Accounts may use an empty flow or Vision on raw TCP with native TLS or
// REALITY. Managed Vision with VLESS encryption requires REALITY.
func NewWithManagedVLESS(ctx context.Context, config *core.Config, resolve xraybandwidth.ResolveClient, wait xraybandwidth.Gate, managedTags []string) (*core.Instance, error) {
	return NewWithManagedInbounds(ctx, config, resolve, wait, ManagedInboundTags{VLESS: managedTags})
}

// ManagedInboundTags lists the inbounds whose authenticated traffic needs a guard.
type ManagedInboundTags struct {
	VLESS                []string
	Hysteria             []string
	VMess                []string
	Trojan               []string
	Shadowsocks          []string
	HTTP                 []string
	Mixed                []string
	Shadowsocks2022      []string
	Shadowsocks2022Multi []string
}

// NewWithManagedInbounds installs protocol guards on the listed inbounds and
// wraps the native dispatcher.
func NewWithManagedInbounds(ctx context.Context, config *core.Config, resolve xraybandwidth.ResolveClient, wait xraybandwidth.Gate, tags ManagedInboundTags) (*core.Instance, error) {
	if ctx == nil || config == nil || resolve == nil || wait == nil {
		return nil, errors.New("metered Xray core requires a context, configuration, account resolver and gate")
	}

	stockType := serial.GetMessageType(&dispatcher.Config{})
	marker := serial.ToTypedMessage(&emptypb.Empty{})
	index := -1
	for i, app := range config.App {
		if app == nil {
			return nil, fmt.Errorf("Xray app configuration %d is missing", i)
		}
		switch app.Type {
		case marker.Type:
			return nil, errors.New("Xray configuration contains the internal metering marker")
		case stockType:
			if index >= 0 {
				return nil, errors.New("Xray configuration contains multiple dispatchers")
			}
			index = i
		}
	}
	if index < 0 {
		return nil, errors.New("Xray configuration is missing the native dispatcher")
	}

	var native dispatcher.Config
	if err := proto.Unmarshal(config.App[index].Value, &native); err != nil {
		return nil, fmt.Errorf("decode Xray dispatcher configuration: %w", err)
	}
	copy := proto.CloneOf(config)
	managed, err := guardInbounds(copy, tags)
	if err != nil {
		return nil, err
	}
	// The pinned core passes its native dispatcher to this hook before wiring
	// DNS, observatories and proxy handlers. Fail closed with an unpatched core.
	var installed atomic.Bool
	ctx = context.WithValue(ctx, struct{ VanillaProxyHook string }{"dispatcher-wrapper.v1"}, func(_ context.Context, d routing.Dispatcher) (routing.Dispatcher, error) {
		wrapped, err := xraybandwidth.Wrap(d, resolve, wait)
		installed.Store(err == nil)
		return wrapped, err
	})
	ctx = context.WithValue(ctx, struct{ VanillaProxyHook string }{"inbound-wrapper.v1"}, func(ctx context.Context, settings proto.Message, build func() (proxy.Inbound, error)) (proxy.Inbound, error) {
		handler := inbound.FromContext(ctx)
		if handler == nil {
			return nil, errors.New("missing Xray inbound constructor state")
		}
		config, ok := managed[handler.Tag]
		if !ok {
			return build()
		}
		return newGuardedInbound(handler.Tag, config, settings, build, resolve)
	})
	instance, err := core.NewWithContext(ctx, copy)
	if err != nil {
		return nil, err
	}
	if !installed.Load() {
		_ = instance.Close()
		return nil, errors.New("Xray core did not install the bandwidth dispatcher")
	}
	for tag, config := range managed {
		if !config.installed.Load() {
			_ = instance.Close()
			return nil, fmt.Errorf("Xray core did not guard managed inbound %q", tag)
		}
	}
	return instance, nil
}
