package xraybandwidthcore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria"
	hyaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	hytransport "github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

type hysteriaListenConfig struct {
	address net.Address
	port    net.Port
}

func parseManagedHysteria(inbound *core.InboundHandlerConfig) (managedInbound, error) {
	settings := inbound.GetProxySettings()
	if settings.GetType() != serial.GetMessageType(&hysteria.ServerConfig{}) {
		return managedInbound{}, errors.New("requires Hysteria proxy settings")
	}
	native := new(hysteria.ServerConfig)
	if err := proto.Unmarshal(settings.GetValue(), native); err != nil {
		return managedInbound{}, fmt.Errorf("decode Hysteria proxy settings: %w", err)
	}
	for i, user := range native.Users {
		account := user.GetAccount()
		if account.GetType() != serial.GetMessageType(&hyaccount.Account{}) {
			return managedInbound{}, fmt.Errorf("Hysteria user %d requires Hysteria credentials", i)
		}
		var credentials hyaccount.Account
		if err := proto.Unmarshal(account.GetValue(), &credentials); err != nil {
			return managedInbound{}, fmt.Errorf("decode Hysteria user %d: %w", i, err)
		}
		if credentials.Auth == "" || user.GetEmail() == "" {
			return managedInbound{}, fmt.Errorf("Hysteria user %d requires auth and email", i)
		}
	}
	receiver, err := parseHysteriaReceiver(inbound.GetReceiverSettings())
	if err != nil {
		return managedInbound{}, err
	}
	return managedInbound{proxy: native, hysteria: receiver}, nil
}

func parseHysteriaReceiver(settings *serial.TypedMessage) (*hysteriaListenConfig, error) {
	if settings.GetType() != serial.GetMessageType(&proxyman.ReceiverConfig{}) {
		return nil, errors.New("requires a native Xray receiver")
	}
	var receiver proxyman.ReceiverConfig
	if err := proto.Unmarshal(settings.GetValue(), &receiver); err != nil {
		return nil, fmt.Errorf("decode Hysteria receiver: %w", err)
	}

	ports := receiver.GetPortList().GetRange()
	if len(ports) != 1 || ports[0].GetFrom() == 0 || ports[0].GetFrom() > 65535 || ports[0].GetFrom() != ports[0].GetTo() {
		return nil, errors.New("managed Hysteria requires one UDP port from 1 to 65535")
	}
	address := net.AnyIP
	if listen := receiver.GetListen(); listen != nil {
		switch ip := listen.GetIp(); {
		case len(ip) == net.IPv4len || len(ip) == net.IPv6len:
			address = net.IPAddress(ip)
		case listen.GetDomain() == "localhost":
			address = net.DomainAddress("localhost")
		default:
			return nil, errors.New("managed Hysteria requires an IP listen address")
		}
	}
	stream := receiver.GetStreamSettings()
	socket := stream.GetSocketSettings()
	if receiver.GetReceiveOriginalDestination() || socket.GetReceiveOriginalDestAddress() || socket.GetTproxy() != internet.SocketConfig_Off {
		return nil, errors.New("managed Hysteria does not support transparent reception")
	}
	if stream.GetEffectiveProtocol() != "hysteria" {
		return nil, errors.New("managed Hysteria requires Hysteria v2 transport")
	}
	settingsValue, err := stream.GetEffectiveTransportSettings()
	if err != nil {
		return nil, fmt.Errorf("decode Hysteria transport: %w", err)
	}
	transport, ok := settingsValue.(*hytransport.Config)
	if !ok || transport.Auth != "" || strings.EqualFold(transport.MasqType, "proxy") {
		return nil, errors.New("managed Hysteria requires per-user auth and must not proxy masquerade requests")
	}
	return &hysteriaListenConfig{address: address, port: net.Port(ports[0].GetFrom())}, nil
}

// Xray's native worker now obtains the validator through ListenerContext,
// promoted from the embedded Server. Keep its listener lifecycle and counters.
type guardedHysteria struct{ *hysteria.Server }

var (
	_ proxy.Inbound     = (*guardedHysteria)(nil)
	_ proxy.UserManager = (*guardedHysteria)(nil)
)

func (h *guardedHysteria) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	if user == nil || user.Email == "" {
		return errors.New("managed Hysteria requires a user email")
	}
	account, ok := user.Account.(*hyaccount.MemoryAccount)
	if !ok || account == nil || account.Auth == "" {
		return errors.New("managed Hysteria requires per-user credentials")
	}
	return h.Server.AddUser(ctx, user)
}

func (h *guardedHysteria) Process(ctx context.Context, network net.Network, conn stat.Connection, d routing.Dispatcher) error {
	return h.Server.Process(ctx, network, conn, guardMuxDispatcher{Dispatcher: d})
}
