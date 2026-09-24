//go:build with_netbird

package netbird

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type udpGSOTestNetworkManager struct {
	adapter.NetworkManager
}

func (*udpGSOTestNetworkManager) DefaultOptions() adapter.NetworkOptions      { return adapter.NetworkOptions{} }
func (*udpGSOTestNetworkManager) AutoDetectInterface() bool                   { return false }
func (*udpGSOTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func    { return nil }
func (*udpGSOTestNetworkManager) InterfaceFinder() control.InterfaceFinder    { return nil }
func (*udpGSOTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (*udpGSOTestNetworkManager) UpdateInterfaces() error                     { return nil }

type udpGSOTestDetourOutbound struct {
	adapter.Outbound
}

func (*udpGSOTestDetourOutbound) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if destination.Addr.Is6() {
		return net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

type udpGSOTestOutboundManager struct {
	adapter.OutboundManager
	outbound adapter.Outbound
}

func (m *udpGSOTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == "egress" {
		return m.outbound, true
	}
	return nil, false
}

func (m *udpGSOTestOutboundManager) BindReference(reference option.OutboundReference, target *string) error {
	if target != nil {
		*target = reference.Tag
	}
	return nil
}

type udpGSOTestDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (*udpGSOTestDNSTransportManager) Transports() []adapter.DNSTransport { return nil }
func (*udpGSOTestDNSTransportManager) Default() adapter.DNSTransport      { return nil }

func TestNetBirdUDPGSOIsolationDirectDetourAndBind(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &udpGSOTestNetworkManager{})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &udpGSOTestOutboundManager{outbound: &udpGSOTestDetourOutbound{}})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &udpGSOTestDNSTransportManager{})

	controlDisabled, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: new(false)}},
		RemoteIsDomain: true,
		NewDialer:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !N.IsGSODisabled(controlDisabled) {
		t.Fatal("control dialer with udp_gso=false must report DisableGSO=true")
	}

	// Control plane udp_gso=false must NOT leak to host/WireGuard data plane when
	// wireguard_dialer is omitted.
	epDefault := &Endpoint{
		ctx:           ctx,
		logger:        log.NewNOPFactory().Logger(),
		network:       service.FromContext[adapter.NetworkManager](ctx),
		controlDialer: controlDisabled,
	}
	envDefault, err := epDefault.newEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if N.IsGSODisabled(envDefault.Peer.UDPListener) {
		t.Fatal("top-level control udp_gso must not disable NetBird WireGuard data plane when wireguard_dialer is omitted")
	}

	// Direct wireguard_dialer + relay_dialer + BindDialer propagation.
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		ep := &Endpoint{
			ctx:           ctx,
			logger:        log.NewNOPFactory().Logger(),
			network:       service.FromContext[adapter.NetworkManager](ctx),
			controlDialer: controlDisabled,
			relayDialer: &option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled},
			},
			wireGuardDialer: &option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled},
			},
		}
		env, err := ep.newEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(env.Relay.Dialer) != want {
			t.Fatalf("relay_dialer udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.Relay.Dialer), want)
		}
		if N.IsGSODisabled(env.Peer.UDPListener) != want {
			t.Fatalf("wireguard_dialer direct udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.Peer.UDPListener), want)
		}
		bound := env.Peer.BindDialer("", 0, netip.MustParseAddr("127.0.0.1"))
		if N.IsGSODisabled(bound) != want {
			t.Fatalf("wireguard_dialer BindDialer udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(bound), want)
		}
	}

	// Detour wireguard_dialer propagation through udp.ListenPair.
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		ep := &Endpoint{
			ctx:           ctx,
			logger:        log.NewNOPFactory().Logger(),
			network:       service.FromContext[adapter.NetworkManager](ctx),
			controlDialer: controlDisabled,
			wireGuardDialer: &option.DialerOptions{
				Detour: option.OutboundReference{Tag: "egress"},
				AbstractDialerOptions: option.AbstractDialerOptions{
					UDPGSO: enabled,
				},
			},
		}
		env, err := ep.newEnvironment()
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(env.Peer.UDPDetour) != want {
			t.Fatalf("wireguard_dialer detour udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.Peer.UDPDetour), want)
		}
		sockets, err := udp.ListenPair(t.Context(), nil, env.Peer.UDPDetour, logger.NOP(), 0, 0, N.ReadWaitOptions{}, nil)
		if err != nil {
			t.Fatalf("ListenPair udp_gso=%v: %v", enabled, err)
		}
		for _, sock := range sockets {
			_ = sock.Close()
		}
	}
}
