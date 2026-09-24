//go:build with_tailscale

package tailscale

import (
	"context"
	"net"
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type gsoTestNetworkManager struct {
	adapter.NetworkManager
}

func (*gsoTestNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (*gsoTestNetworkManager) AutoDetectInterface() bool {
	return false
}

func (*gsoTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

func (*gsoTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func TestTailscaleWireGuardDialerUDPGSOIsolation(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
	// Top-level control/DERP dialer disables GSO, but Tailscale data plane
	// must be controlled solely by wireguard_dialer.udp_gso.
	derpDisabled, err := dialer.NewDefault(ctx, option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: new(false)},
	})
	if err != nil {
		t.Fatal(err)
	}
	envDefault, err := newEnvironment(ctx, logger.NOP(), derpDisabled, adapter.DNSQueryOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if N.IsGSODisabled(envDefault.UDPListener) {
		t.Fatal("top-level/DERP udp_gso must not disable Tailscale data-plane UDP GSO when wireguard_dialer is omitted")
	}

	for _, enabled := range []*bool{nil, new(true), new(false)} {
		wgOpts := &option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled}}
		env, err := newEnvironment(ctx, logger.NOP(), derpDisabled, adapter.DNSQueryOptions{}, wgOpts)
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(env.UDPListener) != want {
			t.Fatalf("wireguard_dialer.udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.UDPListener), want)
		}
	}
}

func TestUDPGSOPerTailcatNode(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		env, err := newEnvironment(ctx, logger.NOP(), nil, adapter.DNSQueryOptions{}, tailcatUDPDialerOptions(enabled))
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(env.UDPListener) != want {
			t.Fatalf("tailcat udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.UDPListener), want)
		}
	}
}

type gsoTestDetourOutbound struct {
	adapter.Outbound
}

func (*gsoTestDetourOutbound) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
}

type gsoTestOutboundManager struct {
	adapter.OutboundManager
	outbound adapter.Outbound
}

func (m *gsoTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == "egress" {
		return m.outbound, true
	}
	return nil, false
}

func (m *gsoTestOutboundManager) BindReference(reference option.OutboundReference, target *string) error {
	if target != nil {
		*target = reference.Tag
	}
	return nil
}

func TestTailscaleWireGuardDialerDetourUDPGSO(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &gsoTestOutboundManager{outbound: &gsoTestDetourOutbound{}})

	for _, enabled := range []*bool{nil, new(true), new(false)} {
		wgOpts := &option.DialerOptions{
			Detour: option.OutboundReference{Tag: "egress"},
			AbstractDialerOptions: option.AbstractDialerOptions{
				UDPGSO: enabled,
			},
		}
		env, err := newEnvironment(ctx, logger.NOP(), nil, adapter.DNSQueryOptions{}, wgOpts)
		if err != nil {
			t.Fatal(err)
		}
		if env.UDPDetour == nil {
			t.Fatal("expected UDPDetour to be configured")
		}
		want := enabled != nil && !*enabled
		if N.IsGSODisabled(env.UDPDetour) != want {
			t.Fatalf("wireguard_dialer detour udp_gso=%v: dialer DisableGSO=%v, want %v", enabled, N.IsGSODisabled(env.UDPDetour), want)
		}
		conn, err := env.UDPDetour.ListenPacket(t.Context(), M.ParseSocksaddr("127.0.0.1:51820"))
		if err != nil {
			t.Fatal(err)
		}
		if N.IsGSODisabled(conn) != want {
			_ = conn.Close()
			t.Fatalf("wireguard_dialer detour udp_gso=%v: conn DisableGSO=%v, want %v", enabled, N.IsGSODisabled(conn), want)
		}
		batchWriter, created := bufio.CreatePacketBatchWriter(bufio.NewPacketConn(conn))
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "netbsd" {
			if !created {
				_ = conn.Close()
				t.Fatalf("wireguard_dialer detour udp_gso=%v: expected packet batch writer to be created", enabled)
			}
		}
		if created && N.IsGSODisabled(batchWriter) != want {
			_ = conn.Close()
			t.Fatalf("wireguard_dialer detour udp_gso=%v: batchWriter DisableGSO=%v, want %v", enabled, N.IsGSODisabled(batchWriter), want)
		}
		socket := udp.NewDetourSocket(conn, N.ReadWaitOptions{})
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
