//go:build with_tailscale

package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard/udp"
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

func (*gsoTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return nil
}

func (*gsoTestNetworkManager) UpdateInterfaces() error {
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
		bound := env.BindDialer("", 0, netip.MustParseAddr("127.0.0.1"))
		if N.IsGSODisabled(bound) != want {
			t.Fatalf("wireguard_dialer.udp_gso=%v: BindDialer DisableGSO=%v, want %v", enabled, N.IsGSODisabled(bound), want)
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
	failV6   bool
	wrapConn bool
	opened   atomic.Int32
	closed   atomic.Int32
}

type trackingClosePacketConn struct {
	net.PacketConn
	closed *atomic.Int32
	once   atomic.Bool
}

func (c *trackingClosePacketConn) Close() error {
	if c.once.CompareAndSwap(false, true) {
		c.closed.Add(1)
	}
	return c.PacketConn.Close()
}

func (c *trackingClosePacketConn) Upstream() any {
	return c.PacketConn
}

func (o *gsoTestDetourOutbound) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	network := "udp4"
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	if destination.Addr.Is6() {
		if o.failV6 {
			return nil, errors.New("ipv6 unavailable")
		}
		network = "udp6"
		addr = &net.UDPAddr{IP: net.IPv6loopback}
	}
	conn, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	o.opened.Add(1)
	if o.wrapConn {
		return &trackingClosePacketConn{PacketConn: conn, closed: &o.closed}, nil
	}
	return conn, nil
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
	for _, tc := range []struct {
		name         string
		failV6       bool
		wrapConn     bool
		expectErr    bool
		checkClosure bool
	}{
		{name: "dual_stack_native_conn", failV6: false, wrapConn: false},
		{name: "dual_stack_wrapped_conn", failV6: false, wrapConn: true, checkClosure: true},
		{name: "second_family_error_rolls_back_first", failV6: true, wrapConn: true, expectErr: true, checkClosure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outbound := &gsoTestDetourOutbound{failV6: tc.failV6, wrapConn: tc.wrapConn}
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
			ctx = service.ContextWith[adapter.OutboundManager](ctx, &gsoTestOutboundManager{outbound: outbound})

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
				sockets, err := udp.ListenPair(t.Context(), nil, env.UDPDetour, logger.NOP(), 0, 0, N.ReadWaitOptions{}, nil)
				if tc.expectErr {
					if err == nil {
						for _, sock := range sockets {
							if sock != nil {
								_ = sock.Close()
							}
						}
						t.Fatalf("ListenPair udp_gso=%v: expected error when IPv6 fails", enabled)
					}
					continue
				}
				if err != nil {
					t.Fatalf("ListenPair udp_gso=%v: %v", enabled, err)
				}
				if sockets[0] == nil || sockets[1] == nil {
					t.Fatalf("ListenPair udp_gso=%v: expected both IPv4 and IPv6 sockets", enabled)
				}
				for _, sock := range sockets {
					if err := sock.Close(); err != nil {
						t.Fatalf("socket close: %v", err)
					}
				}
			}
			if tc.checkClosure && (outbound.opened.Load() == 0 || outbound.opened.Load() != outbound.closed.Load()) {
				t.Fatalf("detour socket lifecycle mismatch: opened=%d closed=%d", outbound.opened.Load(), outbound.closed.Load())
			}
		})
	}
}

func TestTailscaleDirectListenPairUDPGSO(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		wgOpts := &option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled},
		}
		env, err := newEnvironment(ctx, logger.NOP(), nil, adapter.DNSQueryOptions{}, wgOpts)
		if err != nil {
			t.Fatal(err)
		}
		sockets, err := udp.ListenPair(t.Context(), env.UDPListener, nil, logger.NOP(), 0, 0, N.ReadWaitOptions{}, nil)
		if err != nil {
			t.Fatalf("direct ListenPair udp_gso=%v: %v", enabled, err)
		}
		if sockets[0] == nil && sockets[1] == nil {
			t.Fatalf("direct ListenPair udp_gso=%v returned no sockets", enabled)
		}
		for _, sock := range sockets {
			if sock != nil {
				if err := sock.Close(); err != nil {
					t.Fatalf("direct socket close: %v", err)
				}
			}
		}
	}
}
