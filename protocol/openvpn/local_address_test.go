package openvpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	ovpn "github.com/sagernet/sing-openvpn"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestOpenVPNClientAndServerLocalAddressSelfAccess(t *testing.T) {
	ctx := t.Context()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	t.Run("static_key_client_short_circuits", func(t *testing.T) {
		addrs := []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}
		ep := &ClientEndpoint{
			endpointBase: endpointBase{
				Adapter: endpoint.NewAdapter(C.TypeOpenVPNClient, "ovpn-client", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
				logger:  log.NewNOPFactory().NewLogger("ovpn-client"),
			},
			ctx:           ctx,
			staticKeyMode: true,
			startup:       endpoint.NewStartupCoordinator("ovpn-client"),
		}
		ep.state.Store(&clientState{
			started:              true,
			tunnelConfigured:     true,
			localAddressesActive: true,
			localAddresses:       addrs,
			localAddressSnapshot: endpoint.BuildLocalAddresses(addrs, false),
		})

		require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.8.0.2")))
		require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.8.0.1")))

		selfCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
		_, err := ep.DialContext(selfCtx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.8.0.2"), tcpPort))
		require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

		conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.8.0.2"), tcpPort))
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = conn.Write([]byte("ovpn"))
		require.NoError(t, err)
		buf := make([]byte, 4)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, "ovpn", string(buf))
		var _ adapter.LocalAddressEndpoint = ep
	})

	t.Run("tls_client_lifecycle_and_generation", func(t *testing.T) {
		addrA := []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}
		addrB := []netip.Prefix{netip.MustParsePrefix("10.8.0.9/24")}
		ready := false
		ep := &ClientEndpoint{
			endpointBase: endpointBase{
				Adapter: endpoint.NewAdapter(C.TypeOpenVPNClient, "ovpn-tls", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
				logger:  log.NewNOPFactory().NewLogger("ovpn-tls"),
			},
			ctx:             ctx,
			onDemandCtrl:    endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
			startup:         endpoint.NewStartupCoordinator("ovpn-tls"),
			startupGraph:    endpoint.NewStartupGraph(),
			outboundDialer:  &failingUnderlayDialer{err: errors.New("mock dial")},
			testClientReady: func() bool { return ready },
		}
		ep.state.Store(&clientState{started: true})
		scope := adapter.NewScope(ctx, ep.logger)
		defer scope.Close()
		ep.startup.Initialize(scope, ep.logger, true, func() {})
		require.NoError(t, ep.startup.EnsureStarted(ctx, ep.startupGraph, func(*adapter.Scope) error { return nil }))
		ep.startup.EnableInbound()
		ep.startup.MarkReady()

		// Not configured / not ready -> empty, capability probe preserved, real targets blocked from L3 flow.
		require.Empty(t, ep.LocalAddresses().Addresses)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.8.0.2")))

		// Initial configuration publishes generation 1.
		same, gen1 := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), ovpn.TunnelConfigurationEventInitial, addrA)
		require.False(t, same)
		require.Equal(t, uint64(1), gen1)
		ep.updateState(func(state *clientState) {
			state.tunnelConfigured = true
			state.localAddressesActive = true
			state.localAddresses = addrA
			state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(addrA, false, gen1)
		})
		// Still not ready -> empty, and real destinations must not install L3 flow.
		require.Empty(t, ep.LocalAddresses().Addresses)
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.8.0.2")))

		// Ready -> active at gen 1 (zero-allocation O(1) lookup).
		ready = true
		snap1 := ep.LocalAddresses()
		require.True(t, snap1.Contains(netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, gen1, snap1.Generation)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.8.0.2")))

		// Non-address reconfig (e.g. push_update / renegotiation) preserves generation and stays active.
		same, genReconf := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), ovpn.TunnelConfigurationEventPushUpdate, addrA)
		require.True(t, same)
		require.Equal(t, gen1, genReconf)

		// Disconnect + real underlay redial hook invalidates tunnelConfigured + localAddressesActive
		// and bumps generation immediately BEFORE new session becomes Ready.
		ready = false
		_, dialErr := ep.transportDialContextWithAddressIndex(ctx, N.NetworkTCP, "198.51.100.1:1194", 0)
		require.Error(t, dialErr)
		require.False(t, ep.ready())
		require.Greater(t, ep.localAddressGen.Load(), gen1, "invalidation must immediately advance generation")

		// Even after new client reports Ready BEFORE async handleTunnelConfiguration runs:
		// local snapshot stays empty, PreMatchFlow refuses L3 flow (TCP/UDP -> Continue, ICMP -> Drop),
		// PortAddresses is empty, WritePackets fails, and L4 DialContext fails fast without entering VPN.
		ready = true
		require.Empty(t, ep.LocalAddresses().Addresses, "invalidated snapshot must not be exposed before new session callback completes")
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkUDP, netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.8.0.2")))
		v4, v6 := ep.PortAddresses()
		require.False(t, v4.IsValid())
		require.False(t, v6.IsValid())
		require.Error(t, ep.WritePackets([][]byte{{0x45}}))
		_, err := ep.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("10.8.0.2:80"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "not ready")

		// Same-address reconnect callback publishes fresh generation and restores readiness.
		same, gen2 := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), ovpn.TunnelConfigurationEventInitial, addrA)
		require.False(t, same)
		require.Greater(t, gen2, gen1)
		ep.updateState(func(state *clientState) {
			state.tunnelConfigured = true
			state.localAddressesActive = true
			state.localAddresses = addrA
			state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(addrA, false, gen2)
		})
		snap2 := ep.LocalAddresses()
		require.True(t, snap2.Contains(netip.MustParseAddr("10.8.0.2")))
		require.Equal(t, gen2, snap2.Generation)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.8.0.2")))

		// Address change callback bumps generation again.
		same, gen3 := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), ovpn.TunnelConfigurationEventPushUpdate, addrB)
		require.False(t, same)
		require.Greater(t, gen3, gen2)
	})

	t.Run("server_excludes_client_pool_and_short_circuits", func(t *testing.T) {
		addrs := []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")}
		ep := &ServerEndpoint{
			endpointBase: endpointBase{
				Adapter: endpoint.NewAdapter(C.TypeOpenVPNServer, "ovpn-srv", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
				logger:  log.NewNOPFactory().NewLogger("ovpn-srv"),
			},
			ctx:                  ctx,
			localAddresses:       addrs,
			localAddressSnapshot: endpoint.BuildLocalAddresses(addrs, false),
		}
		require.Empty(t, ep.LocalAddresses().Addresses)
		ep.started.Store(true)
		require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.8.0.1")))
		require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.8.0.2")))

		conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.8.0.1"), tcpPort))
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = conn.Write([]byte("ok"))
		require.NoError(t, err)
		buf := make([]byte, 2)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, "ok", string(buf))
		var _ adapter.LocalAddressEndpoint = ep
	})
}

type failingUnderlayDialer struct {
	err error
}

func (d *failingUnderlayDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, d.err
}

func (d *failingUnderlayDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}
