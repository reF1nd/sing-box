package ikev2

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
	"github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type failingUnderlayDialer struct {
	err error
}

func (d *failingUnderlayDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, d.err
}

func (d *failingUnderlayDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}

func TestIKEv2ClientAndServerLocalAddressSelfAccess(t *testing.T) {
	ctx := t.Context()

	t.Run("client_lifecycle_redial_invalidation_and_direct_self", func(t *testing.T) {
		addrA := []netip.Prefix{netip.MustParsePrefix("10.20.0.2/24")}
		ready := false
		ep := &ClientEndpoint{
			endpointBase: endpointBase{
				Adapter: endpoint.NewAdapter(C.TypeIKEv2Client, "ikev2-c", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
				logger:  log.NewNOPFactory().NewLogger("ikev2-c"),
			},
			ctx:             ctx,
			onDemandCtrl:    endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
			startup:         endpoint.NewStartupCoordinator("ikev2-c"),
			startupGraph:    endpoint.NewStartupGraph(),
			statusUpdated:   make(chan struct{}),
			testClientReady: func() bool { return ready },
		}
		ep.state.Store(&clientState{
			started:              true,
			tunnelConfigured:     true,
			localAddressesActive: true,
			configuration:        ikev2.TunnelConfiguration{Addresses: addrA},
			localAddressSnapshot: endpoint.BuildLocalAddressesWithGeneration(addrA, false, ep.localAddressGen.Add(1)),
		})
		scope := adapter.NewScope(ctx, ep.logger)
		defer scope.Close()
		ep.startup.Initialize(scope, ep.logger, true, func() {})
		require.NoError(t, ep.startup.EnsureStarted(ctx, ep.startupGraph, func(*adapter.Scope) error { return nil }))
		ep.startup.EnableInbound()
		ep.startup.MarkReady()
		var _ adapter.LocalAddressEndpoint = ep

		// Not ready -> empty and real targets cannot install L3 flow.
		require.Empty(t, ep.LocalAddresses().Addresses)
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.20.0.2")))
		require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.20.0.2")))

		ready = true
		snap1 := ep.LocalAddresses()
		require.True(t, snap1.Contains(netip.MustParseAddr("10.20.0.2")))
		require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.20.0.2")))

		// Real underlay redial while !ready invalidates tunnelConfigured + localAddressesActive
		// and advances generation immediately.
		ready = false
		underlay := &ikev2UnderlayDialer{
			Dialer:   &failingUnderlayDialer{err: errors.New("mock dial")},
			endpoint: ep,
		}
		_, dialErr := underlay.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddr("198.51.100.1:4500"))
		require.Error(t, dialErr)
		require.False(t, ep.ready())
		require.Greater(t, ep.localAddressGen.Load(), snap1.Generation)

		// Even if client reports ready before tunnel config callback runs,
		// local snapshot stays empty, PreMatchFlow blocks L3 flow, PortAddresses is empty,
		// and L4 DialContext fails fast.
		ready = true
		require.Empty(t, ep.LocalAddresses().Addresses)
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.20.0.2")))
		require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkUDP, netip.MustParseAddr("10.20.0.2")))
		require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.20.0.2")))
		v4, v6 := ep.PortAddresses()
		require.False(t, v4.IsValid())
		require.False(t, v6.IsValid())
		_, err := ep.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("10.20.0.2:80"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "not ready")

		selfCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
		_, err = ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("10.20.0.2:80"))
		require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	})

	t.Run("server_excludes_client_pool_and_short_circuits", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer ln.Close()
		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()
		tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

		addrs := []netip.Prefix{netip.MustParsePrefix("10.20.0.1/24")}
		ep := &ServerEndpoint{
			endpointBase: endpointBase{
				Adapter: endpoint.NewAdapter(C.TypeIKEv2Server, "ikev2-s", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
				logger:  log.NewNOPFactory().NewLogger("ikev2-s"),
			},
			ctx:                  ctx,
			localAddresses:       addrs,
			localAddressSnapshot: endpoint.BuildLocalAddresses(addrs, false),
		}
		var _ adapter.LocalAddressEndpoint = ep
		require.Empty(t, ep.LocalAddresses().Addresses)

		ep.started.Store(true)
		require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.20.0.1")))
		require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.20.0.2")))

		conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.20.0.1"), tcpPort))
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = conn.Write([]byte("ike"))
		require.NoError(t, err)
		buf := make([]byte, 3)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, "ike", string(buf))
	})
}
