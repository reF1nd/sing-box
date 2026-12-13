package sstp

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
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-sstp"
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

func TestSSTPClientAndServerLocalAddressSelfAccess(t *testing.T) {
	ctx := t.Context()

	t.Run("client_lifecycle_prematch_redial_invalidation_and_direct_self", func(t *testing.T) {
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

		addrA := []netip.Prefix{netip.MustParsePrefix("10.30.0.2/24")}
		ready := false
		ep := &ClientEndpoint{
			startup:         endpoint.NewStartupCoordinator("sstp-c"),
			startupGraph:    endpoint.NewStartupGraph(),
			statusUpdated:   make(chan struct{}),
			testClientReady: func() bool { return ready },
		}
		ep.endpointBase = &endpointBase{
			Adapter:      endpoint.NewAdapter(C.TypeSSTPClient, "sstp-c", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			ctx:          ctx,
			logger:       log.NewNOPFactory().NewLogger("sstp-c"),
			handler:      ep,
			onDemandCtrl: endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
		}
		ep.configuration.Store(tunnelConfiguration{
			localAddressesActive: true,
			localAddressSnapshot: endpoint.BuildLocalAddressesWithGeneration(addrA, false, ep.localAddressGen.Add(1)),
		})
		scope := adapter.NewScope(ctx, ep.logger)
		defer scope.Close()
		ep.startup.Initialize(scope, ep.logger, true, func() {})
		require.NoError(t, ep.startup.EnsureStarted(ctx, ep.startupGraph, func(*adapter.Scope) error { return nil }))
		ep.startup.EnableInbound()
		ep.startup.MarkReady()
		var _ adapter.LocalAddressEndpoint = ep

		// Not ready -> empty snapshot.
		require.Empty(t, ep.LocalAddresses().Addresses)

		// Ready -> snapshot exposes host IP only, PreMatchFlow returns PreMatchLocal, DialContext short-circuits locally.
		ready = true
		snap1 := ep.LocalAddresses()
		require.True(t, snap1.Contains(netip.MustParseAddr("10.30.0.2")))
		require.False(t, snap1.Contains(netip.MustParseAddr("10.30.0.1")))
		require.Equal(t, adapter.PreMatchLocal, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.30.0.2")))

		conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.30.0.2"), tcpPort))
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = conn.Write([]byte("sstp"))
		require.NoError(t, err)
		buf := make([]byte, 4)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, "sstp", string(buf))
		require.NoError(t, conn.Close())

		// Underlay redial while !ready invalidates localAddressesActive and advances generation.
		ready = false
		underlay := &sstpUnderlayDialer{
			Dialer:   &failingUnderlayDialer{err: errors.New("mock dial")},
			endpoint: ep,
		}
		_, dialErr := underlay.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("198.51.100.1:443"))
		require.Error(t, dialErr)
		require.Greater(t, ep.localAddressGen.Load(), snap1.Generation)

		ready = true
		require.Empty(t, ep.LocalAddresses().Addresses)

		// Direct self-cycle still fails immediately.
		selfCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
		_, err = ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("10.30.0.2:80"))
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

		addrs := []netip.Prefix{netip.MustParsePrefix("10.30.0.1/24")}
		ep := &ServerEndpoint{
			localAddressSnapshot: endpoint.BuildLocalAddresses(addrs, false),
		}
		ep.endpointBase = &endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeSSTPServer, "sstp-s", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			ctx:     ctx,
			logger:  log.NewNOPFactory().NewLogger("sstp-s"),
			handler: ep,
		}
		var _ adapter.LocalAddressEndpoint = ep
		require.Empty(t, ep.LocalAddresses().Addresses)

		ep.started.Store(true)
		require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.30.0.1")))
		require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.30.0.2")))

		conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.30.0.1"), tcpPort))
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = conn.Write([]byte("srv"))
		require.NoError(t, err)
		buf := make([]byte, 3)
		_, err = io.ReadFull(conn, buf)
		require.NoError(t, err)
		require.Equal(t, "srv", string(buf))
	})
}

type stubConfigDevice struct {
	device.Device
	onUpdate func(device.Configuration) error
}

func (d *stubConfigDevice) UpdateConfiguration(cfg device.Configuration) error {
	if d.onUpdate != nil {
		return d.onUpdate(cfg)
	}
	return nil
}

func (d *stubConfigDevice) Start() error { return nil }

func TestSSTPConfigureTunnelGenerationStabilityAndEpochInvalidation(t *testing.T) {
	ctx := t.Context()
	ready := true
	ep := &ClientEndpoint{
		startup:         endpoint.NewStartupCoordinator("sstp-cfg"),
		startupGraph:    endpoint.NewStartupGraph(),
		statusUpdated:   make(chan struct{}),
		suspendDone:     make(chan struct{}),
		testClientReady: func() bool { return ready },
	}
	var hook func()
	ep.endpointBase = &endpointBase{
		Adapter: endpoint.NewAdapter(C.TypeSSTPClient, "sstp-cfg", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:     ctx,
		logger:  log.NewNOPFactory().NewLogger("sstp-cfg"),
		handler: ep,
		device: &stubConfigDevice{
			onUpdate: func(device.Configuration) error {
				if hook != nil {
					hook()
				}
				return nil
			},
		},
	}
	scope := adapter.NewScope(ctx, ep.logger)
	defer scope.Close()
	ep.startup.Initialize(scope, ep.logger, true, func() {})
	require.NoError(t, ep.startup.EnsureStarted(ctx, ep.startupGraph, func(*adapter.Scope) error { return nil }))

	addr := []netip.Prefix{netip.MustParsePrefix("10.30.0.2/24")}

	// 1. Initial configuration publishes local address with generation 1.
	require.NoError(t, ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:       1400,
		Addresses: addr,
		DNS:       []netip.Addr{netip.MustParseAddr("10.30.0.53")},
	}))
	snap1 := ep.LocalAddresses()
	require.True(t, snap1.Contains(netip.MustParseAddr("10.30.0.2")))
	require.NotZero(t, snap1.Generation)

	// 2. DNS / route-only update with unchanged local addresses MUST preserve generation (S2).
	require.NoError(t, ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:           1400,
		Addresses:     addr,
		DNS:           []netip.Addr{netip.MustParseAddr("10.30.0.54")},
		SearchDomains: []string{"corp.internal"},
		Routes:        []netip.Prefix{netip.MustParsePrefix("10.40.0.0/16")},
	}))
	snap2 := ep.LocalAddresses()
	require.Equal(t, snap1.Generation, snap2.Generation, "DNS/route-only update must not bump local address generation")

	// 3. Invalidation followed by re-establishing the same IP MUST bump generation (ABA protection).
	ep.invalidateLocalAddresses()
	require.Empty(t, ep.LocalAddresses().Addresses)
	require.NoError(t, ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:       1400,
		Addresses: addr,
	}))
	snap3 := ep.LocalAddresses()
	require.True(t, snap3.Contains(netip.MustParseAddr("10.30.0.2")))
	require.Greater(t, snap3.Generation, snap1.Generation, "re-acquiring same address after withdrawal must bump generation")

	// 4. Concurrent invalidation during device.UpdateConfiguration MUST return net.ErrClosed
	// so sing-sstp aborts before publishing writer/status.Ready (R4/S3).
	hook = func() {
		ep.invalidateLocalAddresses()
	}
	require.ErrorIs(t, ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:       1400,
		Addresses: addr,
	}), net.ErrClosed)
	hook = nil
	require.Empty(t, ep.LocalAddresses().Addresses, "stale configureTunnel after concurrent invalidation must not republish local address")
}
