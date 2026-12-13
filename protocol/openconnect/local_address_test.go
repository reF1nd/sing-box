package openconnect

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-openconnect"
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

func TestOpenConnectLocalAddressesLifecycleAndDirectSelf(t *testing.T) {
	ctx := t.Context()
	addrA := []netip.Prefix{netip.MustParsePrefix("10.9.0.2/24")}
	ready := false

	ep := &Endpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeOpenConnect, "oc0", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			logger:  log.NewNOPFactory().NewLogger("oc0"),
		},
		loopContext:     ctx,
		onDemandCtrl:    endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
		startup:         endpoint.NewStartupCoordinator("oc0"),
		startupGraph:    endpoint.NewStartupGraph(),
		statusUpdated:   make(chan struct{}),
		testClientReady: func() bool { return ready },
	}
	ep.state.Store(&clientState{started: true})
	scope := adapter.NewScope(ctx, ep.logger)
	defer scope.Close()
	ep.startup.Initialize(scope, ep.logger, true, func() {})
	require.NoError(t, ep.startup.EnsureStarted(ctx, ep.startupGraph, func(*adapter.Scope) error { return nil }))
	ep.startup.EnableInbound()
	ep.startup.MarkReady()
	var _ adapter.LocalAddressEndpoint = ep

	// Dynamic OpenConnect client is empty when not ready / not configured, capability probe preserved.
	require.Empty(t, ep.LocalAddresses().Addresses)
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
	require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.9.0.2")))
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.9.0.2")))

	// Initial configuration publishes generation 1.
	same, gen1 := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), openconnect.TunnelConfigurationEventInitial, addrA)
	require.False(t, same)
	require.Equal(t, uint64(1), gen1)
	ep.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddressesActive = true
		state.localAddresses = addrA
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(addrA, false, gen1)
	})
	require.Empty(t, ep.LocalAddresses().Addresses)

	ready = true
	snap1 := ep.LocalAddresses()
	require.True(t, snap1.Contains(netip.MustParseAddr("10.9.0.2")))
	require.Equal(t, gen1, snap1.Generation)
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.9.0.2")))

	// Non-address update (e.g. PathMTU / Rekey) preserves generation and stays active.
	same, genUpdate := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), openconnect.TunnelConfigurationEventPathMTU, addrA)
	require.True(t, same)
	require.Equal(t, gen1, genUpdate)
	same, genRekey := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), openconnect.TunnelConfigurationEventRekey, addrA)
	require.True(t, same)
	require.Equal(t, gen1, genRekey)

	// Real underlay redial hook invalidates tunnelConfigured + localAddressesActive and bumps generation
	// BEFORE new session becomes Ready, blocking both L3 Flow installation and L4 tunnel dials.
	ready = false
	underlay := &openConnectUnderlayDialer{
		Dialer:   &failingUnderlayDialer{err: errors.New("mock dial")},
		endpoint: ep,
	}
	_, dialErr := underlay.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("198.51.100.1:443"))
	require.Error(t, dialErr)
	require.False(t, ep.ready())
	require.Greater(t, ep.localAddressGen.Load(), gen1, "invalidation must immediately advance generation")

	ready = true
	require.Empty(t, ep.LocalAddresses().Addresses)
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
	require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("10.9.0.2")))
	require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkUDP, netip.MustParseAddr("10.9.0.2")))
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.9.0.2")))
	v4, v6 := ep.PortAddresses()
	require.False(t, v4.IsValid())
	require.False(t, v6.IsValid())
	require.Error(t, ep.WritePackets([][]byte{{0x45}}))
	_, err := ep.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("10.9.0.2:80"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "not ready")
	_, _, err = ep.ListenPacketWithDestination(ctx, M.ParseSocksaddr("10.9.0.2:53"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "not ready")

	// Reestablishment with same address bumps generation and restores readiness.
	same, genReest := ep.beginLocalAddressReconfigurationLocked(ep.state.Load(), openconnect.TunnelConfigurationEventReestablishment, addrA)
	require.False(t, same)
	require.Greater(t, genReest, gen1)
	ep.updateState(func(state *clientState) {
		state.tunnelConfigured = true
		state.localAddressesActive = true
		state.localAddresses = addrA
		state.localAddressSnapshot = endpoint.BuildLocalAddressesWithGeneration(addrA, false, genReest)
	})
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("10.9.0.2")))

	// Direct-self circular startup dependency check is preserved.
	selfCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
	_, err = ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("10.9.0.2:80"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	_, _, err = ep.ListenPacketWithDestination(selfCtx, M.ParseSocksaddr("10.9.0.2:53"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
}
