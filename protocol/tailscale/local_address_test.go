//go:build with_tailscale

package tailscale

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type tailscaleTestDNSRouter struct {
	adapter.DNSRouter
	addresses []netip.Addr
}

func (r *tailscaleTestDNSRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses, nil
}

func makeTailscaleSnapshot(online bool, state string, prefixes ...netip.Prefix) *tailscale.Snapshot {
	snap := &tailscale.Snapshot{
		State:  state,
		Online: online,
	}
	if len(prefixes) > 0 {
		snap.Network = &control.NetworkMap{
			Self: &control.Node{
				Addresses: prefixes,
			},
		}
	}
	return snap
}

func TestTailscaleLocalAddressesAndDirectSelfGuard(t *testing.T) {
	var (
		snapMu  sync.Mutex
		current = makeTailscaleSnapshot(true, tailscale.StateRunning)
	)
	setSnapshot := func(s *tailscale.Snapshot) {
		snapMu.Lock()
		current = s
		snapMu.Unlock()
	}
	getSnapshot := func() *tailscale.Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return current
	}

	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeTailscale, "ts0", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("ts0"),
		onDemandCtrl: endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
		startup:      endpoint.NewStartupCoordinator("ts0"),
		testSnapshot: getSnapshot,
	}
	var _ adapter.LocalAddressEndpoint = ep

	// Before startup, LocalAddresses is empty and empty PreMatchFlow probe returns PreMatchFlow.
	require.Empty(t, ep.LocalAddresses().Addresses)
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))

	// Production LocalAddresses() explicitly filters out 4via6 Via addresses even when present in candidate IPs.
	ep.started.Store(true)
	v4 := netip.MustParseAddr("100.64.0.2")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::2")
	viaAddr := tailscale.MapVia(1, v4)
	viaPrefix := netip.PrefixFrom(viaAddr, 128)
	require.Equal(t, v4, tailscale.UnmapVia(viaAddr))

	setSnapshot(makeTailscaleSnapshot(true, tailscale.StateRunning, netip.PrefixFrom(v4, 32), viaPrefix))
	snapVia := ep.LocalAddresses()
	require.True(t, snapVia.Contains(v4))
	require.False(t, snapVia.Contains(viaAddr), "4via6 Via address in candidates must be filtered out")

	setSnapshot(makeTailscaleSnapshot(true, tailscale.StateRunning, netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128)))
	snap1 := ep.LocalAddresses()
	require.True(t, snap1.Contains(v4))
	require.True(t, snap1.Contains(v6))
	require.NotZero(t, snap1.Generation)

	// Offline/stopped backend must return empty even while addresses exist in NetworkMap.
	setSnapshot(makeTailscaleSnapshot(false, tailscale.StateStopped, netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128)))
	require.Empty(t, ep.LocalAddresses().Addresses)

	// Running -> Stopped -> Running (same IP) must bump generation.
	onlineV4V6 := makeTailscaleSnapshot(true, tailscale.StateRunning, netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128))
	setSnapshot(onlineV4V6)
	snapAfterStop := ep.LocalAddresses()
	require.True(t, snapAfterStop.Contains(v4))
	require.Greater(t, snapAfterStop.Generation, snap1.Generation)

	ep.syncLocalAddresses(makeTailscaleSnapshot(false, tailscale.StateStopped))
	ep.syncLocalAddresses(onlineV4V6)
	snap2 := ep.LocalAddresses()
	require.True(t, snap2.Contains(v4))
	require.Greater(t, snap2.Generation, snapAfterStop.Generation, "event-driven Stopped -> Running ABA must bump generation")

	// Self address change carrying Via-only addresses followed by restore also bumps generation.
	ep.syncLocalAddresses(makeTailscaleSnapshot(true, tailscale.StateRunning, viaPrefix))
	ep.syncLocalAddresses(onlineV4V6)
	snap3 := ep.LocalAddresses()
	require.True(t, snap3.Contains(v4))
	require.Greater(t, snap3.Generation, snap2.Generation, "Via-only intermediate must bump generation")

	// Concurrent non-empty A -> B snapshot update while LocalAddresses() is reading A must NEVER let stale A overwrite B.
	v4B := netip.MustParseAddr("100.64.0.99")
	snapB := makeTailscaleSnapshot(true, tailscale.StateRunning, netip.PrefixFrom(v4B, 32))
	enteredRead := make(chan struct{})
	releaseRead := make(chan struct{})
	var firstRead atomic.Bool
	ep.testSnapshot = func() *tailscale.Snapshot {
		if firstRead.CompareAndSwap(false, true) {
			close(enteredRead)
			<-releaseRead
			return onlineV4V6
		}
		return getSnapshot()
	}
	resCh := make(chan adapter.EndpointLocalAddresses, 1)
	go func() {
		resCh <- ep.LocalAddresses()
	}()
	<-enteredRead
	setSnapshot(snapB)
	ep.syncLocalAddresses(snapB)
	close(releaseRead)
	gotSnap := <-resCh
	require.False(t, gotSnap.Contains(v4), "stale concurrent read must not publish old address A after update to B")
	require.True(t, gotSnap.Contains(v4B), "retry after version bump must observe fresh address B")
	snapAfterRace := ep.LocalAddresses()
	require.True(t, snapAfterRace.Contains(v4B))
	require.False(t, snapAfterRace.Contains(v4))
	require.Equal(t, gotSnap.Generation, snapAfterRace.Generation, "stale read must not corrupt B's generation")
	ep.testSnapshot = getSnapshot
	setSnapshot(onlineV4V6)
	ep.syncLocalAddresses(onlineV4V6)

	// CheckDirectSelf guard runs before local short-circuit.
	selfCtx := endpoint.ContextWithStartupOwner(t.Context(), ep.startup.Node())
	_, err := ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("100.64.0.2:80"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	_, _, err = ep.ListenPacketWithDestination(selfCtx, M.ParseSocksaddr("100.64.0.2:53"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// Local TCP echo server for direct and derived exit-node local self-access checks.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	// Derived exit-node outbound shares base endpoint local address ownership without calling prepare.
	var prepareCalls atomic.Int32
	boxCtx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	derived := device.NewPeerOutbound(boxCtx, ep, "ts0[exit_node=exit1]", adapter.DNSQueryOptions{}, func(context.Context) (N.Dialer, error) {
		prepareCalls.Add(1)
		return nil, nil
	})
	ownerEP, ok := adapter.ResolveLocalAddressEndpoint(derived)
	require.True(t, ok)
	require.Same(t, ep, ownerEP)
	_, err = derived.DialContext(selfCtx, N.NetworkTCP, M.SocksaddrFrom(v4, tcpPort))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	dConn, err := derived.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(v4, tcpPort))
	require.NoError(t, err)
	require.NoError(t, dConn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = dConn.Write([]byte("ex"))
	require.NoError(t, err)
	dReply := make([]byte, 2)
	_, err = io.ReadFull(dConn, dReply)
	require.NoError(t, err)
	require.Equal(t, "ex", string(dReply))
	require.NoError(t, dConn.Close())
	require.Zero(t, prepareCalls.Load(), "derived exit-node local self-access must not invoke remote prepare")

	// Secondary local hit inside dialIPWithLocal during TCP domain dial short-circuits locally.
	setSnapshot(makeTailscaleSnapshot(true, tailscale.StateRunning)) // outer LocalAwareDialer check misses!
	ep.dnsRouter = &tailscaleTestDNSRouter{addresses: []netip.Addr{v4}}
	ep.testWaitReady = func(_ context.Context, _ M.Socksaddr, requireExitNode bool) error {
		if requireExitNode {
			// Address becomes active between outer LocalAwareDialer check and inner dialIPWithLocal check.
			setSnapshot(makeTailscaleSnapshot(true, tailscale.StateRunning, netip.PrefixFrom(v4, 32)))
		}
		return nil
	}
	ep.startup.MarkReady()
	conn, err := ep.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{Fqdn: "self.ts.net", Port: tcpPort})
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("ts"))
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ts", string(reply))
}
