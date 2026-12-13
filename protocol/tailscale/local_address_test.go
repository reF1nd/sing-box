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
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tailcfg"

	"github.com/stretchr/testify/require"
)

type tailscaleTestDNSRouter struct {
	adapter.DNSRouter
	addresses []netip.Addr
}

func (r *tailscaleTestDNSRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses, nil
}

type tailscaleRecordingRouter struct {
	adapter.Router
	lastMetadata       adapter.InboundContext
	lastPacketMetadata adapter.InboundContext
	lastPacketConn     N.PacketConn
}

func (r *tailscaleRecordingRouter) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.lastMetadata = metadata
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func (r *tailscaleRecordingRouter) RoutePacketConnectionEx(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.lastPacketMetadata = metadata
	r.lastPacketConn = conn
}

type stubTailscalePacketConn struct {
	readAddr  M.Socksaddr
	readData  []byte
	wroteAddr M.Socksaddr
	wroteData []byte
}

func (c *stubTailscalePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	_, _ = buffer.Write(c.readData)
	return c.readAddr, nil
}

func (c *stubTailscalePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.wroteAddr = destination
	c.wroteData = append([]byte(nil), buffer.Bytes()...)
	buffer.Release()
	return nil
}

func (c *stubTailscalePacketConn) Close() error                     { return nil }
func (c *stubTailscalePacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *stubTailscalePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *stubTailscalePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubTailscalePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestTailscaleLocalAddressesAndDirectSelfGuard(t *testing.T) {
	var (
		ipMu  sync.Mutex
		addr4 netip.Addr
		addr6 netip.Addr
		state = ipn.Running
	)
	setIPs := func(v4, v6 netip.Addr) {
		ipMu.Lock()
		addr4 = v4
		addr6 = v6
		ipMu.Unlock()
	}
	getIPs := func() (netip.Addr, netip.Addr) {
		ipMu.Lock()
		defer ipMu.Unlock()
		return addr4, addr6
	}
	setState := func(next ipn.State) {
		ipMu.Lock()
		state = next
		ipMu.Unlock()
	}
	getState := func() ipn.State {
		ipMu.Lock()
		defer ipMu.Unlock()
		return state
	}

	recRouter := &tailscaleRecordingRouter{}
	ep := &Endpoint{
		Adapter:          endpoint.NewAdapter(C.TypeTailscale, "ts0", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:              t.Context(),
		router:           recRouter,
		logger:           log.NewNOPFactory().NewLogger("ts0"),
		onDemandCtrl:     endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
		startup:          endpoint.NewStartupCoordinator("ts0"),
		testLocalIPs:     getIPs,
		testBackendState: getState,
	}
	var _ adapter.LocalAddressEndpoint = ep

	// Before startup, LocalAddresses is empty and empty PreMatchFlow probe returns PreMatchFlow.
	require.Empty(t, ep.LocalAddresses().Addresses)
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))

	// Production LocalAddresses() explicitly filters out 4via6 Via addresses even when present in candidate IPs.
	ep.started.Store(true)
	v4 := netip.MustParseAddr("100.64.0.2")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::2")
	viaPrefix, err := tsaddr.MapVia(1, netip.MustParsePrefix("100.64.0.2/32"))
	require.NoError(t, err)
	setIPs(v4, viaPrefix.Addr())
	snapVia := ep.LocalAddresses()
	require.True(t, snapVia.Contains(v4))
	require.False(t, snapVia.Contains(viaPrefix.Addr()), "4via6 Via address in candidates must be filtered out")

	setIPs(v4, v6)
	snap1 := ep.LocalAddresses()
	require.True(t, snap1.Contains(v4))
	require.True(t, snap1.Contains(v6))
	require.NotZero(t, snap1.Generation)

	// Stopped backend must return empty even while cached IPs still exist.
	setState(ipn.Stopped)
	require.Empty(t, ep.LocalAddresses().Addresses)

	// Notification-driven Running -> Stopped -> Running (same IP, no intermediate read) must bump generation.
	setState(ipn.Running)
	snapAfterStop := ep.LocalAddresses()
	require.True(t, snapAfterStop.Contains(v4))
	require.Greater(t, snapAfterStop.Generation, snap1.Generation)

	ep.handleBackendStateNotify(ipn.Stopped)
	ep.handleBackendStateNotify(ipn.Running)
	snap2 := ep.LocalAddresses()
	require.True(t, snap2.Contains(v4))
	require.Greater(t, snap2.Generation, snapAfterStop.Generation, "event-driven Stopped -> Running ABA must bump generation")

	// SelfChange notification carrying empty / Via-only addresses followed by restore also bumps generation.
	ep.handleSelfChangeNotify(&tailcfg.Node{Addresses: []netip.Prefix{viaPrefix}})
	ep.handleSelfChangeNotify(&tailcfg.Node{Addresses: []netip.Prefix{netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128)}})
	snap3 := ep.LocalAddresses()
	require.True(t, snap3.Contains(v4))
	require.Greater(t, snap3.Generation, snap2.Generation, "SelfChange ABA with Via-only intermediate must bump generation")

	// Concurrent non-empty A -> B SelfChange while LocalAddresses() is reading A must NEVER let stale A overwrite B.
	v4B := netip.MustParseAddr("100.64.0.99")
	enteredRead := make(chan struct{})
	releaseRead := make(chan struct{})
	var firstRead atomic.Bool
	ep.testLocalIPs = func() (netip.Addr, netip.Addr) {
		if firstRead.CompareAndSwap(false, true) {
			close(enteredRead)
			<-releaseRead
			return v4, v6
		}
		return getIPs()
	}
	resCh := make(chan adapter.EndpointLocalAddresses, 1)
	go func() {
		resCh <- ep.LocalAddresses()
	}()
	<-enteredRead
	setIPs(v4B, netip.Addr{})
	ep.handleSelfChangeNotify(&tailcfg.Node{Addresses: []netip.Prefix{netip.PrefixFrom(v4B, 32)}})
	close(releaseRead)
	gotSnap := <-resCh
	require.False(t, gotSnap.Contains(v4), "stale concurrent read must not publish old address A after SelfChange(B)")
	require.True(t, gotSnap.Contains(v4B), "retry after version bump must observe fresh address B")
	snapAfterRace := ep.LocalAddresses()
	require.True(t, snapAfterRace.Contains(v4B))
	require.False(t, snapAfterRace.Contains(v4))
	require.Equal(t, gotSnap.Generation, snapAfterRace.Generation, "stale read must not corrupt B's generation")
	ep.testLocalIPs = getIPs
	setIPs(v4, v6)
	ep.handleSelfChangeNotify(&tailcfg.Node{Addresses: []netip.Prefix{netip.PrefixFrom(v4, 32), netip.PrefixFrom(v6, 128)}})

	// CheckDirectSelf guard runs before local short-circuit.
	selfCtx := endpoint.ContextWithStartupOwner(t.Context(), ep.startup.Node())
	_, err = ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("100.64.0.2:80"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	_, _, err = ep.ListenPacketWithDestination(selfCtx, M.ParseSocksaddr("100.64.0.2:53"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// NewConnectionEx preserves OriginDestination on self-IP loopback rewrite and leaves 4via6 untouched.
	scope := adapter.NewScope(t.Context(), log.NewNOPFactory().NewLogger("ts0"))
	t.Cleanup(func() { _ = scope.Close() })
	ep.startup.Initialize(scope, ep.logger, true, nil)
	require.NoError(t, ep.startup.EnsureStarted(t.Context(), nil, func(*adapter.Scope) error { return nil }))
	ep.startup.EnableInbound()
	c1, c2 := net.Pipe()
	defer c2.Close()
	ep.NewConnectionEx(t.Context(), c1, M.ParseSocksaddr("100.64.0.9:50000"), M.SocksaddrFrom(v4, 8080), nil)
	require.Equal(t, M.SocksaddrFrom(v4, 8080), recRouter.lastMetadata.OriginDestination)
	require.Equal(t, M.ParseSocksaddr("127.0.0.1:8080"), recRouter.lastMetadata.Destination)

	c3, c4 := net.Pipe()
	defer c4.Close()
	ep.NewConnectionEx(t.Context(), c3, M.ParseSocksaddr("100.64.0.9:50001"), M.SocksaddrFrom(viaPrefix.Addr(), 8080), nil)
	require.False(t, recRouter.lastMetadata.OriginDestination.IsValid())
	require.Equal(t, M.SocksaddrFrom(v4, 8080), recRouter.lastMetadata.Destination)

	// NewPacketConnectionEx rewrites self-IP to loopback and NATs reply source back to self-IP.
	rawPC := &stubTailscalePacketConn{
		readAddr: M.SocksaddrFrom(v4, 5353),
		readData: []byte("hello"),
	}
	ep.NewPacketConnectionEx(t.Context(), rawPC, M.ParseSocksaddr("100.64.0.9:50002"), M.SocksaddrFrom(v4, 5353), nil)
	require.Equal(t, M.SocksaddrFrom(v4, 5353), recRouter.lastPacketMetadata.OriginDestination)
	require.Equal(t, M.ParseSocksaddr("127.0.0.1:5353"), recRouter.lastPacketMetadata.Destination)
	require.NotNil(t, recRouter.lastPacketConn)
	rb := buf.NewSize(32)
	defer rb.Release()
	readDest, err := recRouter.lastPacketConn.ReadPacket(rb)
	require.NoError(t, err)
	require.Equal(t, M.ParseSocksaddr("127.0.0.1:5353"), readDest)
	wb := buf.NewSize(32)
	_, _ = wb.WriteString("reply")
	require.NoError(t, recRouter.lastPacketConn.WritePacket(wb, M.ParseSocksaddr("127.0.0.1:5353")))
	require.Equal(t, M.SocksaddrFrom(v4, 5353), rawPC.wroteAddr)

	// Secondary local hit inside dialAddressWithLocal during TCP domain dial short-circuits locally.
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

	setIPs(netip.Addr{}, netip.Addr{}) // outer LocalAwareDialer check misses!
	ep.dnsRouter = &tailscaleTestDNSRouter{addresses: []netip.Addr{v4}}
	ep.testWaitReady = func(_ context.Context, _ M.Socksaddr, requireExitNode bool) error {
		if requireExitNode {
			// Address becomes active between outer LocalAwareDialer check and inner dialAddressWithLocal check.
			setIPs(v4, netip.Addr{})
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
