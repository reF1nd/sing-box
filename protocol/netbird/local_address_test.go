//go:build with_netbird

package netbird

import (
	"context"
	"errors"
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
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-netbird/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type stubNetBirdLocalDevice struct {
	device.Device
	updateErr     atomic.Pointer[error]
	dialCalls     atomic.Int32
	listenCalls   atomic.Int32
	lastDialDest  atomic.Pointer[M.Socksaddr]
	lastWriteDest atomic.Pointer[M.Socksaddr]
}

func (d *stubNetBirdLocalDevice) UpdateConfiguration(device.Configuration) error {
	if p := d.updateErr.Load(); p != nil {
		return *p
	}
	return nil
}

func (d *stubNetBirdLocalDevice) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	d.dialCalls.Add(1)
	destCopy := destination
	d.lastDialDest.Store(&destCopy)
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.Copy(c2, c2)
	}()
	return c1, nil
}

func (d *stubNetBirdLocalDevice) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.listenCalls.Add(1)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &recordingPacketConn{PacketConn: pc, onWrite: func(addr net.Addr) {
		s := M.SocksaddrFromNet(addr)
		d.lastWriteDest.Store(&s)
	}}, nil
}

type recordingPacketConn struct {
	net.PacketConn
	onWrite func(net.Addr)
}

func (c *recordingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.onWrite != nil {
		c.onWrite(addr)
	}
	return len(p), nil
}

func makeNetBirdLocalSnapshot(online bool, suspended bool, addresses ...netip.Prefix) *netbird.Snapshot {
	snap := &netbird.Snapshot{
		Online:    online,
		Suspended: suspended,
	}
	if len(addresses) > 0 {
		self := &control.SelfPeer{}
		for _, prefix := range addresses {
			if prefix.Addr().Is4() {
				self.Address = prefix
			} else {
				self.AddressV6 = prefix
			}
		}
		snap.Network = &control.NetworkMap{Self: self}
	}
	return snap
}

func TestNetBirdLocalAddressesDNSForwarderExceptionAndExitOwnership(t *testing.T) {
	var (
		snapMu      sync.Mutex
		v4          = netip.MustParseAddr("100.64.10.2")
		v6          = netip.MustParseAddr("fd00:ab::2")
		v4Prefix    = netip.PrefixFrom(v4, 32)
		v6Prefix    = netip.PrefixFrom(v6, 128)
		currentSnap = makeNetBirdLocalSnapshot(true, false, v4Prefix, v6Prefix)
	)
	setSnapshot := func(s *netbird.Snapshot) {
		snapMu.Lock()
		currentSnap = s
		snapMu.Unlock()
	}
	getSnapshot := func() *netbird.Snapshot {
		snapMu.Lock()
		defer snapMu.Unlock()
		return currentSnap
	}

	dev := &stubNetBirdLocalDevice{}
	forwarderPort := uint16(5353)
	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeNetBird, "nb0", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().NewLogger("nb0"),
		device:       dev,
		onDemandCtrl: endpoint.NewOnDemandController(endpoint.OnDemandOptions{}),
		startup:      endpoint.NewStartupCoordinator("nb0"),
		readyUpdated: make(chan struct{}),
		testSnapshot: getSnapshot,
		testIsDNSForwarder: func(dst netip.AddrPort) bool {
			return dst.Addr().Unmap() == v4 && dst.Port() == forwarderPort
		},
		testPrepareDial: func(context.Context) error { return nil },
	}
	var _ adapter.LocalAddressEndpoint = ep
	var _ adapter.LocalAddressTargetFilter = ep

	// 1. Before started / before configure -> empty.
	require.Empty(t, ep.LocalAddresses().Addresses)
	ep.started.Store(true)
	require.Empty(t, ep.LocalAddresses().Addresses, "addresses must not be exposed before device.UpdateConfiguration applies them")

	// Failed configure does not expose addresses.
	cfgErr := errors.New("update failed")
	dev.updateErr.Store(&cfgErr)
	require.Error(t, ep.configure(netbird.InterfaceConfig{Addresses: []netip.Prefix{v4Prefix}}))
	require.Empty(t, ep.LocalAddresses().Addresses)
	dev.updateErr.Store(nil)

	// Successful configure while Online && !Suspended publishes applied addresses.
	require.NoError(t, ep.configure(netbird.InterfaceConfig{Addresses: []netip.Prefix{v4Prefix, v6Prefix}}))
	snap1 := ep.LocalAddresses()
	require.True(t, snap1.Contains(v4))
	require.True(t, snap1.Contains(v6))
	require.NotZero(t, snap1.Generation)

	// Offline / suspended revokes ownership and ABA restoration bumps generation.
	setSnapshot(makeNetBirdLocalSnapshot(false, false, v4Prefix, v6Prefix))
	require.Empty(t, ep.LocalAddresses().Addresses)
	setSnapshot(makeNetBirdLocalSnapshot(true, false, v4Prefix, v6Prefix))
	snap2 := ep.LocalAddresses()
	require.True(t, snap2.Contains(v4))
	require.Greater(t, snap2.Generation, snap1.Generation, "Offline -> Online ABA must bump generation")

	ep.suspendPhysical()
	setSnapshot(makeNetBirdLocalSnapshot(false, true, v4Prefix, v6Prefix))
	require.Empty(t, ep.LocalAddresses().Addresses)
	setSnapshot(makeNetBirdLocalSnapshot(true, false, v4Prefix, v6Prefix))
	snap3 := ep.LocalAddresses()
	require.True(t, snap3.Contains(v4))
	require.Greater(t, snap3.Generation, snap2.Generation, "Suspend -> Resume ABA must bump generation")

	// 2. CheckDirectSelf runs before local short-circuit.
	selfCtx := endpoint.ContextWithStartupOwner(t.Context(), ep.startup.Node())
	_, err := ep.DialContext(selfCtx, N.NetworkTCP, M.SocksaddrFrom(v4, 8080))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	_, _, err = ep.ListenPacketWithDestination(selfCtx, M.SocksaddrFrom(v4, 8080))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// 3. Host loopback TCP echo server for self-access verification.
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

	// Regular port on local IP short-circuits to host loopback without calling remote device.
	conn, err := ep.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(v4, tcpPort))
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("nb"))
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "nb", string(reply))
	require.NoError(t, conn.Close())
	require.Zero(t, dev.dialCalls.Load(), "regular local port must short-circuit to loopback")

	// Port-level DNS forwarder exception: TCP to v4:forwarderPort must NOT be hijacked to host loopback.
	require.False(t, adapter.AllowsLocalSelfAccess(ep, N.NetworkTCP, netip.AddrPortFrom(v4, forwarderPort)))
	require.False(t, adapter.AllowsLocalSelfAccess(ep, N.NetworkUDP, netip.AddrPortFrom(v4, forwarderPort)))
	require.True(t, adapter.AllowsLocalSelfAccess(ep, N.NetworkICMP, netip.AddrPortFrom(v4, 0)))
	require.True(t, adapter.AllowsLocalSelfAccess(ep, N.NetworkTCP, netip.AddrPortFrom(v4, tcpPort)))

	fwdConn, err := ep.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(v4, forwarderPort))
	require.NoError(t, err)
	require.NoError(t, fwdConn.Close())
	require.Equal(t, int32(1), dev.dialCalls.Load(), "DNS forwarder port must stay on NetBird device stack")
	require.Equal(t, M.SocksaddrFrom(v4, forwarderPort), *dev.lastDialDest.Load())

	// WrapRemotePacketConn filters regular local port (8080) but allows DNS forwarder port.
	rawPC, err := ep.ListenPacket(t.Context(), M.SocksaddrFrom(netip.MustParseAddr("100.64.10.99"), 53))
	require.NoError(t, err)
	defer rawPC.Close()
	_, err = rawPC.WriteTo([]byte("drop-me"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(v4, 8080)))
	require.NoError(t, err)
	require.Nil(t, dev.lastWriteDest.Load(), "remote PacketConn must drop packets targeting regular local port")
	_, err = rawPC.WriteTo([]byte("allow-dns"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(v4, forwarderPort)))
	require.NoError(t, err)
	require.NotNil(t, dev.lastWriteDest.Load(), "remote PacketConn must allow packets targeting NetBird DNS forwarder port")
	require.Equal(t, M.SocksaddrFrom(v4, forwarderPort), *dev.lastWriteDest.Load())

	// 4. Derived exit-node outbound shares base endpoint ownership and respects DNS forwarder exception.
	var prepareCalls atomic.Int32
	boxCtx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	derived := device.NewPeerOutbound(boxCtx, ep, "nb0[exit_node=exit1]", adapter.DNSQueryOptions{}, func(context.Context) (N.Dialer, error) {
		prepareCalls.Add(1)
		return dev, nil
	})
	ownerEP, ok := adapter.ResolveLocalAddressEndpoint(derived)
	require.True(t, ok)
	require.Same(t, ep, ownerEP)
	_, err = derived.DialContext(selfCtx, N.NetworkTCP, M.SocksaddrFrom(v4, tcpPort))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// Regular port via exit-node outbound short-circuits locally without prepare.
	dConn, err := derived.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(v4, tcpPort))
	require.NoError(t, err)
	require.NoError(t, dConn.Close())
	require.Zero(t, prepareCalls.Load(), "derived exit-node local self-access must not invoke remote prepare")

	// DNS forwarder port via exit-node outbound is NOT hijacked locally; invokes prepare + remote dial.
	dFwdConn, err := derived.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFrom(v4, forwarderPort))
	require.NoError(t, err)
	require.NoError(t, dFwdConn.Close())
	require.Equal(t, int32(1), prepareCalls.Load(), "derived exit-node DNS forwarder traffic must not short-circuit locally")
}
