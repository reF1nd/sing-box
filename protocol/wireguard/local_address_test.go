package wireguard

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestWireGuardLocalAddressSelfAccessWithoutWakeup(t *testing.T) {
	ctx := t.Context()
	addrs := []netip.Prefix{
		netip.MustParsePrefix("10.10.0.2/24"),
		netip.MustParsePrefix("fd00:10::2/64"),
	}
	var resumes atomic.Int32
	ep := &Endpoint{
		Adapter:              endpoint.NewAdapter(C.TypeWireGuard, "wg0", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:                  ctx,
		logger:               log.NewNOPFactory().NewLogger("wg0"),
		localAddresses:       addrs,
		localAddressSnapshot: endpoint.BuildLocalAddresses(addrs, false),
		onDemand:             true,
		startup:              endpoint.NewStartupCoordinator("wg0"),
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool { return true },
		Resume:  func() { resumes.Add(1) },
	})
	defer ep.onDemandCtrl.Close()

	// Not started -> empty.
	require.Empty(t, ep.LocalAddresses().Addresses)

	ep.started.Store(true)
	require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.10.0.2")))
	require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("fd00:10::2")))
	require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("10.10.0.1")))

	// CheckDirectSelf still wins over local short-circuit.
	selfCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
	_, err := ep.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("10.10.0.2:80"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// TCP echo over loopback without waking on-demand or touching nil wireguard transport.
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

	conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("10.10.0.2"), tcpPort))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("wg"))
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "wg", string(reply))
	require.Zero(t, resumes.Load())

	// UDP echo over loopback.
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		buf := make([]byte, 64)
		n, peer, readErr := udpServer.ReadFrom(buf)
		if readErr == nil {
			_, _ = udpServer.WriteTo(buf[:n], peer)
		}
	}()
	udpPort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
	pc, destAddr, err := ep.ListenPacketWithDestination(ctx, M.SocksaddrFrom(netip.MustParseAddr("10.10.0.2"), udpPort))
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, pc.SetDeadline(time.Now().Add(2*time.Second)))
	require.Equal(t, netip.MustParseAddr("10.10.0.2"), destAddr)
	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("10.10.0.2"), udpPort))
	_, err = pc.WriteTo([]byte("wgudp"), target)
	require.NoError(t, err)
	buf := make([]byte, 16)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "wgudp", string(buf[:n]))
	require.Equal(t, target.AddrPort(), M.SocksaddrFromNet(from).AddrPort())
	require.Zero(t, resumes.Load())
	var _ adapter.LocalAddressEndpoint = ep
}
