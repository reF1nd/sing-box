package masque

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func startLocalTCPEcho(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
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
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func startLocalUDPEcho(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 128)
		for {
			n, peer, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], peer)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestMASQUEClientPrestartLocalSelfAccessWithoutWakeup(t *testing.T) {
	ctx := t.Context()
	staticAddrs := []netip.Prefix{
		netip.MustParsePrefix("172.16.3.2/24"),
		netip.MustParsePrefix("fd45:daa::2/64"),
	}
	var resumes atomic.Int32
	stubDev := &stubMASQUEDevice{}
	ep := &ClientEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeMASQUEClient, "masque-client", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			logger:  log.NewNOPFactory().NewLogger("masque"),
		},
		ctx:                  ctx,
		device:               stubDev,
		prestartDevice:       true,
		staticLocalAddresses: endpoint.BuildLocalAddresses(staticAddrs, false),
		onDemand:             true,
		startup:              endpoint.NewStartupCoordinator("masque-client"),
	}
	ep.state.Store(&clientState{})
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool { return true },
		Resume:  func() { resumes.Add(1) },
	})
	defer ep.onDemandCtrl.Close()

	// Before prestart device is started, LocalAddresses is empty.
	require.Empty(t, ep.LocalAddresses().Addresses)

	// Once prestart device starts, static addresses are immediately active for self-access
	// even before first UpdateConfiguration or while suspended.
	ep.deviceStartedAtomic.Store(true)
	require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("172.16.3.2")))
	require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("fd45:daa::2")))
	require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("172.16.3.1")))

	// Circular direct-self check runs BEFORE local short-circuit.
	selfUnderlayCtx := endpoint.ContextWithStartupOwner(ctx, ep.startup.Node())
	_, err := ep.DialContext(selfUnderlayCtx, N.NetworkTCP, M.ParseSocksaddr("172.16.3.2:80"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// Real endpoint PreMatchFlow(TCP, netip.Addr{}) probe must remain PreMatchFlow.
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))

	// TCP self-access reaches loopback without waking on-demand or touching device.
	tcpPort := startLocalTCPEcho(t)
	conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), tcpPort))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("masque"))
	require.NoError(t, err)
	reply := make([]byte, 6)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "masque", string(reply))
	require.Zero(t, stubDev.dials.Load())
	require.Zero(t, resumes.Load())

	// UDP self-access translates logical IP <-> 127.0.0.1 and preserves logical destinationAddress.
	udpPort := startLocalUDPEcho(t)
	pc, destAddr, err := ep.ListenPacketWithDestination(ctx, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	require.NoError(t, err)
	defer pc.Close()
	require.NoError(t, pc.SetDeadline(time.Now().Add(2*time.Second)))
	require.Equal(t, netip.MustParseAddr("172.16.3.2"), destAddr)
	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	_, err = pc.WriteTo([]byte("udp"), target)
	require.NoError(t, err)
	buf := make([]byte, 16)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "udp", string(buf[:n]))
	require.Equal(t, target.AddrPort(), M.SocksaddrFromNet(from).AddrPort())
	require.Zero(t, resumes.Load())

	// Production registerCloseHooks must clear LocalAddresses and interrupt
	// attached flows BEFORE tunnelDevice.Close runs.
	ep.flowGroup = interrupt.NewGroup()
	var flowClosed atomic.Int32
	ep.AttachFlow(closeFuncCloser(func() error {
		flowClosed.Add(1)
		return nil
	}))
	var localEmptyDuringDeviceClose bool
	var flowClosedDuringDeviceClose bool
	scope := adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("masque"))
	ep.registerCloseHooks(scope, func() error {
		localEmptyDuringDeviceClose = len(ep.LocalAddresses().Addresses) == 0
		flowClosedDuringDeviceClose = flowClosed.Load() == 1
		return nil
	})
	require.NoError(t, scope.Close())
	require.True(t, localEmptyDuringDeviceClose, "LocalAddresses must be cleared before device close runs")
	require.True(t, flowClosedDuringDeviceClose, "attached flows must be interrupted before device close runs")
	require.Empty(t, ep.LocalAddresses().Addresses)
}

type closeFuncCloser func() error

func (f closeFuncCloser) Close() error { return f() }

func TestMASQUEClientDynamicLocalAddressesTracksActiveClientSession(t *testing.T) {
	ctx := t.Context()
	mClient, err := masque.NewClient(masque.ClientOptions{
		Context: ctx,
		Logger:  log.NewNOPFactory().Logger(),
		Mode:    masque.ModeDefault,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mClient.Close() })
	stubDev := &stubMASQUEDevice{}
	ep := &ClientEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeMASQUEClient, "masque-dyn", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			logger:  log.NewNOPFactory().NewLogger("masque"),
		},
		ctx:    ctx,
		device: stubDev,
		client: mClient,
	}
	// Even if clientState has leftover localAddresses after withdrawal,
	// non-prestart dynamic client must report empty when transport ActiveAddresses is nil.
	ep.state.Store(&clientState{
		configured:           true,
		localAddresses:       []netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")},
		localAddressSnapshot: endpoint.BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	})
	require.Empty(t, ep.LocalAddresses().Addresses)

	// Once client is started and has no active addresses (e.g. after full withdrawal),
	// dynamic PortAddresses() must return empty AND remote ICMP PreMatchFlow must
	// drop (instead of letting TUN forge a fake local Echo Reply), while empty
	// TCP probe stays PreMatchFlow.
	mClient.Suspend()
	mClient.Start()
	v4, v6 := ep.PortAddresses()
	require.False(t, v4.IsValid())
	require.False(t, v6.IsValid())
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, netip.MustParseAddr("8.8.8.8")))
}

func TestMASQUEServerLocalAddressesExcludesPoolAndShortCircuits(t *testing.T) {
	ctx := t.Context()
	stubDev := &stubMASQUEDevice{}
	serverAddrs := []netip.Prefix{netip.MustParsePrefix("172.16.3.1/24")}
	ep := &ServerEndpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapter(C.TypeMASQUEServer, "masque-srv", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
			logger:  log.NewNOPFactory().NewLogger("masque-srv"),
		},
		ctx:                  ctx,
		device:               stubDev,
		localAddresses:       serverAddrs,
		localAddressSnapshot: endpoint.BuildLocalAddresses(serverAddrs, false),
	}
	// Not started -> empty.
	require.Empty(t, ep.LocalAddresses().Addresses)

	ep.started.Store(true)
	require.True(t, ep.LocalAddresses().Contains(netip.MustParseAddr("172.16.3.1")))
	require.False(t, ep.LocalAddresses().Contains(netip.MustParseAddr("172.16.3.2")), "client pool IP must not match server local address")

	tcpPort := startLocalTCPEcho(t)
	conn, err := ep.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.1"), tcpPort))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("srv"))
	require.NoError(t, err)
	reply := make([]byte, 3)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "srv", string(reply))
	require.Zero(t, stubDev.dials.Load())
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
	var _ adapter.LocalAddressEndpoint = ep
}

var _ = option.MASQUEClientEndpointOptions{}
