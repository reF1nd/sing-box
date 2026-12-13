package dialer

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type localDialerTestNetworkManager struct {
	adapter.NetworkManager
	protectCalls        atomic.Int32
	protectErr          error
	autoRedirectCalls   atomic.Int32
	autoDetectCalls     atomic.Int32
	defaultOptionsCalls atomic.Int32
}

func (m *localDialerTestNetworkManager) ProtectFunc() control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		m.protectCalls.Add(1)
		return m.protectErr
	}
}

func (m *localDialerTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		m.autoRedirectCalls.Add(1)
		return nil
	}
}

func (m *localDialerTestNetworkManager) AutoDetectInterfaceFunc(**control.Interface) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		m.autoDetectCalls.Add(1)
		return nil
	}
}

func (m *localDialerTestNetworkManager) AutoDetectInterface() bool {
	return true
}

func (m *localDialerTestNetworkManager) DefaultOptions() adapter.NetworkOptions {
	m.defaultOptionsCalls.Add(1)
	return adapter.NetworkOptions{
		BindInterface: "nonexistent0",
		RoutingMark:   0x1234,
	}
}

type localDialerTestConnectionManager struct {
	adapter.ConnectionManager
	trackConnCalls       atomic.Int32
	trackPacketConnCalls atomic.Int32
	access               sync.Mutex
	closers              []io.Closer
}

func (m *localDialerTestConnectionManager) CloseAll() {
	m.access.Lock()
	closers := m.closers
	m.closers = nil
	m.access.Unlock()
	for _, closer := range closers {
		_ = closer.Close()
	}
}

func (m *localDialerTestConnectionManager) TrackConn(conn net.Conn) net.Conn {
	m.trackConnCalls.Add(1)
	m.access.Lock()
	m.closers = append(m.closers, conn)
	m.access.Unlock()
	return conn
}

func (m *localDialerTestConnectionManager) TrackPacketConn(conn net.PacketConn) net.PacketConn {
	m.trackPacketConnCalls.Add(1)
	m.access.Lock()
	m.closers = append(m.closers, conn)
	m.access.Unlock()
	return conn
}

func TestLocalDialerAppliesControlledHooksOnly(t *testing.T) {
	networkManager := &localDialerTestNetworkManager{}
	connectionManager := &localDialerTestConnectionManager{}
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), networkManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)

	local := NewLocal(ctx)

	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpListener.Close()
	go func() {
		conn, acceptErr := tcpListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	tcpAddr := tcpListener.Addr().(*net.TCPAddr).AddrPort()
	conn, err := local.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFromNetIP(tcpAddr))
	require.NoError(t, err)
	defer conn.Close()

	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	reply := make([]byte, 4)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "ping", string(reply))

	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		buf := make([]byte, 64)
		n, peer, readErr := udpServer.ReadFrom(buf)
		if readErr != nil {
			return
		}
		_, _ = udpServer.WriteTo(buf[:n], peer)
	}()

	udpAddr := udpServer.LocalAddr().(*net.UDPAddr).AddrPort()
	packetConn, err := local.ListenLocalPacket(t.Context(), M.SocksaddrFromNetIP(udpAddr), true)
	require.NoError(t, err)
	defer packetConn.Close()

	localUDP := packetConn.LocalAddr().(*net.UDPAddr).AddrPort()
	require.Equal(t, netip.MustParseAddr("127.0.0.1"), localUDP.Addr().Unmap())

	require.NoError(t, packetConn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = packetConn.WriteTo([]byte("pong"), udpServer.LocalAddr())
	require.NoError(t, err)
	buf := make([]byte, 16)
	n, _, err := packetConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "pong", string(buf[:n]))

	require.Equal(t, int32(2), networkManager.protectCalls.Load(), "ProtectFunc must apply to both TCP dial and UDP listen")
	require.Equal(t, int32(2), networkManager.autoRedirectCalls.Load(), "AutoRedirectOutputMarkFunc must apply to both TCP dial and UDP listen")
	require.Zero(t, networkManager.autoDetectCalls.Load(), "AutoDetectInterfaceFunc must never bind local sockets to WAN")
	require.Zero(t, networkManager.defaultOptionsCalls.Load(), "DefaultOptions bind_interface/routing_mark must not apply")
	require.Equal(t, int32(1), connectionManager.trackConnCalls.Load())
	require.Equal(t, int32(1), connectionManager.trackPacketConnCalls.Load())
}

func TestLocalDialerNilContextAndValidation(t *testing.T) {
	local := NewLocal(nil)

	_, err := local.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 80))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), N.NetworkICMP, M.ParseSocksaddrHostPort("127.0.0.1", 80))
	require.Error(t, err)
	_, err = local.ListenLocalPacket(t.Context(), M.ParseSocksaddrHostPort("example.com", 53), true)
	require.Error(t, err)

	// Port 0 must be rejected for connection-oriented dials, and explicit family
	// suffixes must match the target address family.
	_, err = local.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 0))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), N.NetworkUDP, M.ParseSocksaddrHostPort("127.0.0.1", 0))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), "tcp6", M.ParseSocksaddrHostPort("127.0.0.1", 80))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), "tcp4", M.ParseSocksaddrHostPort("::1", 80))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), "udp6", M.ParseSocksaddrHostPort("127.0.0.1", 53))
	require.Error(t, err)
	_, err = local.DialContext(t.Context(), "udp4", M.ParseSocksaddrHostPort("::1", 53))
	require.Error(t, err)

	// System-mode ListenLocalPacket binds directly to the target local IP, and
	// port 0 hint remains valid for ListenLocalPacket when the address is owned.
	ownedPC, err := local.ListenLocalPacket(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 0), false)
	require.NoError(t, err)
	require.Equal(t, netip.MustParseAddr("127.0.0.1"), ownedPC.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap())
	require.NoError(t, ownedPC.Close())
}

func TestLocalDialerHookErrorsTrackingCloseAndIPv6(t *testing.T) {
	// Failing ProtectFunc propagates error on both DialContext and ListenLocalPacket.
	errProtect := errors.New("protect fd failed")
	failNM := &localDialerTestNetworkManager{protectErr: errProtect}
	failCM := &localDialerTestConnectionManager{}
	failCtx := service.ContextWith[adapter.NetworkManager](t.Context(), failNM)
	failCtx = service.ContextWith[adapter.ConnectionManager](failCtx, failCM)
	failDialer := NewLocal(failCtx)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	tcpAddr := ln.Addr().(*net.TCPAddr).AddrPort()
	_, err = failDialer.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFromNetIP(tcpAddr))
	require.ErrorIs(t, err, errProtect)
	require.Zero(t, failCM.trackConnCalls.Load(), "failed dial must not register connection tracking")

	_, err = failDialer.ListenLocalPacket(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 53), true)
	require.ErrorIs(t, err, errProtect)
	require.Zero(t, failCM.trackPacketConnCalls.Load(), "failed listen must not register packet conn tracking")

	// ConnectionManager.CloseAll closes tracked local TCP & UDP sockets cleanly.
	nm := &localDialerTestNetworkManager{}
	cm := &localDialerTestConnectionManager{}
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), nm)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, cm)
	local := NewLocal(ctx)

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	trackedTCP, err := local.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFromNetIP(tcpAddr))
	require.NoError(t, err)
	trackedUDP, err := local.ListenLocalPacket(t.Context(), M.ParseSocksaddrHostPort("127.0.0.1", 53), true)
	require.NoError(t, err)
	require.Equal(t, int32(1), cm.trackConnCalls.Load())
	require.Equal(t, int32(1), cm.trackPacketConnCalls.Load())
	cm.CloseAll()
	_, err = trackedTCP.Write([]byte("after-close"))
	require.Error(t, err)
	_, err = trackedUDP.WriteTo([]byte("after-close"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:53")))
	require.Error(t, err)

	// IPv6 loopback dial & listen if host supports ::1.
	ln6, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return
	}
	defer ln6.Close()
	go func() {
		conn, acceptErr := ln6.Accept()
		if acceptErr == nil {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}
	}()
	tcp6Addr := ln6.Addr().(*net.TCPAddr).AddrPort()
	conn6, err := local.DialContext(t.Context(), N.NetworkTCP, M.SocksaddrFromNetIP(tcp6Addr))
	require.NoError(t, err)
	defer conn6.Close()
	require.NoError(t, conn6.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn6.Write([]byte("v6"))
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn6, reply)
	require.NoError(t, err)
	require.Equal(t, "v6", string(reply))

	pc6, err := local.ListenLocalPacket(t.Context(), M.ParseSocksaddrHostPort("::1", 53), true)
	require.NoError(t, err)
	require.Equal(t, netip.IPv6Loopback(), pc6.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap())
	require.NoError(t, pc6.Close())
}
