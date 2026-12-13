package endpoint

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type stubLocalEndpoint struct {
	Adapter
	access         sync.RWMutex
	localAddresses adapter.EndpointLocalAddresses
}

func (e *stubLocalEndpoint) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (e *stubLocalEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unexpected remote dial")
}
func (e *stubLocalEndpoint) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected remote listen")
}
func (e *stubLocalEndpoint) LocalAddresses() adapter.EndpointLocalAddresses {
	e.access.RLock()
	defer e.access.RUnlock()
	return e.localAddresses
}
func (e *stubLocalEndpoint) setLocalAddresses(addrs adapter.EndpointLocalAddresses) {
	e.access.Lock()
	e.localAddresses = addrs
	e.access.Unlock()
}

type recordingRemoteDialer struct {
	dialDestinations   []M.Socksaddr
	listenDestinations []M.Socksaddr
	dialErr            error
	listenErr          error
}

func (d *recordingRemoteDialer) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	d.dialDestinations = append(d.dialDestinations, destination)
	if d.dialErr != nil {
		return nil, d.dialErr
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (d *recordingRemoteDialer) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.listenDestinations = append(d.listenDestinations, destination)
	if d.listenErr != nil {
		return nil, d.listenErr
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func TestBuildLocalAddressesFilteringAndExactMatch(t *testing.T) {
	snapshot := BuildLocalAddresses([]netip.Prefix{
		netip.MustParsePrefix("172.16.3.2/24"),
		netip.MustParsePrefix("172.16.3.2/32"), // duplicate
		netip.MustParsePrefix("fd45:daa::2/64"),
		netip.MustParsePrefix("169.254.10.2/30"), // valid P2P IPv4 link-local
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("127.0.0.1/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("224.0.0.1/32"),
		netip.MustParsePrefix("ff02::1/128"),
		netip.MustParsePrefix("fe80::1/64"),
		netip.PrefixFrom(netip.MustParseAddr("::ffff:172.16.3.2"), 128), // mapped duplicate
		netip.Prefix{},
	}, false)

	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("172.16.3.2"),
		netip.MustParseAddr("fd45:daa::2"),
		netip.MustParseAddr("169.254.10.2"),
	}, snapshot.Addresses)

	require.True(t, snapshot.Contains(netip.MustParseAddr("172.16.3.2")))
	require.True(t, snapshot.Contains(netip.MustParseAddr("::ffff:172.16.3.2")))
	require.True(t, snapshot.Contains(netip.MustParseAddr("fd45:daa::2")))
	require.True(t, snapshot.Contains(netip.MustParseAddr("169.254.10.2")))

	// Exact IP match only: peer addresses in the same /24 or /64 must not match.
	require.False(t, snapshot.Contains(netip.MustParseAddr("172.16.3.1")))
	require.False(t, snapshot.Contains(netip.MustParseAddr("172.16.3.3")))
	require.False(t, snapshot.Contains(netip.MustParseAddr("fd45:daa::1")))
	require.False(t, snapshot.Contains(netip.MustParseAddr("fe80::1%en0")))
	require.False(t, snapshot.Contains(netip.Addr{}))
}

func TestTryLocalDialTCPAndUDPConnectAndAntiLoop(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter:        NewAdapter("masque", "masque-in", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	}

	// Start local loopback TCP and UDP echo listeners.
	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpListener.Close()
	go func() {
		for {
			c, acceptErr := tcpListener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpPort := uint16(tcpListener.Addr().(*net.TCPAddr).Port)

	// Non-self address is not handled.
	conn, handled, err := TryLocalDial(t.Context(), t.Context(), ep, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.1"), tcpPort))
	require.False(t, handled)
	require.NoError(t, err)
	require.Nil(t, conn)

	// Self address from another inbound succeeds over loopback.
	tunCtx := adapter.WithContext(t.Context(), &adapter.InboundContext{Inbound: "tun-in"})
	conn, handled, err = TryLocalDial(tunCtx, t.Context(), ep, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), tcpPort))
	require.True(t, handled)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buf))

	// Same-inbound loop is rejected as a local service error.
	selfLoopCtx := adapter.WithContext(t.Context(), &adapter.InboundContext{Inbound: "masque-in"})
	conn, handled, err = TryLocalDial(selfLoopCtx, t.Context(), ep, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), tcpPort))
	require.True(t, handled)
	require.Nil(t, conn)
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	// Connected UDP hides loopback RemoteAddr behind logical endpoint IP and blocks splice.
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		packet := make([]byte, 64)
		n, peer, readErr := udpServer.ReadFrom(packet)
		if readErr != nil {
			return
		}
		_, _ = udpServer.WriteTo(packet[:n], peer)
	}()
	udpPort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)
	udpConn, handled, err := TryLocalDial(tunCtx, t.Context(), ep, N.NetworkUDP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	require.True(t, handled)
	require.NoError(t, err)
	defer udpConn.Close()
	require.Equal(t, "172.16.3.2", M.AddrFromNet(udpConn.RemoteAddr()).String())
	_, isSplice := udpConn.(tun.SpliceSocket)
	require.False(t, isSplice)
	_, isSyscall := udpConn.(syscall.Conn)
	require.False(t, isSyscall)
	require.NoError(t, udpConn.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = udpConn.Write([]byte("udpecho"))
	require.NoError(t, err)
	udpBuf := make([]byte, 16)
	n, err := udpConn.Read(udpBuf)
	require.NoError(t, err)
	require.Equal(t, "udpecho", string(udpBuf[:n]))

	// Closed local port returns handled=true and a LocalServiceError (no tunnel fallback).
	closedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := uint16(closedListener.Addr().(*net.TCPAddr).Port)
	require.NoError(t, closedListener.Close())
	conn, handled, err = TryLocalDial(tunCtx, t.Context(), ep, N.NetworkTCP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), closedPort))
	require.True(t, handled)
	require.Nil(t, conn)
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
}

func TestTryLocalListenPacketNATGuardAndNoSplice(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter:        NewAdapter("masque", "masque-in", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	}

	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	go func() {
		packet := make([]byte, 64)
		for {
			n, peer, readErr := udpServer.ReadFrom(packet)
			if readErr != nil {
				return
			}
			_, _ = udpServer.WriteTo(packet[:n], peer)
		}
	}()
	udpPort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)

	packetConn, destAddr, handled, err := TryLocalListenPacket(t.Context(), t.Context(), ep, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	require.True(t, handled)
	require.NoError(t, err)
	defer packetConn.Close()
	require.Equal(t, netip.MustParseAddr("172.16.3.2"), destAddr)

	// Must not expose splice, syscall, or replaceable upstream hooks.
	_, isSplice := packetConn.(tun.SpliceSocket)
	require.False(t, isSplice)
	_, isSyscall := packetConn.(syscall.Conn)
	require.False(t, isSyscall)
	_, hasUpstream := packetConn.(common.WithUpstream)
	require.False(t, hasUpstream)
	_, isReplaceableReader := packetConn.(N.ReaderWithUpstream)
	require.False(t, isReplaceableReader)

	// Writing to any destination other than the logical local endpoint IP must fail.
	_, err = packetConn.WriteTo([]byte("leak"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.1"), udpPort)))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
	_, err = packetConn.WriteTo([]byte("leak"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), udpPort)))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	// Writing to logical endpoint IP reaches 127.0.0.1 and restores logical IP on read.
	require.NoError(t, packetConn.SetDeadline(time.Now().Add(2*time.Second)))
	logicalTarget := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	_, err = packetConn.WriteTo([]byte("roundtrip"), logicalTarget)
	require.NoError(t, err)
	packetBuf := make([]byte, 32)
	n, from, err := packetConn.ReadFrom(packetBuf)
	require.NoError(t, err)
	require.Equal(t, "roundtrip", string(packetBuf[:n]))
	require.Equal(t, netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), udpPort), M.SocksaddrFromNet(from).AddrPort())

	// Same IP but unauthorized port (and port 0) must be rejected.
	otherPort := udpPort + 1
	if otherPort == 0 {
		otherPort = 1
	}
	_, err = packetConn.WriteTo([]byte("other-port"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), otherPort)))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
	_, err = packetConn.WriteTo([]byte("zero-port"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), 0)))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	// Withdrawing or reassigning the endpoint's local address must immediately
	// invalidate and close existing localPacketConn sockets.
	ep.setLocalAddresses(BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/24")}, false))
	_, err = packetConn.WriteTo([]byte("after-reassign"), logicalTarget)
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
}

func TestSameInboundLoopbackRewriteAntiLoop(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter:        NewAdapter("wireguard", "wg-ep", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	}

	// Simulate endpoint inbound rewriting 172.16.3.2:8080 -> 127.0.0.1:8080 while
	// recording OriginDestination = 172.16.3.2:8080, then routing back to wg-ep.
	loopCtx := adapter.WithContext(t.Context(), &adapter.InboundContext{
		Inbound:           "wg-ep",
		OriginDestination: M.ParseSocksaddr("172.16.3.2:8080"),
		Destination:       M.ParseSocksaddr("127.0.0.1:8080"),
	})
	conn, handled, err := TryLocalDial(loopCtx, t.Context(), ep, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:8080"))
	require.True(t, handled)
	require.Nil(t, conn)
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	pc, _, handled, err := TryLocalListenPacket(loopCtx, t.Context(), ep, M.ParseSocksaddr("127.0.0.1:5353"))
	require.True(t, handled)
	require.Nil(t, pc)
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	// A different inbound targeting 127.0.0.1 is NOT treated as an endpoint self-loop.
	otherCtx := adapter.WithContext(t.Context(), &adapter.InboundContext{
		Inbound:           "tun-in",
		OriginDestination: M.ParseSocksaddr("172.16.3.2:8080"),
		Destination:       M.ParseSocksaddr("127.0.0.1:8080"),
	})
	conn, handled, err = TryLocalDial(otherCtx, t.Context(), ep, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:8080"))
	require.False(t, handled)
	require.Nil(t, conn)
	require.NoError(t, err)
}

func TestLocalUDPConnInvalidatedOnAddressWithdrawal(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter:        NewAdapter("masque", "masque-dyn", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	}
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpServer.Close()
	udpPort := uint16(udpServer.LocalAddr().(*net.UDPAddr).Port)

	conn, handled, err := TryLocalDial(t.Context(), t.Context(), ep, N.NetworkUDP, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	require.True(t, handled)
	require.NoError(t, err)
	defer conn.Close()

	// Withdraw local address and later re-acquire the SAME address with a new
	// generation (A -> nil -> A): existing localUDPConn and localPacketConn must
	// still be invalidated.
	ep.setLocalAddresses(BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false, 2))
	_, err = conn.Write([]byte("stale-aba"))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))

	pc, _, handled, err := TryLocalListenPacket(t.Context(), t.Context(), ep, M.SocksaddrFrom(netip.MustParseAddr("172.16.3.2"), udpPort))
	require.True(t, handled)
	require.NoError(t, err)
	defer pc.Close()
	ep.setLocalAddresses(BuildLocalAddressesWithGeneration([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false, 3))
	_, err = pc.WriteTo([]byte("stale-aba-pc"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("172.16.3.2"), udpPort)))
	require.Error(t, err)
	require.True(t, adapter.IsLocalServiceError(err))
}

type recordingRawPacketConn struct {
	net.PacketConn
	access       sync.Mutex
	destinations []M.Socksaddr
}

func (c *recordingRawPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.access.Lock()
	c.destinations = append(c.destinations, M.SocksaddrFromNet(addr))
	c.access.Unlock()
	return len(p), nil
}

func (c *recordingRawPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, net.ErrClosed
}
func (c *recordingRawPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.access.Lock()
	c.destinations = append(c.destinations, destination)
	c.access.Unlock()
	buffer.Release()
	return nil
}
func (c *recordingRawPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}
func (c *recordingRawPacketConn) Close() error                     { return nil }
func (c *recordingRawPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *recordingRawPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingRawPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingRawPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *recordingRawPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	return c, true
}

func (c *recordingRawPacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	return c, true
}

func (c *recordingRawPacketConn) WriteConnectedPacketBatch(buffers []*buf.Buffer) error {
	buf.ReleaseMulti(buffers)
	return nil
}

func (c *recordingRawPacketConn) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	c.access.Lock()
	c.destinations = append(c.destinations, destinations...)
	c.access.Unlock()
	buf.ReleaseMulti(buffers)
	return nil
}

func TestWrapRemotePacketConnDropsSubsequentLocalTargets(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter:        NewAdapter("masque", "masque-in", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
	}
	raw := &recordingRawPacketConn{}

	// Unfiltered iponly.PacketConn preserves connected batch writer as baseline control.
	unfiltered := iponly.NewPacketConn(logger.NOP(), raw)
	_, unfilteredHasConnected := bufio.CreateConnectedPacketBatchWriter(unfiltered)
	require.True(t, unfilteredHasConnected)
	require.False(t, unfiltered.HasFilter())

	wrapped := WrapRemotePacketConn(logger.NOP(), ep, raw)
	require.True(t, wrapped.HasFilter())

	// Connected batch writer must be disabled when local-target filtering is installed.
	_, hasConnectedBatch := bufio.CreateConnectedPacketBatchWriter(wrapped)
	require.False(t, hasConnectedBatch)

	remoteAddr := M.ParseSocksaddr("172.16.3.1:53")
	localAddr := M.ParseSocksaddr("172.16.3.2:53")

	// WriteTo: remote forwarded, local dropped.
	_, err := wrapped.WriteTo([]byte("ok"), remoteAddr.UDPAddr())
	require.NoError(t, err)
	_, err = wrapped.WriteTo([]byte("drop"), localAddr.UDPAddr())
	require.NoError(t, err)

	// WritePacket: remote forwarded, local dropped.
	b1 := buf.As([]byte("ok"))
	require.NoError(t, wrapped.WritePacket(b1, remoteAddr))
	b2 := buf.As([]byte("drop"))
	require.NoError(t, wrapped.WritePacket(b2, localAddr))

	// WritePacketBatch: mixed batch drops local and forwards only remote.
	batchWriter, ok := bufio.CreatePacketBatchWriter(wrapped)
	require.True(t, ok)
	require.NoError(t, batchWriter.WritePacketBatch(
		[]*buf.Buffer{buf.NewPacket(), buf.NewPacket()},
		[]M.Socksaddr{localAddr, remoteAddr},
	))

	require.Equal(t, []M.Socksaddr{remoteAddr, remoteAddr, remoteAddr}, raw.destinations)
}

func TestLocalAwareDialerSerialNeverFallsBackLocalToTunnel(t *testing.T) {
	ep := &stubLocalEndpoint{
		Adapter: NewAdapter("masque", "masque-in", []string{N.NetworkTCP, N.NetworkUDP}, nil),
		localAddresses: BuildLocalAddresses([]netip.Prefix{
			netip.MustParsePrefix("172.16.3.2/24"),
			netip.MustParsePrefix("172.16.3.9/24"),
		}, false),
	}

	closedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closedPort := uint16(closedListener.Addr().(*net.TCPAddr).Port)
	require.NoError(t, closedListener.Close())

	// Case 1: All candidates are local and closed -> remote never called, error is purely LocalServiceError.
	remote1 := &recordingRemoteDialer{dialErr: errors.New("remote failed")}
	dialer1 := NewLocalAwareDialer(t.Context(), ep, remote1)
	_, err = N.DialSerial(t.Context(), dialer1, N.NetworkTCP, M.Socksaddr{Fqdn: "self.vpn", Port: closedPort}, []netip.Addr{
		netip.MustParseAddr("172.16.3.2"),
		netip.MustParseAddr("172.16.3.9"),
	})
	require.Error(t, err)
	require.Empty(t, remote1.dialDestinations, "local addresses must never fall back to remote tunnel")
	require.True(t, adapter.IsLocalServiceError(err))
	require.False(t, dialer1.UsedLocal())

	// Case 2: Candidate list has [local, remote] and both fail -> remote only sees remote IP, mixed error is NOT purely local.
	remote2 := &recordingRemoteDialer{dialErr: errors.New("remote tunnel timeout")}
	dialer2 := NewLocalAwareDialer(t.Context(), ep, remote2)
	_, err = N.DialSerial(t.Context(), dialer2, N.NetworkTCP, M.Socksaddr{Fqdn: "dual.vpn", Port: closedPort}, []netip.Addr{
		netip.MustParseAddr("172.16.3.2"),
		netip.MustParseAddr("172.16.3.1"),
	})
	require.Error(t, err)
	require.Equal(t, []M.Socksaddr{M.SocksaddrFrom(netip.MustParseAddr("172.16.3.1"), closedPort)}, remote2.dialDestinations)
	require.False(t, adapter.IsLocalServiceError(err))

	// Case 3: Candidate list has [local, remote] and local fails while remote succeeds -> UsedLocal is false.
	remote3 := &recordingRemoteDialer{}
	dialer3 := NewLocalAwareDialer(t.Context(), ep, remote3)
	conn, err := N.DialSerial(t.Context(), dialer3, N.NetworkTCP, M.Socksaddr{Fqdn: "dual.vpn", Port: closedPort}, []netip.Addr{
		netip.MustParseAddr("172.16.3.2"),
		netip.MustParseAddr("172.16.3.1"),
	})
	require.NoError(t, err)
	_ = conn.Close()
	require.False(t, dialer3.UsedLocal())
	require.Equal(t, []M.Socksaddr{M.SocksaddrFrom(netip.MustParseAddr("172.16.3.1"), closedPort)}, remote3.dialDestinations)

	// Case 4: Candidate list has [remote(fails), local(succeeds)] -> UsedLocal is true.
	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpListener.Close()
	go func() {
		c, acceptErr := tcpListener.Accept()
		if acceptErr == nil {
			_ = c.Close()
		}
	}()
	openPort := uint16(tcpListener.Addr().(*net.TCPAddr).Port)
	remote4 := &recordingRemoteDialer{dialErr: errors.New("remote unreachable")}
	dialer4 := NewLocalAwareDialer(t.Context(), ep, remote4)
	conn, err = N.DialSerial(t.Context(), dialer4, N.NetworkTCP, M.Socksaddr{Fqdn: "self.vpn", Port: openPort}, []netip.Addr{
		netip.MustParseAddr("172.16.3.1"),
		netip.MustParseAddr("172.16.3.2"),
	})
	require.NoError(t, err)
	_ = conn.Close()
	require.True(t, dialer4.UsedLocal())
}
