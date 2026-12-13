package masque

import (
	std_bufio "bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

type testServerHandler struct {
	memTun         *tun.MemoryTun
	access         sync.Mutex
	inboundCh      chan []byte
	onQueueDequeue func()
}

func newTestServerHandler(t *testing.T) *testServerHandler {
	t.Helper()
	memTun := tun.NewMemoryTun(tun.MemoryTunOptions{
		MTU:      DefaultMTU,
		Headroom: PacketHeadroom,
	})
	t.Cleanup(func() {
		memTun.Close()
	})
	return &testServerHandler{
		memTun:    memTun,
		inboundCh: make(chan []byte, 64),
	}
}

func (h *testServerHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, packet := range packetBuffers {
		cp := append([]byte(nil), packet.Bytes()...)
		select {
		case h.inboundCh <- cp:
		default:
		}
		packet.Release()
	}
	return nil
}

func (h *testServerHandler) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	return h.WriteInboundBuffers(packetBuffers)
}

func (h *testServerHandler) FrontHeadroom() int {
	return PacketHeadroom
}

func (h *testServerHandler) NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
	return h.memTun.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
		h.access.Lock()
		cb := h.onQueueDequeue
		h.access.Unlock()
		if cb != nil {
			cb()
		}
		handler(packetBuffers)
	})
}

type testTunnelRequest struct {
	req       *http.Request
	source    M.Socksaddr
	acceptFn  func() (io.ReadWriteCloser, error)
	access    sync.Mutex
	rejected  bool
	status    int
	rejectHdr http.Header
}

func newTestTunnelRequest(path string, acceptFn func() (io.ReadWriteCloser, error)) *testTunnelRequest {
	if path == "" {
		path = "/.well-known/masque/ip/*/*/"
	}
	u := &url.URL{Path: path}
	return &testTunnelRequest{
		req:      &http.Request{URL: u},
		source:   M.ParseSocksaddrHostPort("127.0.0.1", 12345),
		acceptFn: acceptFn,
	}
}

func (r *testTunnelRequest) Request() *http.Request { return r.req }
func (r *testTunnelRequest) Source() M.Socksaddr    { return r.source }
func (r *testTunnelRequest) Accept() (io.ReadWriteCloser, error) {
	return r.acceptFn()
}
func (r *testTunnelRequest) Reject(statusCode int, hdr http.Header) {
	r.access.Lock()
	defer r.access.Unlock()
	r.rejected = true
	r.status = statusCode
	r.rejectHdr = hdr
}
func (r *testTunnelRequest) rejectStatus() (int, bool) {
	r.access.Lock()
	defer r.access.Unlock()
	return r.status, r.rejected
}

type failingWriteStream struct {
	net.Conn
	failAfter int
	writes    int
}

func (s *failingWriteStream) Write(p []byte) (int, error) {
	s.writes++
	if s.writes > s.failAfter {
		return 0, errors.New("injected stream write failure")
	}
	return s.Conn.Write(p)
}

type testPeer struct {
	conn   net.Conn
	reader *std_bufio.Reader
	done   chan struct{}
}

func connectTestPeer(t *testing.T, server *Server, username string) (*testPeer, []AssignedAddress, []AddressRange) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	req := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
		return serverConn, nil
	})
	ctx := t.Context()
	if username != "" {
		ctx = auth.ContextWithUser(ctx, username)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.NewTunnelRequest(ctx, req)
	}()
	peer := &testPeer{
		conn:   clientConn,
		reader: std_bufio.NewReader(clientConn),
		done:   done,
	}
	t.Cleanup(func() {
		peer.close()
	})
	capsuleType, payload := peer.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
	assigned, err := parseAddresses(payload)
	require.NoError(t, err)

	capsuleType, payload = peer.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeRouteAdvertisement), capsuleType)
	routes, err := parseRoutes(payload)
	require.NoError(t, err)
	return peer, assigned, routes
}

func (p *testPeer) close() {
	_ = p.conn.Close()
	<-p.done
}

func (p *testPeer) readCapsule(t *testing.T) (uint64, []byte) {
	t.Helper()
	require.NoError(t, p.conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	defer p.conn.SetReadDeadline(time.Time{})
	capsuleType, _, err := transportHTTP.ReadVarint(p.reader)
	require.NoError(t, err)
	length, _, err := transportHTTP.ReadVarint(p.reader)
	require.NoError(t, err)
	payload := make([]byte, length)
	_, err = io.ReadFull(p.reader, payload)
	require.NoError(t, err)
	return capsuleType, payload
}

func (p *testPeer) writeCapsule(t *testing.T, capsule *buf.Buffer) {
	t.Helper()
	defer capsule.Release()
	require.NoError(t, p.conn.SetWriteDeadline(time.Now().Add(3*time.Second)))
	defer p.conn.SetWriteDeadline(time.Time{})
	_, err := p.conn.Write(capsule.Bytes())
	require.NoError(t, err)
}

func (p *testPeer) writeIPPacket(t *testing.T, packet []byte) {
	t.Helper()
	payload := make([]byte, 1+len(packet))
	payload[0] = 0 // Context ID 0
	copy(payload[1:], packet)
	p.writeCapsule(t, newCapsule(transportHTTP.CapsuleTypeDatagram, payload))
}

func (p *testPeer) readDatagramPacket(t *testing.T) []byte {
	t.Helper()
	capsuleType, payload := p.readCapsule(t)
	require.Equal(t, uint64(transportHTTP.CapsuleTypeDatagram), capsuleType)
	contextID, n, valid := transportHTTP.DecodeVarint(payload)
	require.True(t, valid)
	require.Zero(t, contextID)
	return payload[n:]
}

func buildTestIPv4UDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20 + 8 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = uint8(header.UDPProtocolNumber)
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	ipHdr := header.IPv4(pkt)
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func buildTestIPv6UDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 40+udpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = uint8(header.UDPProtocolNumber)
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	copy(pkt[48:], payload)
	return pkt
}

func TestAddressPoolReservationsAndWrapAround(t *testing.T) {
	t.Run("dynamic_skips_reserved_across_wrap_around", func(t *testing.T) {
		// 10.80.1.0/29: .0 network, .1 server, .2-.6 usable, .7 broadcast.
		// Reserve .4/32 for user "b"; dynamic pool only has .2, .3, .5, .6.
		var reservedBuilder netipx.IPSetBuilder
		reservedBuilder.AddPrefix(netip.MustParsePrefix("10.80.1.4/32"))
		reserved, err := reservedBuilder.IPSet()
		require.NoError(t, err)
		pool, err := newAddressPool(
			netip.MustParsePrefix("10.80.1.1/29"),
			map[string][]netip.Prefix{"b": {netip.MustParsePrefix("10.80.1.4/32")}},
			reserved,
		)
		require.NoError(t, err)

		var owners []*serverSession
		var got []netip.Addr
		for range 4 {
			owner := &serverSession{}
			addr, ok := pool.allocate("other", owner)
			require.True(t, ok)
			require.NotEqual(t, netip.MustParseAddr("10.80.1.4"), addr)
			owners = append(owners, owner)
			got = append(got, addr)
		}
		require.ElementsMatch(t, []netip.Addr{
			netip.MustParseAddr("10.80.1.2"),
			netip.MustParseAddr("10.80.1.3"),
			netip.MustParseAddr("10.80.1.5"),
			netip.MustParseAddr("10.80.1.6"),
		}, got)

		// Dynamic pool is now exhausted while .4 is still offline.
		_, ok := pool.allocate("other", &serverSession{})
		require.False(t, ok)

		// Owner "b" still gets .4.
		bOwner := &serverSession{}
		bAddr, ok := pool.allocate("b", bOwner)
		require.True(t, ok)
		require.Equal(t, netip.MustParseAddr("10.80.1.4"), bAddr)
		// Second allocation for "b" fails while in use.
		_, ok = pool.allocate("b", &serverSession{})
		require.False(t, ok)

		// Release dynamic slots and reallocate across wrap-around: still never returns .4.
		for i, addr := range got {
			pool.release(addr, owners[i])
		}
		pool.release(netip.MustParseAddr("10.80.1.4"), bOwner)

		for range 12 {
			owner := &serverSession{}
			addr, allocated := pool.allocate("other", owner)
			require.True(t, allocated)
			require.NotEqual(t, netip.MustParseAddr("10.80.1.4"), addr)
			pool.release(addr, owner)
		}
		// "b" reconnects and gets .4 again.
		bAddr, ok = pool.allocate("b", &serverSession{})
		require.True(t, ok)
		require.Equal(t, netip.MustParseAddr("10.80.1.4"), bAddr)
	})

	t.Run("reserved_only_pool_with_no_dynamic_slots", func(t *testing.T) {
		// 10.80.1.1/30 has only one usable address: 10.80.1.2.
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/30")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.2/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		// Dynamic user gets 503 because no dynamic slots remain.
		dynReq := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			t.Fatal("dynamic request should be rejected before Accept")
			return nil, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "other"), dynReq)
		status, rejected := dynReq.rejectStatus()
		require.True(t, rejected)
		require.Equal(t, http.StatusServiceUnavailable, status)

		// Reserved user "b" connects and gets 10.80.1.2/32.
		peerB, assigned, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")}}, assigned)
		peerB.close()
	})

	t.Run("single_family_reservation_in_dual_stack_with_dynamic_other_family", func(t *testing.T) {
		// IPv4 has /24, IPv6 has /126 (usable: ::2, ::3 -> 2 dynamic slots).
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/24"),
				netip.MustParsePrefix("fd00::1/126"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		// "b" gets reserved IPv4 + dynamic IPv6.
		peerB, assignedB, _ := connectTestPeer(t, server, "b")
		require.Len(t, assignedB, 2)
		require.Equal(t, netip.MustParsePrefix("10.80.1.8/32"), assignedB[0].Prefix)
		require.True(t, assignedB[1].Prefix.Addr().Is6())
		peerB.close()

		// Exhaust both IPv6 dynamic slots with other users.
		peer1, _, _ := connectTestPeer(t, server, "u1")
		peer2, _, _ := connectTestPeer(t, server, "u2")
		defer peer1.close()
		defer peer2.close()

		// "b" still succeeds with its reserved IPv4 even though IPv6 pool is exhausted.
		peerB2, assignedB2, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedB2)
		peerB2.close()
	})
}

func TestServerReservedLifecycleAndConcurrency(t *testing.T) {
	t.Run("concurrent_handshakes_only_one_succeeds_and_contains_waits_for_accept", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		acceptEntered := make(chan struct{})
		releaseAccept := make(chan struct{})
		clientConn1, serverConn1 := net.Pipe()
		req1 := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			close(acceptEntered)
			<-releaseAccept
			return serverConn1, nil
		})
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), req1)
		}()

		<-acceptEntered
		// Handshake 1 owns the pool slot, but has NOT been accepted/registered yet.
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))

		// Concurrent handshake 2 for same user "b" must be rejected with 503.
		req2 := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			t.Fatal("second concurrent handshake for same reserved user must not Accept")
			return nil, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), req2)
		status2, rejected2 := req2.rejectStatus()
		require.True(t, rejected2)
		require.Equal(t, http.StatusServiceUnavailable, status2)

		// Unrelated user "other" still connects and works fine.
		peerOther, assignedOther, _ := connectTestPeer(t, server, "other")
		require.Len(t, assignedOther, 1)
		require.NotEqual(t, netip.MustParseAddr("10.80.1.8"), assignedOther[0].Prefix.Addr())

		// Complete handshake 1.
		close(releaseAccept)
		peer1 := &testPeer{conn: clientConn1, reader: std_bufio.NewReader(clientConn1), done: done1}
		capsuleType, payload := peer1.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
		assigned1, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assigned1)
		_, _ = peer1.readCapsule(t) // ROUTE_ADVERTISEMENT
		require.True(t, server.Contains(netip.MustParseAddr("10.80.1.8")))

		// Repeated reconnect cycles succeed cleanly.
		peer1.close()
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		for range 3 {
			peerRe, assignedRe, _ := connectTestPeer(t, server, "b")
			require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedRe)
			require.True(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
			peerRe.close()
			require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		}
		peerOther.close()
	})

	t.Run("rollback_on_accept_error_and_initial_capsule_write_failure", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/24"),
				netip.MustParsePrefix("fd00::1/64"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32"), netip.MustParsePrefix("fd00::8/128")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		// 1. Accept failure releases both families.
		reqAcceptErr := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			return nil, errors.New("accept failed")
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), reqAcceptErr)
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		require.False(t, server.Contains(netip.MustParseAddr("fd00::8")))

		// 2. First capsule (ADDRESS_ASSIGN) write failure releases both families.
		c1, s1 := net.Pipe()
		defer c1.Close()
		reqWriteErr1 := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			return &failingWriteStream{Conn: s1, failAfter: 0}, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), reqWriteErr1)
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		require.False(t, server.Contains(netip.MustParseAddr("fd00::8")))

		// 3. Second capsule (ROUTE_ADVERTISEMENT) write failure releases both families.
		c2, s2 := net.Pipe()
		defer c2.Close()
		go io.Copy(io.Discard, c2)
		reqWriteErr2 := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			return &failingWriteStream{Conn: s2, failAfter: 1}, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), reqWriteErr2)
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		require.False(t, server.Contains(netip.MustParseAddr("fd00::8")))

		// 4. Subsequent normal connect succeeds with both reserved addresses.
		peerB, assignedB, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
		}, assignedB)
		peerB.close()
	})

	t.Run("dual_stack_partial_pool_exhaustion_allows_available_family_and_recovers", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/24"),
				netip.MustParsePrefix("fd00::1/64"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32"), netip.MustParsePrefix("fd00::8/128")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		// Occupy only the IPv6 user pool address.
		blocker := &serverSession{}
		v6Addr, allocated := server.pools[1].allocate("b", blocker)
		require.True(t, allocated)
		require.Equal(t, netip.MustParseAddr("fd00::8"), v6Addr)

		// Under upstream CIDR user pools, user "b" still gets its available IPv4 address.
		peerB, assignedB, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedB)

		// When both families are occupied, a second session is rejected with 503.
		req2 := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			t.Fatal("fully exhausted user pool must reject before Accept")
			return nil, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), req2)
		status, rejected := req2.rejectStatus()
		require.True(t, rejected)
		require.Equal(t, http.StatusServiceUnavailable, status)

		// Once IPv6 frees up, peerB can explicitly request its pool's fd00::8/128.
		server.pools[1].release(netip.MustParseAddr("fd00::8"), blocker)
		peerB.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("fd00::8/128")},
		}))
		capType, payload := peerB.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
		got, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("fd00::8/128")},
		}, got)
		capType, _ = peerB.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeRouteAdvertisement), capType)
		peerB.close()
	})

	t.Run("old_session_release_cannot_clear_new_session_occupancy", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		addr := netip.MustParseAddr("10.80.1.8")
		oldSession := &serverSession{server: server, user: "b", addresses: []netip.Addr{addr}}
		newSession := &serverSession{server: server, user: "b", addresses: []netip.Addr{addr}}

		// Suppose newSession now owns both s.addresses and the pool entry.
		gotAddr, ok := server.pools[0].allocate("b", newSession)
		require.True(t, ok)
		require.Equal(t, addr, gotAddr)
		server.access.Lock()
		server.addresses[addr] = newSession
		server.access.Unlock()

		// A stale releaseSession(oldSession) must NOT delete newSession's lookup or pool occupancy.
		server.releaseSession(oldSession)
		require.True(t, server.Contains(addr))
		_, ok = server.pools[0].allocate("b", &serverSession{})
		require.False(t, ok)

		// Releasing newSession properly frees both.
		server.releaseSession(newSession)
		require.False(t, server.Contains(addr))
		probe := &serverSession{}
		gotAddr, ok = server.pools[0].allocate("b", probe)
		require.True(t, ok)
		require.Equal(t, addr, gotAddr)
		server.pools[0].release(addr, probe)
	})

	t.Run("parallel_reconnect_storm_race_safe", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 5 {
					c, s := net.Pipe()
					req := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
						return s, nil
					})
					done := make(chan struct{})
					go func() {
						defer close(done)
						server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), req)
					}()
					go io.Copy(io.Discard, c)
					time.Sleep(2 * time.Millisecond)
					_ = c.Close()
					<-done
				}
			})
		}
		wg.Wait()
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		peerB, assignedB, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedB)
		peerB.close()
	})

	t.Run("close_rejects_new_requests_and_cleans_in_flight_accept", func(t *testing.T) {
		resolveCalled := false
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Resolve: func(ctx context.Context, domain string) ([]netip.Addr, error) {
				resolveCalled = true
				return nil, errors.New("resolver must not be called after close")
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		acceptEntered := make(chan struct{})
		releaseAccept := make(chan struct{})
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		reqInFlight := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
			close(acceptEntered)
			<-releaseAccept
			return serverConn, nil
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "b"), reqInFlight)
		}()

		<-acceptEntered
		require.NoError(t, server.Close())

		// New request after Close() (including domain target) is rejected early with 503 before Resolve/Accept.
		reqAfterClose := newTestTunnelRequest("/.well-known/masque/ip/example.org/*/", func() (io.ReadWriteCloser, error) {
			t.Fatal("request after Close must not reach Accept")
			return nil, nil
		})
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "other"), reqAfterClose)
		status, rejected := reqAfterClose.rejectStatus()
		require.True(t, rejected)
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.False(t, resolveCalled)

		// Once in-flight Accept returns, session is not published and pool slot is released.
		close(releaseAccept)
		<-done
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		probe := &serverSession{}
		gotAddr, ok := server.pools[0].allocate("b", probe)
		require.True(t, ok)
		require.Equal(t, netip.MustParseAddr("10.80.1.8"), gotAddr)
		server.pools[0].release(netip.MustParseAddr("10.80.1.8"), probe)
	})
}

func TestServerRFC9484AddressNegotiation(t *testing.T) {
	t.Run("dual_stack_reserved_negotiation", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/24"),
				netip.MustParsePrefix("fd00::1/64"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32"), netip.MustParsePrefix("fd00::8/128")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer, initialAssigned, _ := connectTestPeer(t, server, "b")
		// 1. Proactive push with Request ID 0 lists complete dual-stack assignment.
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
		}, initialAssigned)

		sendAndExpect := func(requests []AssignedAddress, expected []AssignedAddress) {
			t.Helper()
			peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, requests))
			capsuleType, payload := peer.readCapsule(t)
			require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
			got, parseErr := parseAddresses(payload)
			require.NoError(t, parseErr)
			require.Equal(t, expected, got)
		}

		// 2. Standard official wildcard dual-stack request.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
			},
			[]AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 2, Prefix: netip.MustParsePrefix("fd00::8/128")},
			},
		)

		// 3. Explicit matching IPv4 request preserves IPv6 with ID 0.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 3, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			},
			[]AssignedAddress{
				{RequestID: 3, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
			},
		)

		// 4. Explicit mismatched IPv4 (.9) rejected with 0.0.0.0/32 and lists actual .8 and fd00::8 with ID 0.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 4, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
			},
			[]AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
				{RequestID: 4, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			},
		)

		// 5. Multiple requests in one capsule: mismatched .9 + matching .8 -> .8 is NOT duplicated with ID 0,
		//    and IPv6 fd00::8 is still preserved with ID 0. Also verifies previous rejection (ID 4) is cleared.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 5, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
				{RequestID: 6, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			},
			[]AssignedAddress{
				{RequestID: 6, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
				{RequestID: 5, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			},
		)

		// 6. Mismatched IPv6 + non-host prefix IPv4 + duplicate IPv6 request.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 7, Prefix: netip.MustParsePrefix("fd00::9/128")},
				{RequestID: 8, Prefix: netip.MustParsePrefix("10.80.1.0/24")},
				{RequestID: 9, Prefix: netip.MustParsePrefix("fd00::8/128")},
				{RequestID: 10, Prefix: netip.MustParsePrefix("fd00::8/128")},
			},
			[]AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 9, Prefix: netip.MustParsePrefix("fd00::8/128")},
				{RequestID: 7, Prefix: netip.MustParsePrefix("::/128")},
				{RequestID: 8, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				{RequestID: 10, Prefix: netip.MustParsePrefix("::/128")},
			},
		)

		// 7. Next clean request clears all prior rejections.
		sendAndExpect(
			[]AssignedAddress{
				{RequestID: 11, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				{RequestID: 12, Prefix: netip.MustParsePrefix("::/128")},
			},
			[]AssignedAddress{
				{RequestID: 11, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 12, Prefix: netip.MustParsePrefix("fd00::8/128")},
			},
		)
	})

	t.Run("ipv6_first_pool_preserves_stable_assignment_order", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("fd00::1/64"),
				netip.MustParsePrefix("10.80.1.1/24"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32"), netip.MustParsePrefix("fd00::8/128")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer, initialAssigned, _ := connectTestPeer(t, server, "b")
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::8/128")},
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		}, initialAssigned)

		// Standard client requests IPv4 first, then IPv6: server must keep [IPv6, IPv4] order so TUN is not recreated.
		peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
		}))
		capsuleType, payload := peer.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
		got, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{
			{RequestID: 2, Prefix: netip.MustParsePrefix("fd00::8/128")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		}, got)
	})

	t.Run("ipv4_only_rejects_ipv6_request", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAddressPools: map[string][]netip.Prefix{
				"b": {netip.MustParsePrefix("10.80.1.8/32")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer, _, _ := connectTestPeer(t, server, "b")
		peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
		}))
		capsuleType, payload := peer.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
		got, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
		}, got)
	})
}

func TestServerRouteAdvertisementCoexistenceWithReservedIP(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		UserAddressPools: map[string][]netip.Prefix{
			"b": {netip.MustParsePrefix("10.80.1.8/32")},
		},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"c": {
				netip.MustParsePrefix("10.80.1.0/24"),
				netip.MustParsePrefix("10.9.0.0/24"),
			},
		},
		Handler: handler,
	})
	require.NoError(t, err)

	addrServer := netip.MustParseAddr("10.80.1.1")
	addrB := netip.MustParseAddr("10.80.1.8")
	addrOtherPool := netip.MustParseAddr("10.80.1.99")
	addrLAN := netip.MustParseAddr("10.9.0.5")

	// Connect peer C (dynamic) and advertise exact .8/32, covering 10.80.1.0/24, and LAN 10.9.0.0/24.
	peerC, assignedC, _ := connectTestPeer(t, server, "c")
	require.Len(t, assignedC, 1)
	addrC := assignedC[0].Prefix.Addr()
	require.NotEqual(t, addrB, addrC)

	advRanges, err := RangesFromPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.80.1.0/24"),
		netip.MustParsePrefix("10.9.0.0/24"),
	}, 0)
	require.NoError(t, err)
	peerC.writeCapsule(t, newRouteCapsule(advRanges))
	require.Eventually(t, func() bool {
		return server.Contains(addrLAN)
	}, 2*time.Second, 10*time.Millisecond)

	// --- State 1: B is OFFLINE ---
	require.False(t, server.Contains(addrB), "offline reserved IP must not be claimed by C's route advertisement")
	require.Nil(t, server.lookup(addrB, uint8(header.UDPProtocolNumber)))
	require.Nil(t, server.RouteOutbound(buildTestIPv4UDP(addrServer, addrB, 1000, 8388, []byte("to-b-offline"))))

	// Server pool prefixes are stripped from allowed_routes, while authorized LAN remains reachable.
	require.True(t, server.Contains(addrLAN))
	require.False(t, server.Contains(addrOtherPool), "server address pool must be stripped from peer allowed_routes")
	require.NotNil(t, server.RouteOutbound(buildTestIPv4UDP(addrServer, addrLAN, 1000, 53, []byte("to-lan"))))
	require.Nil(t, server.RouteOutbound(buildTestIPv4UDP(addrServer, addrOtherPool, 1000, 53, []byte("to-other"))))

	// C cannot spoof B's reserved IP as source even while B is offline: receives ICMP source policy error.
	peerC.writeIPPacket(t, buildTestIPv4UDP(addrB, addrServer, 4000, 53, []byte("spoof-offline")))
	errReply := peerC.readDatagramPacket(t)
	require.Equal(t, header.IPv4Version, header.IPVersion(errReply))
	require.Equal(t, header.ICMPv4ProtocolNumber, header.IPv4(errReply).TransportProtocol())

	// C CAN send from non-reserved advertised LAN address to server inbound.
	peerC.writeIPPacket(t, buildTestIPv4UDP(addrLAN, addrServer, 4001, 53, []byte("legit-lan")))
	select {
	case pkt := <-handler.inboundCh:
		src, dst, _, valid := packetAddresses(pkt)
		require.True(t, valid)
		require.Equal(t, addrLAN, src)
		require.Equal(t, addrServer, dst)
	case <-time.After(2 * time.Second):
		t.Fatal("expected legitimate LAN packet from C to reach inbound device")
	}

	// --- State 2: B comes ONLINE ---
	peerB, assignedB, _ := connectTestPeer(t, server, "b")
	require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedB)
	require.True(t, server.Contains(addrB))
	require.NotNil(t, server.RouteOutbound(buildTestIPv4UDP(addrServer, addrB, 1000, 8388, []byte("to-b-online"))))

	// Server outbound traffic to B's reserved IP goes ONLY to B (not C).
	pktToB := buildTestIPv4UDP(addrServer, addrB, 1000, 8388, []byte("hello-b"))
	bBuf := buf.NewSize(PacketHeadroom + len(pktToB))
	bBuf.Resize(PacketHeadroom, 0)
	_, _ = bBuf.Write(pktToB)
	require.NoError(t, server.WritePacketBuffers([]*buf.Buffer{bBuf}, false))
	gotAtB := peerB.readDatagramPacket(t)
	src, dst, _, valid := packetAddresses(gotAtB)
	require.True(t, valid)
	require.Equal(t, addrServer, src)
	require.Equal(t, addrB, dst)

	// B can send from its reserved IP 10.80.1.8 to server inbound.
	peerB.writeIPPacket(t, buildTestIPv4UDP(addrB, addrServer, 8388, 1000, []byte("from-b")))
	select {
	case pkt := <-handler.inboundCh:
		src, dst, _, valid = packetAddresses(pkt)
		require.True(t, valid)
		require.Equal(t, addrB, src)
		require.Equal(t, addrServer, dst)
	case <-time.After(2 * time.Second):
		t.Fatal("expected packet from B to reach inbound device")
	}

	// C STILL cannot spoof B's reserved IP while B is online.
	peerC.writeIPPacket(t, buildTestIPv4UDP(addrB, addrServer, 4002, 53, []byte("spoof-online")))
	errReply2 := peerC.readDatagramPacket(t)
	require.Equal(t, header.ICMPv4ProtocolNumber, header.IPv4(errReply2).TransportProtocol())

	// --- State 3: B disconnects and reconnects ---
	peerB.close()
	require.False(t, server.Contains(addrB))
	require.Nil(t, server.lookup(addrB, uint8(header.UDPProtocolNumber)))
	require.True(t, server.Contains(addrLAN))

	peerB2, assignedB2, _ := connectTestPeer(t, server, "b")
	require.Equal(t, []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assignedB2)
	require.True(t, server.Contains(addrB))
	pktToB2 := buildTestIPv4UDP(addrServer, addrB, 1001, 8388, []byte("hello-b-again"))
	bBuf2 := buf.NewSize(PacketHeadroom + len(pktToB2))
	bBuf2.Resize(PacketHeadroom, 0)
	_, _ = bBuf2.Write(pktToB2)
	require.NoError(t, server.WritePacketBuffers([]*buf.Buffer{bBuf2}, false))
	gotAtB2 := peerB2.readDatagramPacket(t)
	_, dst, _, valid = packetAddresses(gotAtB2)
	require.True(t, valid)
	require.Equal(t, addrB, dst)
	peerB2.close()
	peerC.close()
}

func TestServerClientRequestedAddressAdoptionAndConflicts(t *testing.T) {
	t.Run("dynamic_and_anonymous_adopt_free_ip_and_reject_conflicts_without_closing_stream", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/24"),
				netip.MustParsePrefix("fd00::1/64"),
			},
			UserAddressPools: map[string][]netip.Prefix{
				"reserved_user": {netip.MustParsePrefix("10.80.1.9/32")},
				"cidr_user":     {netip.MustParsePrefix("10.80.1.16/30")},
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		sendAndReadAssign := func(peer *testPeer, requests []AssignedAddress) []AssignedAddress {
			t.Helper()
			peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, requests))
			capsuleType, payload := peer.readCapsule(t)
			require.Equal(t, uint64(capsuleTypeAddressAssign), capsuleType)
			got, parseErr := parseAddresses(payload)
			require.NoError(t, parseErr)
			return got
		}

		// 1. Authenticated dynamic user initially gets .2 / ::2, then requests .8 -> switches atomically.
		peerB, initB, _ := connectTestPeer(t, server, "b")
		require.Equal(t, netip.MustParsePrefix("10.80.1.2/32"), initB[0].Prefix)
		got := sendAndReadAssign(peerB, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 0, Prefix: initB[1].Prefix},
		}, got)
		require.True(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.2")))

		// Idempotent request for own current .8 succeeds.
		got = sendAndReadAssign(peerB, []AssignedAddress{
			{RequestID: 2, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 2, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 0, Prefix: initB[1].Prefix},
		}, got)

		// 2. Anonymous session requests:
		//    - occupied .8 -> rejected
		//    - offline server-reserved .9 -> rejected
		//    - server self .1 -> rejected
		//    - network .0 / broadcast .255 / outside pool 10.80.2.8 -> rejected
		//    - stream stays open and subsequent valid request for freed .2 and fd00::12 succeeds!
		peerAnon, initAnon, _ := connectTestPeer(t, server, "")
		for i, badPrefix := range []string{
			"10.80.1.8/32",
			"10.80.1.9/32",
			"10.80.1.1/32",
			"10.80.1.0/32",
			"10.80.1.255/32",
			"10.80.2.8/32",
			"10.80.1.0/24",
		} {
			reqID := uint64(i + 1)
			resp := sendAndReadAssign(peerAnon, []AssignedAddress{
				{RequestID: reqID, Prefix: netip.MustParsePrefix(badPrefix)},
			})
			require.Equal(t, []AssignedAddress{
				{RequestID: 0, Prefix: initAnon[0].Prefix},
				{RequestID: 0, Prefix: initAnon[1].Prefix},
				{RequestID: reqID, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			}, resp, badPrefix)
		}
		// Stream is still open; anonymous peer can now adopt previously freed .2 and fd00::12.
		resp := sendAndReadAssign(peerAnon, []AssignedAddress{
			{RequestID: 20, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			{RequestID: 21, Prefix: netip.MustParsePrefix("fd00::12/128")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 20, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			{RequestID: 21, Prefix: netip.MustParsePrefix("fd00::12/128")},
		}, resp)
		require.True(t, server.Contains(netip.MustParseAddr("10.80.1.2")))
		require.True(t, server.Contains(netip.MustParseAddr("fd00::12")))

		// 3. Server-reserved user (IPv4 reserved .9/32, IPv6 dynamic) cannot switch IPv4 to .10,
		//    but CAN pick dynamic IPv6 fd00::9.
		peerRes, _, _ := connectTestPeer(t, server, "reserved_user")
		resp = sendAndReadAssign(peerRes, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.10/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("fd00::9/128")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("fd00::9/128")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		}, resp)

		// 3b. User with a multi-IP CIDR pool (10.80.1.16/30 -> .16..19) can switch within its own pool,
		//     cannot request outside its pool, and shared/anonymous users cannot claim any IP in its pool.
		peerCIDR, initCIDR, _ := connectTestPeer(t, server, "cidr_user")
		require.Equal(t, netip.MustParsePrefix("10.80.1.16/32"), initCIDR[0].Prefix)
		resp = sendAndReadAssign(peerCIDR, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.18/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.18/32")},
			{RequestID: 0, Prefix: initCIDR[1].Prefix},
		}, resp)
		resp = sendAndReadAssign(peerCIDR, []AssignedAddress{
			{RequestID: 2, Prefix: netip.MustParsePrefix("10.80.1.20/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.18/32")},
			{RequestID: 0, Prefix: initCIDR[1].Prefix},
			{RequestID: 2, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		}, resp)
		resp = sendAndReadAssign(peerAnon, []AssignedAddress{
			{RequestID: 23, Prefix: netip.MustParsePrefix("10.80.1.17/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::12/128")},
			{RequestID: 23, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		}, resp)
		peerCIDR.close()

		// 4. After peerB disconnects, .8 is NOT permanently reserved and peerAnon can adopt .8.
		peerB.close()
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		resp = sendAndReadAssign(peerAnon, []AssignedAddress{
			{RequestID: 22, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		})
		require.Equal(t, []AssignedAddress{
			{RequestID: 22, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::12/128")},
		}, resp)

		peerRes.close()
		peerAnon.close()
	})

	t.Run("duplicate_request_id_in_single_capsule_is_protocol_error", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer, _, _ := connectTestPeer(t, server, "b")
		peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
		}))
		// Server closes stream on malformed duplicate request ID without adopting .8 or .9.
		select {
		case <-peer.done:
		case <-time.After(3 * time.Second):
			t.Fatal("expected server to close session on duplicate request ID")
		}
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.9")))
	})

	t.Run("exhausted_family_recovers_on_explicit_request_and_updates_routes", func(t *testing.T) {
		// IPv4 /30 has only 1 usable address (.2); IPv6 /64 has plenty.
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.1/30"),
				netip.MustParsePrefix("fd00::1/64"),
			},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer1, init1, _ := connectTestPeer(t, server, "u1")
		require.Len(t, init1, 2)
		require.Equal(t, netip.MustParsePrefix("10.80.1.2/32"), init1[0].Prefix)

		// peer2 connects while IPv4 /30 is exhausted -> gets IPv6 only initially.
		peer2, init2, _ := connectTestPeer(t, server, "u2")
		require.Len(t, init2, 1)
		require.True(t, init2[0].Prefix.Addr().Is6())

		// peer1 disconnects, freeing 10.80.1.2.
		peer1.close()

		// peer2 explicitly requests 10.80.1.2/32 -> server adds IPv4 family and sends updated ROUTE_ADVERTISEMENT.
		peer2.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
		}))
		capType, payload := peer2.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
		got, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			{RequestID: 0, Prefix: init2[0].Prefix},
		}, got)

		capType, payload = peer2.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeRouteAdvertisement), capType)
		updatedRoutes, err := parseRoutes(payload)
		require.NoError(t, err)
		require.True(t, rangesContain(updatedRoutes, netip.MustParseAddr("10.80.1.1")))
		peer2.close()
	})

	t.Run("concurrent_race_for_same_requested_ip_only_one_wins", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			Handler: newTestServerHandler(t),
		})
		require.NoError(t, err)

		peer1, _, _ := connectTestPeer(t, server, "u1")
		peer2, _, _ := connectTestPeer(t, server, "u2")
		start := make(chan struct{})
		results := make(chan bool, 2)
		for _, p := range []*testPeer{peer1, peer2} {
			go func(peer *testPeer) {
				<-start
				peer.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				}))
				capType, payload := peer.readCapsule(t)
				if capType != capsuleTypeAddressAssign {
					results <- false
					return
				}
				got, parseErr := parseAddresses(payload)
				if parseErr != nil {
					results <- false
					return
				}
				won := false
				for _, entry := range got {
					if entry.RequestID == 1 && entry.Prefix == netip.MustParsePrefix("10.80.1.8/32") {
						won = true
					}
				}
				results <- won
			}(p)
		}
		close(start)
		r1, r2 := <-results, <-results
		require.NotEqual(t, r1, r2, "exactly one peer must win 10.80.1.8")
		peer1.close()
		peer2.close()
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.8")))
	})

	t.Run("online_client_selected_ip_protected_from_spoof_and_stale_queue_delivery", func(t *testing.T) {
		handler := newTestServerHandler(t)
		server, err := NewServer(ServerOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
			UserAllowedRoutes: map[string][]netip.Prefix{
				"c": {netip.MustParsePrefix("10.9.0.0/24")},
			},
			Handler: handler,
		})
		require.NoError(t, err)

		addrServer := netip.MustParseAddr("10.80.1.1")
		addrDot2 := netip.MustParseAddr("10.80.1.2")
		addrDot8 := netip.MustParseAddr("10.80.1.8")

		// Peer B initially gets .2. Capture its OutboundQueue handle for .2 BEFORE switching B to .8!
		peerB, initB, _ := connectTestPeer(t, server, "b")
		require.Equal(t, netip.MustParsePrefix("10.80.1.2/32"), initB[0].Prefix)
		pktToDot2 := buildTestIPv4UDP(addrServer, addrDot2, 1000, 9000, []byte("stale-for-dot2"))
		staleQueue := server.RouteOutbound(pktToDot2)
		require.NotNil(t, staleQueue)

		// Switch B from .2 -> .8.
		peerB.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		}))
		capType, payload := peerB.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
		got, err := parseAddresses(payload)
		require.NoError(t, err)
		require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, got)

		// Connect Peer C and let C claim .2 + advertise both server pool 10.80.1.0/24 and authorized LAN 10.9.0.0/24.
		peerC, _, _ := connectTestPeer(t, server, "c")
		peerC.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
		}))
		_, _ = peerC.readCapsule(t)
		advRanges, err := RangesFromPrefixes([]netip.Prefix{
			netip.MustParsePrefix("10.80.1.0/24"),
			netip.MustParsePrefix("10.9.0.0/24"),
		}, 0)
		require.NoError(t, err)
		peerC.writeCapsule(t, newRouteCapsule(advRanges))
		require.Eventually(t, func() bool {
			return server.Contains(netip.MustParseAddr("10.9.0.5"))
		}, 2*time.Second, 10*time.Millisecond)
		require.False(t, server.Contains(netip.MustParseAddr("10.80.1.99")))

		// Enqueue stale packet for .2 into B's old queue handle, followed by a valid packet for .8.
		// Dequeue authorization must drop the stale .2 packet and deliver ONLY the .8 packet to B!
		staleBuf := buf.NewSize(PacketHeadroom + len(pktToDot2))
		staleBuf.Resize(PacketHeadroom, 0)
		_, _ = staleBuf.Write(pktToDot2)
		staleQueue.WriteBuffers([]*buf.Buffer{staleBuf})

		pktToDot8 := buildTestIPv4UDP(addrServer, addrDot8, 1001, 9001, []byte("valid-for-dot8"))
		validBuf := buf.NewSize(PacketHeadroom + len(pktToDot8))
		validBuf.Resize(PacketHeadroom, 0)
		_, _ = validBuf.Write(pktToDot8)
		require.NoError(t, server.WritePacketBuffers([]*buf.Buffer{validBuf}, false))

		gotAtB := peerB.readDatagramPacket(t)
		_, dstAtB, _, valid := packetAddresses(gotAtB)
		require.True(t, valid)
		require.Equal(t, addrDot8, dstAtB, "B must NOT receive stale packet destined for old .2")

		// C cannot spoof B's online self-selected .8; session-directed ICMP source-policy reply returns to C!
		peerC.writeIPPacket(t, buildTestIPv4UDP(addrDot8, addrServer, 4000, 53, []byte("spoof-b")))
		icmpReply := peerC.readDatagramPacket(t)
		require.Equal(t, header.ICMPv4ProtocolNumber, header.IPv4(icmpReply).TransportProtocol())

		peerC.close()
		peerB.close()
	})
}

func TestServerPacketSerializationAcrossAddressSwitch(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		Handler: handler,
	})
	require.NoError(t, err)

	addrServer := netip.MustParseAddr("10.80.1.1")
	addrDot2 := netip.MustParseAddr("10.80.1.2")
	addrDot8 := netip.MustParseAddr("10.80.1.8")

	peerB, initB, _ := connectTestPeer(t, server, "b")
	require.Equal(t, netip.MustParsePrefix("10.80.1.2/32"), initB[0].Prefix)

	server.access.RLock()
	sessB := server.addresses[addrDot2]
	server.access.RUnlock()
	require.NotNil(t, sessB)

	// Hold sessB's stream writeAccess so a dequeued batch for .2 is paused right before write serialization.
	dequeued := make(chan struct{}, 1)
	handler.access.Lock()
	handler.onQueueDequeue = func() {
		select {
		case dequeued <- struct{}{}:
		default:
		}
	}
	handler.access.Unlock()
	sessB.writeAccess.Lock()

	pktToDot2 := buildTestIPv4UDP(addrServer, addrDot2, 1000, 9000, []byte("inflight-dot2"))
	staleBuf := buf.NewSize(PacketHeadroom + len(pktToDot2))
	staleBuf.Resize(PacketHeadroom, 0)
	_, _ = staleBuf.Write(pktToDot2)
	sessB.queue.WriteBuffers([]*buf.Buffer{staleBuf})

	// Wait deterministically until the OutboundQueue worker has dequeued staleBuf and is entering writePacketsFiltered.
	select {
	case <-dequeued:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OutboundQueue worker to dequeue staleBuf")
	}
	handler.access.Lock()
	handler.onQueueDequeue = nil
	handler.access.Unlock()

	// Switch sessB from .2 -> .8 atomically while the .2 packet is waiting for writeAccess.
	assigned, _, _, _, rejections := sessB.applyAddressRequests([]AssignedAddress{
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
	})
	require.Empty(t, rejections)
	require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, assigned)

	// Read ADDRESS_ASSIGN(.8) concurrently because net.Pipe() is unbuffered.
	assignReadCh := make(chan []AssignedAddress, 1)
	go func() {
		capType, payload := peerB.readCapsule(t)
		require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
		gotAssign, parseErr := parseAddresses(payload)
		require.NoError(t, parseErr)
		assignReadCh <- gotAssign
	}()

	// Write ADDRESS_ASSIGN(.8) directly to the stream while still holding writeAccess.
	assignCap := newAddressCapsule(capsuleTypeAddressAssign, assigned)
	_, err = sessB.stream.Write(assignCap.Bytes())
	assignCap.Release()
	require.NoError(t, err)

	gotAssign := <-assignReadCh
	require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}, gotAssign)

	// Complete another peer claiming .2 BEFORE unlocking sessB.writeAccess so the paused .2 worker runs
	// after both ADDRESS_ASSIGN(.8) and ownership transfer of .2 to peerC.
	peerC, _, _ := connectTestPeer(t, server, "c")
	peerC.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
		{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
	}))
	capTypeC, payloadC := peerC.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeAddressAssign), capTypeC)
	gotAssignC, err := parseAddresses(payloadC)
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")}}, gotAssignC)

	sessB.writeAccess.Unlock()

	// Send a sentinel packet to .8.

	pktToDot8 := buildTestIPv4UDP(addrServer, addrDot8, 1001, 9001, []byte("sentinel-dot8"))
	validBuf := buf.NewSize(PacketHeadroom + len(pktToDot8))
	validBuf.Resize(PacketHeadroom, 0)
	_, _ = validBuf.Write(pktToDot8)
	require.NoError(t, server.WritePacketBuffers([]*buf.Buffer{validBuf}, false))

	// First datagram received by peerB after ADDRESS_ASSIGN(.8) MUST be the .8 sentinel, NEVER the paused .2 packet!
	gotAtB := peerB.readDatagramPacket(t)
	_, dstAtB, _, valid := packetAddresses(gotAtB)
	require.True(t, valid)
	require.Equal(t, addrDot8, dstAtB, "paused .2 packet must be dropped inside write serialization after switch")

	peerC.close()
	peerB.close()
}

type gatedWriteStream struct {
	io.ReadWriteCloser
	gateAfterWrites int
	writes          int
	blocked         chan struct{}
	release         chan struct{}
	closed          chan struct{}
	mu              sync.Mutex
	signaled        bool
}

func (g *gatedWriteStream) Write(p []byte) (int, error) {
	g.mu.Lock()
	g.writes++
	shouldBlock := g.writes > g.gateAfterWrites
	if shouldBlock && !g.signaled {
		g.signaled = true
		close(g.blocked)
	}
	g.mu.Unlock()
	if shouldBlock {
		select {
		case <-g.release:
		case <-g.closed:
			return 0, net.ErrClosed
		}
	}
	return g.ReadWriteCloser.Write(p)
}

func (g *gatedWriteStream) Close() error {
	g.mu.Lock()
	select {
	case <-g.closed:
	default:
		close(g.closed)
	}
	g.mu.Unlock()
	return g.ReadWriteCloser.Close()
}

func TestServerICMPReplyBackpressureDoesNotStallReceiveLoop(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		Handler: handler,
	})
	require.NoError(t, err)

	serverRaw, clientConn := net.Pipe()
	gated := &gatedWriteStream{
		ReadWriteCloser: serverRaw,
		gateAfterWrites: 2, // allow initial ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT, block subsequent ICMP reply
		blocked:         make(chan struct{}),
		release:         make(chan struct{}),
		closed:          make(chan struct{}),
	}
	req := newTestTunnelRequest("", func() (io.ReadWriteCloser, error) {
		return gated, nil
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.NewTunnelRequest(auth.ContextWithUser(t.Context(), "u1"), req)
	}()
	peer := &testPeer{conn: clientConn, reader: std_bufio.NewReader(clientConn), done: done}
	defer func() {
		close(gated.release)
		peer.close()
	}()

	// Consume initial ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT.
	capType, payload := peer.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
	initAddrs, err := parseAddresses(payload)
	require.NoError(t, err)
	require.Len(t, initAddrs, 1)
	myAddr := initAddrs[0].Prefix.Addr()
	capType, _ = peer.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeRouteAdvertisement), capType)

	// Send a spoofed packet that triggers a session-directed ICMP error on replyQueue.
	peer.writeIPPacket(t, buildTestIPv4UDP(netip.MustParseAddr("10.80.1.99"), netip.MustParseAddr("10.80.1.1"), 4000, 53, []byte("spoof")))
	select {
	case <-gated.blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("expected replyQueue ICMP writer to hit backpressure gate")
	}

	// While the ICMP reply writer is still blocked, the receive loop must remain unblocked and forward valid inbound traffic.
	validPkt := buildTestIPv4UDP(myAddr, netip.MustParseAddr("10.80.1.1"), 4001, 53, []byte("after-blocked-icmp"))
	peer.writeIPPacket(t, validPkt)
	select {
	case got := <-handler.inboundCh:
		src, dst, _, valid := packetAddresses(got)
		require.True(t, valid)
		require.Equal(t, myAddr, src)
		require.Equal(t, netip.MustParseAddr("10.80.1.1"), dst)
	case <-time.After(2 * time.Second):
		t.Fatal("receive loop stalled while ICMP reply writer was blocked")
	}
}

func TestServerOverlappingRouteAdvertisementAuthOwnership(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"alice": {netip.MustParsePrefix("198.51.100.0/24")},
			"bob":   {netip.MustParsePrefix("198.51.100.0/24")},
		},
		Handler: handler,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, server.Close())
	})

	alice, aliceAssigned, _ := connectTestPeer(t, server, "alice")
	bob, bobAssigned, _ := connectTestPeer(t, server, "bob")
	require.Len(t, aliceAssigned, 1)
	require.Len(t, bobAssigned, 1)
	require.Equal(t, "alice", server.AuthenticatedUsername(aliceAssigned[0].Prefix.Addr()))
	require.Equal(t, "bob", server.AuthenticatedUsername(bobAssigned[0].Prefix.Addr()))

	overlapSrc := netip.MustParseAddr("198.51.100.10")
	dst := netip.MustParseAddr("203.0.113.5")
	overlapRange := []AddressRange{{
		Start: netip.MustParseAddr("198.51.100.0"),
		End:   netip.MustParseAddr("198.51.100.255"),
	}}

	// 1. Alice advertises 198.51.100.0/24 -> Alice owns overlapSrc and her packet reaches the device.
	alice.writeCapsule(t, newRouteCapsule(overlapRange))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapSrc) == "alice"
	}, 2*time.Second, 10*time.Millisecond)

	alice.writeIPPacket(t, buildTestIPv4UDP(overlapSrc, dst, 40001, 53, []byte("from-alice")))
	select {
	case pkt := <-handler.inboundCh:
		src, _, _, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, overlapSrc, src)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for alice packet")
	}

	// 2. Bob advertises overlapping 198.51.100.0/24 -> Bob becomes the sole active owner.
	bob.writeCapsule(t, newRouteCapsule(overlapRange))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapSrc) == "bob"
	}, 2*time.Second, 10*time.Millisecond)

	// Alice must now be rejected with ICMP Source Policy instead of injecting packets attributed to Bob.
	alice.writeIPPacket(t, buildTestIPv4UDP(overlapSrc, dst, 40002, 53, []byte("spoof-as-bob")))
	icmpReply := alice.readDatagramPacket(t)
	require.True(t, len(icmpReply) >= 28 && icmpReply[9] == uint8(header.ICMPv4ProtocolNumber))
	select {
	case pkt := <-handler.inboundCh:
		t.Fatalf("non-owner alice packet unexpectedly reached device: %x", pkt)
	case <-time.After(50 * time.Millisecond):
	}

	// Bob is accepted as the active owner.
	bob.writeIPPacket(t, buildTestIPv4UDP(overlapSrc, dst, 40003, 53, []byte("from-bob")))
	select {
	case pkt := <-handler.inboundCh:
		src, _, _, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, overlapSrc, src)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bob packet")
	}

	// 3. Bob withdraws his route advertisement -> ownership reverts to Alice.
	bob.writeCapsule(t, newRouteCapsule(nil))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapSrc) == "alice"
	}, 2*time.Second, 10*time.Millisecond)

	alice.writeIPPacket(t, buildTestIPv4UDP(overlapSrc, dst, 40004, 53, []byte("alice-restored")))
	select {
	case pkt := <-handler.inboundCh:
		src, _, _, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, overlapSrc, src)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for restored alice packet")
	}

	// 4. Online address reallocation updates AuthenticatedUsername atomically.
	newAliceAddr := netip.MustParseAddr("10.80.1.50")
	oldAliceAddr := aliceAssigned[0].Prefix.Addr()
	alice.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{{
		RequestID: 1,
		Prefix:    netip.PrefixFrom(newAliceAddr, 32),
	}}))
	capType, payload := alice.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
	reassigned, err := parseAddresses(payload)
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.PrefixFrom(newAliceAddr, 32)}}, reassigned)
	require.Equal(t, "", server.AuthenticatedUsername(oldAliceAddr))
	require.Equal(t, "alice", server.AuthenticatedUsername(newAliceAddr))
}

func buildTestIPv4TCP(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	totalLen := 20 + 20
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = uint8(header.TCPProtocolNumber)
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	ipHdr := header.IPv4(pkt)
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 5 << 4 // data offset = 20 bytes
	pkt[33] = 0x02   // SYN
	return pkt
}

func TestServerCrossProtocolOverlappingRouteOwnership(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"alice": {netip.MustParsePrefix("198.51.100.0/24")},
			"bob":   {netip.MustParsePrefix("198.51.100.0/24")},
		},
		Handler: handler,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, server.Close())
	})

	alice, _, _ := connectTestPeer(t, server, "alice")
	bob, bobAssigned, _ := connectTestPeer(t, server, "bob")
	require.Len(t, bobAssigned, 1)

	overlapAddr := netip.MustParseAddr("198.51.100.10")
	remoteAddr := netip.MustParseAddr("203.0.113.5")
	tcpOutbound := buildTestIPv4TCP(remoteAddr, overlapAddr, 443, 50001)
	udpOutbound := buildTestIPv4UDP(remoteAddr, overlapAddr, 53, 50002, []byte("out-udp"))

	// 1. Alice advertises TCP-only route for 198.51.100.0/24.
	alice.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start:    netip.MustParseAddr("198.51.100.0"),
		End:      netip.MustParseAddr("198.51.100.255"),
		Protocol: uint8(header.TCPProtocolNumber),
	}}))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapAddr) == "alice"
	}, 2*time.Second, 10*time.Millisecond)
	require.NotNil(t, server.RouteOutbound(tcpOutbound))
	require.Nil(t, server.RouteOutbound(udpOutbound))

	// 2. Bob advertises UDP-only route for the same 198.51.100.0/24 range.
	// Bob becomes the address-level owner: UDP routes to Bob, while TCP must NOT
	// route to Alice because Alice's return TCP traffic fails source policy.
	bob.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start:    netip.MustParseAddr("198.51.100.0"),
		End:      netip.MustParseAddr("198.51.100.255"),
		Protocol: uint8(header.UDPProtocolNumber),
	}}))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapAddr) == "bob"
	}, 2*time.Second, 10*time.Millisecond)
	require.Nil(t, server.RouteOutbound(tcpOutbound), "outbound TCP must not route to non-owner Alice")
	require.NotNil(t, server.RouteOutbound(udpOutbound), "outbound UDP must route to owner Bob")

	// Alice's TCP reply is rejected by source policy while Bob's UDP packet succeeds.
	alice.writeIPPacket(t, buildTestIPv4TCP(overlapAddr, remoteAddr, 50001, 443))
	icmpReply := alice.readDatagramPacket(t)
	require.True(t, len(icmpReply) >= 28 && icmpReply[9] == uint8(header.ICMPv4ProtocolNumber))
	bob.writeIPPacket(t, buildTestIPv4UDP(overlapAddr, remoteAddr, 50002, 53, []byte("from-bob-udp")))
	select {
	case pkt := <-handler.inboundCh:
		src, _, proto, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, overlapAddr, src)
		require.Equal(t, uint8(header.UDPProtocolNumber), proto)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bob UDP packet")
	}

	// 3. Bob withdraws his advertisement -> ownership and TCP reachability revert to Alice.
	bob.writeCapsule(t, newRouteCapsule(nil))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(overlapAddr) == "alice"
	}, 2*time.Second, 10*time.Millisecond)
	require.NotNil(t, server.RouteOutbound(tcpOutbound))
	require.Nil(t, server.RouteOutbound(udpOutbound))
	alice.writeIPPacket(t, buildTestIPv4TCP(overlapAddr, remoteAddr, 50003, 443))
	select {
	case pkt := <-handler.inboundCh:
		src, _, proto, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, overlapAddr, src)
		require.Equal(t, uint8(header.TCPProtocolNumber), proto)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for restored alice TCP packet")
	}

	// 4. Reallocating Bob's assigned IP updates both TCP and UDP outbound routing atomically.
	oldBobAddr := bobAssigned[0].Prefix.Addr()
	newBobAddr := netip.MustParseAddr("10.80.1.60")
	bob.writeCapsule(t, newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{{
		RequestID: 1,
		Prefix:    netip.PrefixFrom(newBobAddr, 32),
	}}))
	capType, payload := bob.readCapsule(t)
	require.Equal(t, uint64(capsuleTypeAddressAssign), capType)
	reassigned, err := parseAddresses(payload)
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{{RequestID: 1, Prefix: netip.PrefixFrom(newBobAddr, 32)}}, reassigned)
	require.Nil(t, server.RouteOutbound(buildTestIPv4TCP(remoteAddr, oldBobAddr, 443, 50004)))
	require.NotNil(t, server.RouteOutbound(buildTestIPv4TCP(remoteAddr, newBobAddr, 443, 50004)))
	require.NotNil(t, server.RouteOutbound(buildTestIPv4UDP(remoteAddr, newBobAddr, 53, 50005, []byte("to-bob"))))
	require.Equal(t, "bob", server.AuthenticatedUsername(newBobAddr))
}

func TestServerSameUserMultiSessionPerProtocolRouting(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"alice": {netip.MustParsePrefix("198.51.100.0/24")},
		},
		Handler: handler,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, server.Close())
	})

	aliceTCP, _, _ := connectTestPeer(t, server, "alice")
	aliceUDP, _, _ := connectTestPeer(t, server, "alice")
	unauth, _, _ := connectTestPeer(t, server, "charlie")

	lanAddr := netip.MustParseAddr("198.51.100.10")
	remoteAddr := netip.MustParseAddr("203.0.113.5")

	// Unauthorized user cannot advertise 198.51.100.0/24.
	unauth.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start: netip.MustParseAddr("198.51.100.0"),
		End:   netip.MustParseAddr("198.51.100.255"),
	}}))
	time.Sleep(50 * time.Millisecond)
	require.False(t, server.Contains(lanAddr))

	// Same user advertises TCP on session 1 and UDP on session 2 for the same authorized prefix.
	aliceTCP.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start:    netip.MustParseAddr("198.51.100.0"),
		End:      netip.MustParseAddr("198.51.100.255"),
		Protocol: uint8(header.TCPProtocolNumber),
	}}))
	aliceUDP.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start:    netip.MustParseAddr("198.51.100.0"),
		End:      netip.MustParseAddr("198.51.100.255"),
		Protocol: uint8(header.UDPProtocolNumber),
	}}))
	require.Eventually(t, func() bool {
		return server.RouteOutbound(buildTestIPv4TCP(remoteAddr, lanAddr, 443, 50001)) != nil &&
			server.RouteOutbound(buildTestIPv4UDP(remoteAddr, lanAddr, 53, 50002, []byte("u"))) != nil
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, "alice", server.AuthenticatedUsername(lanAddr))
	require.True(t, server.ContainsRoute(lanAddr, uint8(header.TCPProtocolNumber)))
	require.True(t, server.ContainsRoute(lanAddr, uint8(header.UDPProtocolNumber)))
	require.False(t, server.ContainsRoute(lanAddr, 0))

	// Both sessions can send packets matching their own protocol without shadowing each other.
	aliceTCP.writeIPPacket(t, buildTestIPv4TCP(lanAddr, remoteAddr, 50001, 443))
	select {
	case pkt := <-handler.inboundCh:
		src, _, proto, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, lanAddr, src)
		require.Equal(t, uint8(header.TCPProtocolNumber), proto)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for alice TCP session packet")
	}

	aliceUDP.writeIPPacket(t, buildTestIPv4UDP(lanAddr, remoteAddr, 50002, 53, []byte("from-alice-udp")))
	select {
	case pkt := <-handler.inboundCh:
		src, _, proto, ok := packetAddresses(pkt)
		require.True(t, ok)
		require.Equal(t, lanAddr, src)
		require.Equal(t, uint8(header.UDPProtocolNumber), proto)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for alice UDP session packet")
	}
}

func TestServerContainsRouteProtocolFiltering(t *testing.T) {
	handler := newTestServerHandler(t)
	server, err := NewServer(ServerOptions{
		Context: t.Context(),
		Logger:  logger.NOP(),
		Address: []netip.Prefix{
			netip.MustParsePrefix("10.80.1.1/24"),
			netip.MustParsePrefix("fd00::1/64"),
		},
		UserAddressPools: map[string][]netip.Prefix{
			"reserved": {netip.MustParsePrefix("10.80.1.8/32")},
		},
		UserAllowedRoutes: map[string][]netip.Prefix{
			"client": {
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("2001:db8::/120"),
			},
			"client2": {
				netip.MustParsePrefix("192.0.2.0/24"),
			},
		},
		Handler: handler,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, server.Close())
	})

	peer, assigned, _ := connectTestPeer(t, server, "client")
	require.Len(t, assigned, 2)
	assignedV4 := assigned[0].Prefix.Addr()
	assignedV6 := assigned[1].Prefix.Addr()

	peer.writeCapsule(t, newRouteCapsule([]AddressRange{
		{
			Start:    netip.MustParseAddr("198.51.100.0"),
			End:      netip.MustParseAddr("198.51.100.255"),
			Protocol: 0,
		},
		{
			Start:    netip.MustParseAddr("192.0.2.0"),
			End:      netip.MustParseAddr("192.0.2.255"),
			Protocol: uint8(header.TCPProtocolNumber),
		},
		{
			Start:    netip.MustParseAddr("2001:db8::"),
			End:      netip.MustParseAddr("2001:db8::ff"),
			Protocol: uint8(header.UDPProtocolNumber),
		},
	}))

	anyProtoAddr := netip.MustParseAddr("198.51.100.10")
	tcpOnlyAddr := netip.MustParseAddr("192.0.2.10")
	udpOnlyV6Addr := netip.MustParseAddr("2001:db8::10")
	reservedAddr := netip.MustParseAddr("10.80.1.8")
	serverSelfV4 := netip.MustParseAddr("10.80.1.1")
	serverSelfV6 := netip.MustParseAddr("fd00::1")

	require.Eventually(t, func() bool {
		return server.ContainsRoute(anyProtoAddr, 0)
	}, 2*time.Second, 10*time.Millisecond)

	// Online assigned addresses match regardless of protocol.
	for _, assignedAddr := range []netip.Addr{assignedV4, assignedV6} {
		require.True(t, server.ContainsRoute(assignedAddr, 0))
		require.True(t, server.ContainsRoute(assignedAddr, uint8(header.TCPProtocolNumber)))
		require.True(t, server.ContainsRoute(assignedAddr, uint8(header.UDPProtocolNumber)))
		require.True(t, server.ContainsRoute(assignedAddr, uint8(header.ICMPv4ProtocolNumber)))
		require.True(t, server.ContainsRoute(assignedAddr, uint8(header.ICMPv6ProtocolNumber)))
	}

	// Server self addresses and offline reserved addresses never match.
	for _, excluded := range []netip.Addr{serverSelfV4, serverSelfV6, reservedAddr} {
		require.False(t, server.ContainsRoute(excluded, 0))
		require.False(t, server.ContainsRoute(excluded, uint8(header.TCPProtocolNumber)))
	}

	// Wildcard protocol route matches all protocols and unknown protocol 0.
	require.True(t, server.ContainsRoute(anyProtoAddr, 0))
	require.True(t, server.ContainsRoute(anyProtoAddr, uint8(header.TCPProtocolNumber)))
	require.True(t, server.ContainsRoute(anyProtoAddr, uint8(header.UDPProtocolNumber)))
	require.True(t, server.ContainsRoute(anyProtoAddr, uint8(header.ICMPv4ProtocolNumber)))

	// TCP-only peer route enforces protocol in ContainsRoute while Contains stays protocol-agnostic.
	require.True(t, server.Contains(tcpOnlyAddr))
	require.True(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.TCPProtocolNumber)))
	require.True(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.ICMPv4ProtocolNumber)))
	require.False(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.UDPProtocolNumber)))
	require.False(t, server.ContainsRoute(tcpOnlyAddr, 0))

	// UDP-only IPv6 peer route enforces protocol and still allows ICMPv6 control traffic.
	require.True(t, server.Contains(udpOnlyV6Addr))
	require.True(t, server.ContainsRoute(udpOnlyV6Addr, uint8(header.UDPProtocolNumber)))
	require.True(t, server.ContainsRoute(udpOnlyV6Addr, uint8(header.ICMPv6ProtocolNumber)))
	require.False(t, server.ContainsRoute(udpOnlyV6Addr, uint8(header.TCPProtocolNumber)))
	require.False(t, server.ContainsRoute(udpOnlyV6Addr, 0))

	// Cross-protocol overlap: a newer UDP advertisement on peer2 takes ownership of tcpOnlyAddr,
	// so ContainsRoute(tcpOnlyAddr, TCP) drops to false until peer2 withdraws or closes.
	peer2, _, _ := connectTestPeer(t, server, "client2")
	peer2.writeCapsule(t, newRouteCapsule([]AddressRange{{
		Start:    netip.MustParseAddr("192.0.2.0"),
		End:      netip.MustParseAddr("192.0.2.255"),
		Protocol: uint8(header.UDPProtocolNumber),
	}}))
	require.Eventually(t, func() bool {
		return server.AuthenticatedUsername(tcpOnlyAddr) == "client2"
	}, 2*time.Second, 10*time.Millisecond)
	require.False(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.TCPProtocolNumber)))
	require.True(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.UDPProtocolNumber)))

	peer2.close()
	require.True(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.TCPProtocolNumber)))
	require.False(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.UDPProtocolNumber)))

	peer.close()
	require.False(t, server.ContainsRoute(assignedV4, uint8(header.TCPProtocolNumber)))
	require.False(t, server.ContainsRoute(anyProtoAddr, 0))
	require.False(t, server.ContainsRoute(tcpOnlyAddr, uint8(header.TCPProtocolNumber)))
	require.False(t, server.ContainsRoute(udpOnlyV6Addr, uint8(header.UDPProtocolNumber)))
}
