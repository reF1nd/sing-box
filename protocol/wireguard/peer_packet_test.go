package wireguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type memoryPacket struct {
	data []byte
	addr net.Addr
}

type memoryTestPacketConn struct {
	localAddr netip.AddrPort
	mu        sync.Mutex
	closed    bool
	incoming  chan memoryPacket
	sent      []memoryPacket
	writeErr  error
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newMemoryTestPacketConn(local netip.AddrPort) *memoryTestPacketConn {
	return &memoryTestPacketConn{
		localAddr: local,
		incoming:  make(chan memoryPacket, 64),
		closedCh:  make(chan struct{}),
	}
}

func (c *memoryTestPacketConn) inject(from netip.AddrPort, payload []byte) {
	c.incoming <- memoryPacket{
		data: bytes.Clone(payload),
		addr: net.UDPAddrFromAddrPort(from),
	}
}

func (c *memoryTestPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.incoming:
		return copy(p, pkt.data), pkt.addr, nil
	case <-c.closedCh:
		return 0, nil, net.ErrClosed
	}
}

func (c *memoryTestPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.sent = append(c.sent, memoryPacket{data: bytes.Clone(p), addr: addr})
	return len(p), nil
}

func (c *memoryTestPacketConn) sentSnapshot() []memoryPacket {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]memoryPacket, len(c.sent))
	copy(out, c.sent)
	return out
}

func (c *memoryTestPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		close(c.closedCh)
	})
	return nil
}

func (c *memoryTestPacketConn) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(c.localAddr) }
func (c *memoryTestPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryTestPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryTestPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memoryTestPacketConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

type multiSocketTestDevice struct {
	noopTestDevice
	mu         sync.Mutex
	sockets4   []*memoryTestPacketConn
	sockets6   []*memoryTestPacketConn
	nextPort   uint16
	listenErr4 error
	listenErr6 error
	local4     netip.Addr
	local6     netip.Addr
	createCnt  atomic.Int32
}

func newMultiSocketTestDevice(basePort uint16) *multiSocketTestDevice {
	return &multiSocketTestDevice{
		nextPort: basePort,
		local4:   netip.MustParseAddr("10.77.0.1"),
		local6:   netip.MustParseAddr("fd77::1"),
	}
}

func (d *multiSocketTestDevice) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	is6 := destination.IsIP() && destination.Addr.Unmap().Is6()
	if is6 && d.listenErr6 != nil {
		return nil, d.listenErr6
	}
	if !is6 && d.listenErr4 != nil {
		return nil, d.listenErr4
	}
	port := d.nextPort
	d.nextPort++
	d.createCnt.Add(1)
	if is6 {
		s := newMemoryTestPacketConn(netip.AddrPortFrom(d.local6, port))
		d.sockets6 = append(d.sockets6, s)
		return s, nil
	}
	s := newMemoryTestPacketConn(netip.AddrPortFrom(d.local4, port))
	d.sockets4 = append(d.sockets4, s)
	return s, nil
}

func TestPeerPacketConnMultiDestinationDynamicRoutingAndLifecycle(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(42000)
	peerBDev := newMultiSocketTestDevice(43000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	// Dial via peer B with initial target in B's prefix (10.2.0.5:53 -> main4).
	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	defer pc.Close()

	// Ensure no Upstream / offload bypasses are exposed.
	_, hasUpstream := any(pc).(common.WithUpstream)
	require.False(t, hasUpstream)
	_, hasBatch := any(pc).(N.PacketBatchWriteCreator)
	require.False(t, hasBatch)
	_, hasReaderReplace := any(pc).(N.ReaderWithUpstream)
	require.False(t, hasReaderReplace)
	_, hasWriterReplace := any(pc).(N.WriterWithUpstream)
	require.False(t, hasWriterReplace)

	require.Len(t, mainDev.sockets4, 1)
	require.Empty(t, peerBDev.sockets4)

	// 1. Write to B's own allowed prefix -> main4; write to C's prefix (10.1.2.3) -> peer4; write to IPv6 public -> peer6; write to B's IPv6 -> main6.
	_, err = pc.WriteTo([]byte("to-b-v4"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.2.0.5:53")))
	require.NoError(t, err)

	_, err = pc.WriteTo([]byte("to-c-via-b"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.1.2.3:53")))
	require.NoError(t, err)

	bufV6Peer := buf.NewPacket()
	_, _ = bufV6Peer.Write([]byte("to-pub-v6"))
	require.NoError(t, pc.WritePacket(bufV6Peer, M.ParseSocksaddr("[2606:4700::1]:443")))

	bufV6Main := buf.NewPacket()
	_, _ = bufV6Main.Write([]byte("to-b-v6"))
	require.NoError(t, pc.WritePacket(bufV6Main, M.ParseSocksaddr("[fd00:2::5]:53")))

	// Large packet (4096 bytes) and zero-length UDP datagram.
	bigPayload := bytes.Repeat([]byte{0x5a}, 4096)
	_, err = pc.WriteTo(bigPayload, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
	require.NoError(t, err)
	_, err = pc.WriteTo(nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
	require.NoError(t, err)

	// Verify exact socket placement and socket reuse within each (path, family).
	require.Len(t, mainDev.sockets4, 1)
	require.Len(t, mainDev.sockets6, 1)
	require.Len(t, peerBDev.sockets4, 1)
	require.Len(t, peerBDev.sockets6, 1)

	require.Len(t, mainDev.sockets4[0].sentSnapshot(), 1)
	require.Equal(t, []byte("to-b-v4"), mainDev.sockets4[0].sentSnapshot()[0].data)
	require.Len(t, mainDev.sockets6[0].sentSnapshot(), 1)
	require.Equal(t, []byte("to-b-v6"), mainDev.sockets6[0].sentSnapshot()[0].data)
	require.Len(t, peerBDev.sockets4[0].sentSnapshot(), 3)
	require.Equal(t, []byte("to-c-via-b"), peerBDev.sockets4[0].sentSnapshot()[0].data)
	require.Equal(t, bigPayload, peerBDev.sockets4[0].sentSnapshot()[1].data)
	require.Empty(t, peerBDev.sockets4[0].sentSnapshot()[2].data)
	require.Len(t, peerBDev.sockets6[0].sentSnapshot(), 1)
	require.Equal(t, []byte("to-pub-v6"), peerBDev.sockets6[0].sentSnapshot()[0].data)

	// 2. Replies from both main and peer stacks arrive with exact source addresses.
	peerBDev.sockets4[0].inject(netip.MustParseAddrPort("10.1.2.3:53"), []byte("from-c-via-b"))
	peerBDev.sockets4[0].inject(netip.MustParseAddrPort("1.1.1.1:443"), bigPayload)
	peerBDev.sockets4[0].inject(netip.MustParseAddrPort("1.1.1.1:443"), nil)
	mainDev.sockets4[0].inject(netip.MustParseAddrPort("10.2.0.5:53"), []byte("from-b-v4"))
	peerBDev.sockets6[0].inject(netip.MustParseAddrPort("[2606:4700::1]:443"), []byte("from-pub-v6"))

	got := make(map[string][]byte)
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(2*time.Second)))
	for range 5 {
		p := make([]byte, 8192)
		n, src, readErr := pc.ReadFrom(p)
		require.NoError(t, readErr)
		key := src.String()
		if len(p[:n]) == 0 {
			key += "/zero"
		}
		got[key] = bytes.Clone(p[:n])
	}
	require.Equal(t, []byte("from-c-via-b"), got["10.1.2.3:53"])
	require.Equal(t, bigPayload, got["1.1.1.1:443"])
	require.Empty(t, got["1.1.1.1:443/zero"])
	require.Equal(t, []byte("from-b-v4"), got["10.2.0.5:53"])
	require.Equal(t, []byte("from-pub-v6"), got["[2606:4700::1]:443"])

	// 3. Read deadline timeout and reset allows subsequent reads.
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, _, err = pc.ReadFrom(make([]byte, 64))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	require.NoError(t, pc.SetReadDeadline(time.Time{}))
	mainDev.sockets4[0].inject(netip.MustParseAddrPort("10.2.0.5:53"), []byte("after-reset"))
	rb := buf.NewPacket()
	defer rb.Release()
	src, err := pc.ReadPacket(rb)
	require.NoError(t, err)
	require.Equal(t, "10.2.0.5:53", src.String())
	require.Equal(t, []byte("after-reset"), rb.Bytes())

	// 4. Invalid destinations (zero port / local address / domain) are rejected cleanly.
	_, err = pc.WriteTo([]byte("bad"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.2.0.5:0")))
	require.Error(t, err)
	_, err = pc.WriteTo([]byte("local"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.77.0.1:53")))
	require.Error(t, err)
	badBuf := buf.NewPacket()
	_, _ = badBuf.Write([]byte("bad"))
	require.Error(t, pc.WritePacket(badBuf, M.ParseSocksaddr("example.com:53")))
}

func TestPeerPacketConnConcurrentLazyCreateAndEndpointClose(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(44000)
	peerBDev := newMultiSocketTestDevice(45000)
	peerBDev.listenErr6 = errors.New("ipv6 unavailable")
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	// Start with an unspecified destination (lazy initial slot).
	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.Socksaddr{})
	require.NoError(t, err)

	// Concurrent first writes to peer4 must create only a single underlying socket.
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, writeErr := pc.WriteTo([]byte("concurrent"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53")))
			require.NoError(t, writeErr)
		})
	}
	wg.Wait()
	require.Equal(t, int32(1), peerBDev.createCnt.Load())

	// Failing IPv6 creation must not poison existing IPv4 slot.
	_, err = pc.WriteTo([]byte("v6-fail"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700::1]:53")))
	require.ErrorContains(t, err, "ipv6 unavailable")
	_, err = pc.WriteTo([]byte("v4-still-ok"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53")))
	require.NoError(t, err)

	// Fill read queue past capacity, block a reader, and close via Endpoint.close() -> must unblock without deadlock.
	for range peerPacketReadQueueSize + 32 {
		peerBDev.sockets4[0].inject(netip.MustParseAddrPort("1.1.1.1:53"), []byte("flood"))
	}
	time.Sleep(20 * time.Millisecond)

	// Open a second conn that only opens main4 and verify Endpoint.close closes it too.
	pcMainOnly, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	readDone := make(chan error, 1)
	go func() {
		_, _, readErr := pcMainOnly.ReadFrom(make([]byte, 64))
		readDone <- readErr
	}()
	time.Sleep(10 * time.Millisecond)

	require.NoError(t, ep.close())
	select {
	case readErr := <-readDone:
		require.ErrorIs(t, readErr, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("Endpoint.close did not unblock blocked peerPacketConn reader")
	}
	require.True(t, mainDev.sockets4[0].isClosed())
	require.True(t, peerBDev.sockets4[0].isClosed())
	// Idempotent Close.
	require.NoError(t, pc.Close())
	require.NoError(t, pcMainOnly.Close())
}

func TestPeerPacketConnDomainListenViaPeerOutbound(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, func(_ context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
		require.Equal(t, "svc.example", domain)
		return []netip.Addr{netip.MustParseAddr("10.2.0.5")}, nil
	})
	mainDev := newMultiSocketTestDevice(46000)
	peerBDev := newMultiSocketTestDevice(47000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	outB, err := ep.DeriveOutbound(json.RawMessage(`{"peer":"b"}`))
	require.NoError(t, err)
	pc, err := outB.ListenPacket(t.Context(), M.ParseSocksaddr("svc.example:53"))
	require.NoError(t, err)
	defer pc.Close()

	// Initial domain resolves to 10.2.0.5 (main4); writing to svc.example:53 goes to main4,
	// while writing to another IP 1.1.1.1:53 re-routes dynamically to peer4.
	_, err = pc.WriteTo([]byte("q1"), M.ParseSocksaddr("svc.example:53"))
	require.NoError(t, err)
	_, err = pc.WriteTo([]byte("q2"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53")))
	require.NoError(t, err)
	require.Len(t, mainDev.sockets4, 1)
	require.Len(t, peerBDev.sockets4, 1)
	require.Len(t, peerBDev.sockets4[0].sentSnapshot(), 1)

	// Local address write is dropped silently by outer WrapRemotePacketConn without reaching inner socket.
	_, err = pc.WriteTo([]byte("self"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.77.0.1:53")))
	require.NoError(t, err)
	require.Len(t, mainDev.sockets4[0].sentSnapshot(), 1)
}

func TestPeerPacketConnLargePacketNoSilentTruncationAndWaitRead(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(48000)
	peerBDev := newMultiSocketTestDevice(49000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	defer pc.Close()

	// Send to 1.1.1.1:443 to authorize peer4 socket.
	_, err = pc.WriteTo([]byte("q"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
	require.NoError(t, err)

	// 1. ReadPacket with undersized buffer must return io.ErrShortBuffer instead of silently truncating.
	large := bytes.Repeat([]byte{0xab}, 20*1024)
	peerBDev.sockets4[0].inject(netip.MustParseAddrPort("1.1.1.1:443"), large)
	smallBuf := buf.NewSize(4096)
	defer smallBuf.Release()
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(2*time.Second)))
	src, err := pc.ReadPacket(smallBuf)
	require.ErrorIs(t, err, io.ErrShortBuffer)
	require.Equal(t, "1.1.1.1:443", src.String())

	// 2. PacketReadWaiter (used by bufio.CopyPacket even under low_memory) delivers full 20 KiB datagram cleanly.
	peerBDev.sockets4[0].inject(netip.MustParseAddrPort("1.1.1.1:443"), large)
	pc.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 16, RearHeadroom: 8})
	gotBuf, gotSrc, err := pc.WaitReadPacket()
	require.NoError(t, err)
	defer gotBuf.Release()
	require.Equal(t, "1.1.1.1:443", gotSrc.String())
	require.Equal(t, large, gotBuf.Bytes())
	require.GreaterOrEqual(t, gotBuf.Start(), 16)
	require.GreaterOrEqual(t, gotBuf.FreeLen(), 8)
	_ = bufio.NewPacketConn(pc)
}

func TestPeerPacketConnExpiredReadDeadlineOverridesQueuedPackets(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(50000)
	ep.device = mainDev

	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	defer pc.Close()

	mainDev.sockets4[0].inject(netip.MustParseAddrPort("10.2.0.5:53"), []byte("queued-1"))
	require.Eventually(t, func() bool {
		return len(pc.readQueue) == 1
	}, 2*time.Second, time.Millisecond)

	// Already expired deadline must fail even though readQueue is non-empty.
	require.NoError(t, pc.SetReadDeadline(time.Now().Add(-time.Second)))
	_, _, err = pc.ReadFrom(make([]byte, 64))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	// Clearing read deadline allows reading the queued packet.
	require.NoError(t, pc.SetReadDeadline(time.Time{}))
	p := make([]byte, 64)
	n, src, err := pc.ReadFrom(p)
	require.NoError(t, err)
	require.Equal(t, "10.2.0.5:53", src.String())
	require.Equal(t, []byte("queued-1"), p[:n])
}

func TestPeerPacketConnUnderlyingSocketCloseUnblocksReaderAndClosesPeer(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(51000)
	peerBDev := newMultiSocketTestDevice(52000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	defer pc.Close()
	_, err = pc.WriteTo([]byte("q"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
	require.NoError(t, err)
	require.Len(t, mainDev.sockets4, 1)
	require.Len(t, peerBDev.sockets4, 1)

	readErrCh := make(chan error, 1)
	go func() {
		_, _, readErr := pc.ReadFrom(make([]byte, 64))
		readErrCh <- readErr
	}()
	time.Sleep(15 * time.Millisecond)

	// Simulate ResetNetwork() closing the underlying system/main socket independently.
	require.NoError(t, mainDev.sockets4[0].Close())

	select {
	case readErr := <-readErrCh:
		require.ErrorIs(t, readErr, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("independent closure of underlying socket left logical ReadFrom blocked")
	}
	require.Eventually(t, func() bool {
		return peerBDev.sockets4[0].isClosed()
	}, 2*time.Second, 5*time.Millisecond, "logical conn close must clean up remaining peer slots too")

	// Writing after underlying socket failure + logical close must return immediately without self-deadlocking.
	_, err = pc.WriteTo([]byte("after-reset"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.2.0.5:53")))
	require.ErrorIs(t, err, net.ErrClosed)
	bAfter := buf.NewPacket()
	_, _ = bAfter.Write([]byte("after-reset"))
	require.ErrorIs(t, pc.WritePacket(bAfter, M.ParseSocksaddr("1.1.1.1:443")), net.ErrClosed)
}

func TestPeerPacketConnWriteAfterAndConcurrentWithCloseNoDeadlock(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	mainDev := newMultiSocketTestDevice(55000)
	peerBDev := newMultiSocketTestDevice(56000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	// 1. Explicit Close followed immediately by WriteTo and WritePacket must return net.ErrClosed without deadlocking.
	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	require.NoError(t, pc.Close())

	_, err = pc.WriteTo([]byte("closed-write-to"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.2.0.5:53")))
	require.ErrorIs(t, err, net.ErrClosed)
	closedBuf := buf.NewPacket()
	_, _ = closedBuf.Write([]byte("closed-write-pkt"))
	require.ErrorIs(t, pc.WritePacket(closedBuf, M.ParseSocksaddr("1.1.1.1:443")), net.ErrClosed)

	// 2. Concurrent WriteTo / WritePacket racing with Close must all return promptly without deadlock or races.
	for range 20 {
		c, openErr := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
		require.NoError(t, openErr)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 8 {
					_, _ = c.WriteTo([]byte("race-main"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.2.0.5:53")))
					pkt := buf.NewPacket()
					_, _ = pkt.Write([]byte("race-peer"))
					_ = c.WritePacket(pkt, M.ParseSocksaddr("1.1.1.1:443"))
				}
			})
		}
		wg.Go(func() {
			time.Sleep(time.Millisecond)
			_ = c.Close()
		})
		wg.Wait()
	}
}

func TestPeerPacketConnDynamicWriteDeadlineInterruptsLazySlotCreation(t *testing.T) {
	ep, _, _ := setupMixedRoutingTestEndpoint(t, nil)
	pauseCtx := pause.WithDefaultManager(t.Context())
	ep.pause = service.FromContext[pause.Manager](pauseCtx)

	mainDev := newMultiSocketTestDevice(53000)
	peerBDev := newMultiSocketTestDevice(54000)
	ep.device = mainDev
	ep.peers[0].stack.device = peerBDev
	published := device.Device(peerBDev)
	ep.peers[0].stack.activeDev.Store(&published)

	pc, err := newPeerPacketConn(t.Context(), ep, ep.peers[0].stack, ep.peers[0].stack.domain, M.ParseSocksaddr("10.2.0.5:53"))
	require.NoError(t, err)
	defer pc.Close()

	// Pause network so lazy creation of peer4 blocks in ensureLinkStarted -> waitNetworkActive.
	ep.pause.NetworkPause()
	defer ep.pause.NetworkWake()

	// Launch two concurrent writers targeting peer4: one owns slot creation, the second waits on single-flight.
	err1Ch := make(chan error, 1)
	err2Ch := make(chan error, 1)
	go func() {
		_, wErr := pc.WriteTo([]byte("w1"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
		err1Ch <- wErr
	}()
	go func() {
		_, wErr := pc.WriteTo([]byte("w2"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:443")))
		err2Ch <- wErr
	}()

	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	require.NoError(t, pc.SetWriteDeadline(time.Now()))

	for i, ch := range []chan error{err1Ch, err2Ch} {
		select {
		case wErr := <-ch:
			require.ErrorIs(t, wErr, os.ErrDeadlineExceeded, "writer %d must be interrupted by dynamic SetWriteDeadline", i+1)
		case <-time.After(400 * time.Millisecond):
			t.Fatalf("writer %d was not interrupted promptly by SetWriteDeadline (elapsed %v)", i+1, time.Since(start))
		}
	}
	require.Less(t, time.Since(start), 400*time.Millisecond, "must interrupt well before networkPauseGracePeriod (1s)")
}
