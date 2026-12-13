package route

import (
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type fakeIPNATPacketConn struct {
	N.NetPacketConn
	origin             M.Socksaddr
	destination        M.Socksaddr
	isFakeIP           func(netip.Addr) bool
	targetLocked       atomic.Bool
	directAccess       sync.RWMutex
	directDestinations map[netip.AddrPort]struct{}
	fakeIPMapped       map[netip.AddrPort]struct{}
}

func newFakeIPNATPacketConn(conn N.NetPacketConn, origin M.Socksaddr, destination M.Socksaddr, targetLocked bool, isFakeIP func(netip.Addr) bool) *fakeIPNATPacketConn {
	c := &fakeIPNATPacketConn{
		NetPacketConn:      conn,
		origin:             origin,
		destination:        destination,
		isFakeIP:           isFakeIP,
		directDestinations: make(map[netip.AddrPort]struct{}),
		fakeIPMapped:       make(map[netip.AddrPort]struct{}),
	}
	c.targetLocked.Store(targetLocked)
	return c
}

func (c *fakeIPNATPacketConn) SetTargetLocked(locked bool) {
	c.targetLocked.Store(locked)
}

func (c *fakeIPNATPacketConn) hasPortOverride() bool {
	return c.origin.Port != 0 && c.destination.Port != 0 && c.origin.Port != c.destination.Port
}

func (c *fakeIPNATPacketConn) rewriteReadDestination(destination M.Socksaddr) (M.Socksaddr, bool) {
	if c.targetLocked.Load() {
		if !destination.IsIP() || destination.Addr.Unmap() != c.origin.Addr.Unmap() {
			return M.Socksaddr{}, false
		}
		if c.origin.Port != 0 && destination.Port != c.origin.Port {
			return M.Socksaddr{}, false
		}
		port := destination.Port
		if c.hasPortOverride() {
			port = c.destination.Port
		}
		return M.Socksaddr{
			Addr: c.destination.Addr,
			Fqdn: c.destination.Fqdn,
			Port: port,
		}, true
	}
	if destination.IsIP() && destination.Addr.Unmap() == c.origin.Addr.Unmap() {
		if c.hasPortOverride() {
			if destination.Port == c.origin.Port {
				return M.Socksaddr{
					Addr: c.destination.Addr,
					Fqdn: c.destination.Fqdn,
					Port: c.destination.Port,
				}, true
			}
			if destination.Port == c.destination.Port {
				// Another target on the same FakeIP whose port already equals the
				// overridden port would collide with the primary NAT mapping; drop it
				// instead of leaking synthetic FakeIP or misdelivering replies.
				return M.Socksaddr{}, false
			}
		}
		if c.destination.Addr.IsValid() && (c.origin.Port == 0 || destination.Port != c.origin.Port) {
			key := netip.AddrPortFrom(c.destination.Addr.Unmap(), destination.Port)
			c.directAccess.RLock()
			_, direct := c.directDestinations[key]
			_, mapped := c.fakeIPMapped[key]
			c.directAccess.RUnlock()
			if direct {
				return M.Socksaddr{}, false
			}
			if !mapped {
				c.directAccess.Lock()
				if _, direct = c.directDestinations[key]; direct {
					c.directAccess.Unlock()
					return M.Socksaddr{}, false
				}
				c.fakeIPMapped[key] = struct{}{}
				c.directAccess.Unlock()
			}
		}
		return M.Socksaddr{
			Addr: c.destination.Addr,
			Fqdn: c.destination.Fqdn,
			Port: destination.Port,
		}, true
	}
	if destination.Addr.IsValid() {
		addr := destination.Addr.Unmap()
		if c.isFakeIP != nil && c.isFakeIP(addr) {
			// Another synthetic FakeIP in the same multi-target association cannot be
			// resolved here; drop it instead of leaking FakeIP onto a remote socket.
			return M.Socksaddr{}, false
		}
		if c.destination.Addr.IsValid() && addr == c.destination.Addr.Unmap() && (c.destination.Port == 0 || destination.Port == c.destination.Port) {
			if c.hasPortOverride() {
				return M.Socksaddr{}, false
			}
			return destination, true
		}
		key := netip.AddrPortFrom(addr, destination.Port)
		c.directAccess.RLock()
		_, mapped := c.fakeIPMapped[key]
		_, recorded := c.directDestinations[key]
		c.directAccess.RUnlock()
		if mapped {
			return M.Socksaddr{}, false
		}
		if !recorded {
			c.directAccess.Lock()
			if _, mapped = c.fakeIPMapped[key]; mapped {
				c.directAccess.Unlock()
				return M.Socksaddr{}, false
			}
			c.directDestinations[key] = struct{}{}
			c.directAccess.Unlock()
		}
	}
	return destination, true
}

func (c *fakeIPNATPacketConn) rewriteWriteDestination(destination M.Socksaddr) M.Socksaddr {
	if !c.targetLocked.Load() && destination.Addr.IsValid() {
		key := netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port)
		c.directAccess.RLock()
		_, direct := c.directDestinations[key]
		c.directAccess.RUnlock()
		if direct {
			return destination
		}
	}
	port := destination.Port
	if c.hasPortOverride() && destination.Port == c.destination.Port {
		port = c.origin.Port
	}
	return M.Socksaddr{
		Addr: c.origin.Addr,
		Port: port,
	}
}

func (c *fakeIPNATPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		n, addr, err = c.NetPacketConn.ReadFrom(p)
		if err != nil {
			return
		}
		rewritten, allow := c.rewriteReadDestination(M.SocksaddrFromNet(addr))
		if !allow {
			continue
		}
		addr = rewritten.UDPAddr()
		return
	}
}

func (c *fakeIPNATPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	return c.NetPacketConn.WriteTo(p, c.rewriteWriteDestination(M.SocksaddrFromNet(addr)).UDPAddr())
}

func (c *fakeIPNATPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	start := buffer.Start()
	length := buffer.Len()
	capacity := buffer.Cap()
	rawCap := buffer.RawCap()
	for {
		destination, err = c.NetPacketConn.ReadPacket(buffer)
		if err != nil {
			return
		}
		rewritten, allow := c.rewriteReadDestination(destination)
		if allow {
			return rewritten, nil
		}
		if buffer.Cap() != capacity {
			buffer.Reset()
			if rawCap > capacity {
				buffer.Reserve(rawCap - capacity)
			}
		}
		buffer.Resize(start, length)
	}
}

func (c *fakeIPNATPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.NetPacketConn.WritePacket(buffer, c.rewriteWriteDestination(destination))
}

func (c *fakeIPNATPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	waiter, created := bufio.CreatePacketReadWaiter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &waitFakeIPNATPacketConn{c, waiter}, true
}

func (c *fakeIPNATPacketConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	waiter, created := bufio.CreatePacketBatchReadWaiter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &batchWaitFakeIPNATPacketConn{c, waiter}, true
}

func (c *fakeIPNATPacketConn) CreateConnectedPacketBatchReadWaiter() (N.ConnectedPacketBatchReadWaiter, bool) {
	waiter, created := bufio.CreateConnectedPacketBatchReadWaiter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &connectedBatchWaitFakeIPNATPacketConn{c, waiter}, true
}

func (c *fakeIPNATPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &fakeIPNATPacketBatchWriter{c, writer}, true
}

func (c *fakeIPNATPacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	return bufio.CreateConnectedPacketBatchWriter(c.NetPacketConn)
}

func (c *fakeIPNATPacketConn) UpdateDestination(destinationAddress netip.Addr) {
	c.destination = M.SocksaddrFrom(destinationAddress, c.destination.Port)
}

func (c *fakeIPNATPacketConn) RemoteAddr() net.Addr {
	return c.destination.UDPAddr()
}

func (c *fakeIPNATPacketConn) Upstream() any {
	return c.NetPacketConn
}

type waitFakeIPNATPacketConn struct {
	*fakeIPNATPacketConn
	readWaiter N.PacketReadWaiter
}

func (c *waitFakeIPNATPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return c.readWaiter.InitializeReadWaiter(options)
}

func (c *waitFakeIPNATPacketConn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	for {
		buffer, destination, err = c.readWaiter.WaitReadPacket()
		if err != nil {
			return
		}
		rewritten, allow := c.rewriteReadDestination(destination)
		if !allow {
			buffer.Release()
			continue
		}
		return buffer, rewritten, nil
	}
}

type batchWaitFakeIPNATPacketConn struct {
	*fakeIPNATPacketConn
	readWaiter N.PacketBatchReadWaiter
}

func (c *batchWaitFakeIPNATPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return c.readWaiter.InitializeReadWaiter(options)
}

func (c *batchWaitFakeIPNATPacketConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {
	for {
		buffers, destinations, err = c.readWaiter.WaitReadPackets()
		if err != nil {
			return
		}
		writeIndex := 0
		for index, destination := range destinations {
			rewritten, allow := c.rewriteReadDestination(destination)
			if !allow {
				buffers[index].Release()
				continue
			}
			buffers[writeIndex] = buffers[index]
			destinations[writeIndex] = rewritten
			writeIndex++
		}
		if writeIndex == 0 {
			continue
		}
		clear(buffers[writeIndex:])
		return buffers[:writeIndex], destinations[:writeIndex], nil
	}
}

type connectedBatchWaitFakeIPNATPacketConn struct {
	*fakeIPNATPacketConn
	readWaiter N.ConnectedPacketBatchReadWaiter
}

func (c *connectedBatchWaitFakeIPNATPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return c.readWaiter.InitializeReadWaiter(options)
}

func (c *connectedBatchWaitFakeIPNATPacketConn) WaitReadConnectedPackets() (buffers []*buf.Buffer, destination M.Socksaddr, err error) {
	for {
		buffers, destination, err = c.readWaiter.WaitReadConnectedPackets()
		if err != nil {
			return
		}
		rewritten, allow := c.rewriteReadDestination(destination)
		if !allow {
			buf.ReleaseMulti(buffers)
			continue
		}
		return buffers, rewritten, nil
	}
}

type fakeIPNATPacketBatchWriter struct {
	*fakeIPNATPacketConn
	writer N.PacketBatchWriter
}

func (w *fakeIPNATPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, destination := range destinations {
		destinations[index] = w.rewriteWriteDestination(destination)
	}
	return w.writer.WritePacketBatch(buffers, destinations)
}

var (
	_ bufio.NATPacketConn                   = (*fakeIPNATPacketConn)(nil)
	_ N.PacketReadWaitCreator               = (*fakeIPNATPacketConn)(nil)
	_ N.PacketBatchReadWaitCreator          = (*fakeIPNATPacketConn)(nil)
	_ N.ConnectedPacketBatchReadWaitCreator = (*fakeIPNATPacketConn)(nil)
	_ N.PacketBatchWriteCreator             = (*fakeIPNATPacketConn)(nil)
	_ N.ConnectedPacketBatchWriteCreator    = (*fakeIPNATPacketConn)(nil)
)
