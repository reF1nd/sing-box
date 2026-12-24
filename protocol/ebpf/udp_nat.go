//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

type udpNATPrepareFunc func(
	key udpSessionKey,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc)

// udpNATService is local to the eBPF inbound because its session identity is
// kernel-flow-specific. A source address alone is ambiguous across socket
// cookies, ingress interfaces, and local/shared data planes.
type udpNATService struct {
	cache                          *freelru.Cache[udpSessionKey, *udpNATConn]
	cacheAccess                    sync.Mutex
	handler                        N.UDPConnectionHandlerEx
	prepare                        udpNATPrepareFunc
	timeout                        time.Duration
	cleanup                        *udpNATCleanupQueue
	cleanupDone                    chan struct{}
	cleanupWait                    sync.WaitGroup
	releaseAccess                  sync.Mutex
	releaseConnections             map[uint64]*udpNATConn
	pendingReleases                map[uint64]time.Time
	queueDrops                     atomic.Uint64
	queueDepth                     atomic.Int64
	queuedBytes                    atomic.Int64
	writeCalls                     atomic.Uint64
	writeBatches                   atomic.Uint64
	writePackets                   atomic.Uint64
	createdSessions                atomic.Uint64
	sendBusyDrops                  atomic.Uint64
	sendTooLargeDrops              atomic.Uint64
	replyRejectedDrops             atomic.Uint64
	socketReleaseEvents            atomic.Uint64
	socketReleaseMatched           atomic.Uint64
	pendingReleaseCapacityRejected atomic.Uint64
	closed                         atomic.Bool
	closeOnce                      sync.Once
	startAccess                    sync.Mutex
	started                        bool
}

// Keep the per-session budget aligned with the minimum UDP receive budget used
// by sing-tun. Unlike the old packet-count channel, this bounds actual memory
// retained by burst traffic and also applies a service-wide limit.
const (
	udpNATSessionQueueLimit = 212992
	udpNATServiceQueueLimit = 32 << 20
)

func newUDPNATService(
	handler N.UDPConnectionHandlerEx,
	prepare udpNATPrepareFunc,
	timeout time.Duration,
) *udpNATService {
	service := newIdleUDPNATService(handler, prepare, timeout)
	service.start()
	return service
}

// newIdleUDPNATService builds the service without its cleanup goroutine, so an
// inbound can be constructed and closed, as for a configuration check, without
// leaving a goroutine behind. start launches the goroutine once the inbound
// has registered its cleanup with the lifecycle scope.
func newIdleUDPNATService(
	handler N.UDPConnectionHandlerEx,
	prepare udpNATPrepareFunc,
	timeout time.Duration,
) *udpNATService {
	if timeout == 0 {
		panic("invalid timeout")
	}
	cache := common.Must1(freelru.New[udpSessionKey, *udpNATConn](
		1024,
		maphash.NewHasher[udpSessionKey]().Hash32,
		false,
	))
	cache.SetLifetime(timeout)
	cache.SetHealthCheck(func(_ udpSessionKey, conn *udpNATConn) bool {
		select {
		case <-conn.doneChan:
			return false
		default:
			return true
		}
	})
	service := &udpNATService{
		cache:              cache,
		handler:            handler,
		prepare:            prepare,
		timeout:            timeout,
		cleanupDone:        make(chan struct{}),
		releaseConnections: make(map[uint64]*udpNATConn),
		pendingReleases:    make(map[uint64]time.Time),
	}
	service.cleanup = newUDPNATCleanupQueue(service)
	cache.SetOnEvict(func(_ udpSessionKey, conn *udpNATConn) {
		conn.closeFromCache()
	})
	return service
}

func (s *udpNATService) start() {
	s.startAccess.Lock()
	defer s.startAccess.Unlock()
	if s.started || s.closed.Load() {
		return
	}
	s.started = true
	s.cleanupWait.Add(1)
	go s.cleanupLoop()
}

func (s *udpNATService) NewPacket(
	key udpSessionKey,
	bufferSlices [][]byte,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) {
	conn, loaded := s.connection(key, source, destination, userData)
	if !loaded {
		return
	}
	conn.newPacket(bufferSlices, destination)
}

// NewPacketBuffer takes ownership of buffer, including when preparing the
// connection fails or its receive queue is full.
func (s *udpNATService) NewPacketBuffer(
	key udpSessionKey,
	buffer *buf.Buffer,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) {
	conn, loaded := s.connection(key, source, destination, userData)
	if !loaded {
		buffer.Release()
		return
	}
	conn.newPacketBuffer(buffer, destination)
}

// NewPacketBufferBatch takes ownership of all buffers. One cache lookup and
// one set of connection locks serves a contiguous ingress batch for the same
// kernel flow identity while preserving each datagram destination.
func (s *udpNATService) NewPacketBufferBatch(
	key udpSessionKey,
	buffers []*buf.Buffer,
	source M.Socksaddr,
	destinations []M.Socksaddr,
	userData any,
) {
	if len(buffers) == 0 {
		return
	}
	if len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return
	}
	conn, loaded := s.connection(key, source, destinations[0], userData)
	if !loaded {
		buf.ReleaseMulti(buffers)
		return
	}
	conn.newPacketBufferBatch(buffers, destinations)
}

func (s *udpNATService) connection(
	key udpSessionKey,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) (*udpNATConn, bool) {
	s.cacheAccess.Lock()
	defer s.cacheAccess.Unlock()
	if s.closed.Load() {
		return nil, false
	}
	var (
		newContext context.Context
	)
	conn, updated, loaded := s.cache.GetAndRefreshOrAdd(key, func() (*udpNATConn, bool) {
		ok, ctx, writer, onClose := s.prepare(key, source, destination, userData)
		if !ok {
			return nil, false
		}
		newConn := &udpNATConn{
			service:      s,
			cache:        s.cache,
			key:          key,
			writer:       writer,
			timeout:      s.timeout,
			localAddr:    source,
			packetSignal: make(chan struct{}, 1),
			doneChan:     make(chan struct{}),
			readDeadline: pipe.MakeDeadline(),
			onClose:      onClose,
		}
		newConn.cleanupEntry = &udpNATCleanupEntry{
			conn:  newConn,
			index: -1,
		}
		newContext = ctx
		return newConn, true
	})
	if !loaded {
		return nil, false
	}
	if s.closed.Load() {
		s.cache.Remove(key)
		if !updated {
			conn.handleClose(net.ErrClosed)
		}
		return nil, false
	}
	if !updated {
		s.createdSessions.Add(1)
		if !s.registerReleaseConnection(conn) {
			s.cache.Remove(key)
			conn.handleClose(net.ErrClosed)
			return nil, false
		}
		s.cleanup.addOrUpdate(conn.cleanupEntry, time.Now().Add(s.timeout))
		if conn.isClosed() {
			s.cache.Remove(key)
			conn.handleClose(net.ErrClosed)
			return nil, false
		}
		go s.handler.NewPacketConnectionEx(newContext, conn, source, destination, conn.handleClose)
	}
	return conn, loaded
}

func (c *udpNATConn) newPacket(bufferSlices [][]byte, destination M.Socksaddr) {
	c.handlerAccess.RLock()
	readWaitOptions := c.readWaitOptions
	handler := c.handler
	dataLen := 0
	for _, bufferSlice := range bufferSlices {
		dataLen += len(bufferSlice)
	}
	buffer := readWaitOptions.NewBufferSize(dataLen)
	for _, bufferSlice := range bufferSlices {
		_, _ = buffer.Write(bufferSlice)
	}
	readWaitOptions.PostReturn(buffer)
	if handler != nil {
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buffer.Release()
			return
		}
		handler.NewPacketEx(buffer, destination)
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buffer.Release()
		return
	default:
	}
	c.enqueuePacketLocked(buffer, destination)
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

func (c *udpNATConn) newPacketBuffer(buffer *buf.Buffer, destination M.Socksaddr) {
	c.handlerAccess.RLock()
	handler := c.handler
	if handler != nil {
		buffer = c.readWaitOptions.Copy(buffer)
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buffer.Release()
			return
		}
		handler.NewPacketEx(buffer, destination)
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buffer.Release()
		return
	default:
	}
	c.enqueuePacketLocked(buffer, destination)
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

func (c *udpNATConn) newPacketBufferBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) {
	c.handlerAccess.RLock()
	handler := c.handler
	if handler != nil {
		for index, buffer := range buffers {
			buffers[index] = c.readWaitOptions.Copy(buffer)
		}
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buf.ReleaseMulti(buffers)
			return
		}
		for index, buffer := range buffers {
			handler.NewPacketEx(buffer, destinations[index])
		}
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buf.ReleaseMulti(buffers)
		return
	default:
	}
	for index, buffer := range buffers {
		c.enqueuePacketLocked(buffer, destinations[index])
	}
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

// enqueuePacketLocked requires handlerAccess read-locked and packetAccess
// locked. Account for the retained allocation, including zero-length packets.
func (c *udpNATConn) enqueuePacketLocked(buffer *buf.Buffer, destination M.Socksaddr) {
	packet := udpNATPacket{buffer: buffer, destination: destination}
	cost := packet.memoryCost()
	if c.queuedBytes+cost > udpNATSessionQueueLimit || !c.service.reserveQueueBytes(cost) {
		c.service.queueDrops.Add(1)
		buffer.Release()
		return
	}
	c.queuedBytes += cost
	c.packetQueue = append(c.packetQueue, packet)
	c.service.queueDepth.Add(1)
	select {
	case c.packetSignal <- struct{}{}:
	default:
	}
}

// dequeuePacketLocked releases the reservation before Copy or a handler can
// release/replace the buffer. No buffer owned by a reader is inspected again.
func (c *udpNATConn) dequeuePacketLocked() (udpNATPacket, bool) {
	if c.packetHead == len(c.packetQueue) {
		return udpNATPacket{}, false
	}
	packet := c.packetQueue[c.packetHead]
	c.packetQueue[c.packetHead] = udpNATPacket{}
	c.packetHead++
	if c.packetHead == len(c.packetQueue) {
		if cap(c.packetQueue) > udpNATRetainedQueueSlots {
			c.packetQueue = nil
		} else {
			c.packetQueue = c.packetQueue[:0]
		}
		c.packetHead = 0
	} else if c.packetHead >= len(c.packetQueue)/2 {
		remaining := copy(c.packetQueue, c.packetQueue[c.packetHead:])
		clear(c.packetQueue[remaining:])
		c.packetQueue = c.packetQueue[:remaining]
		c.packetHead = 0
	}
	cost := packet.memoryCost()
	c.queuedBytes -= cost
	c.service.queuedBytes.Add(-cost)
	c.service.queueDepth.Add(-1)
	return packet, true
}

const udpNATRetainedQueueSlots = 64

type udpNATPacket struct {
	buffer      *buf.Buffer
	destination M.Socksaddr
}

func (p udpNATPacket) memoryCost() int64 {
	backingCap := p.buffer.Start() + cap(p.buffer.Bytes())
	if rawCap := p.buffer.RawCap(); rawCap > backingCap {
		backingCap = rawCap
	}
	return int64(backingCap) + int64(unsafe.Sizeof(p)) + int64(unsafe.Sizeof(*p.buffer))
}

func (c *udpNATConn) ReadPacketContext(ctx context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error) {
	packet, err := c.waitPacket(ctx, deadline)
	return packet.buffer, packet.destination, err
}

func (c *udpNATConn) waitPacket(ctx context.Context, deadline time.Time) (udpNATPacket, error) {
	var timeout <-chan time.Time
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return udpNATPacket{}, os.ErrDeadlineExceeded
		}
		select {
		case <-ctx.Done():
			return udpNATPacket{}, context.Cause(ctx)
		case <-c.readDeadline.Wait():
			return udpNATPacket{}, os.ErrDeadlineExceeded
		default:
		}
		c.packetAccess.Lock()
		packet, loaded := c.dequeuePacketLocked()
		c.packetAccess.Unlock()
		if loaded {
			return packet, nil
		}
		// A ready first packet needs neither a timer nor a reader goroutine.
		if timeout == nil && !deadline.IsZero() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			timeout = timer.C
		}
		select {
		case <-timeout:
			return udpNATPacket{}, os.ErrDeadlineExceeded
		case <-ctx.Done():
			return udpNATPacket{}, context.Cause(ctx)
		case <-c.packetSignal:
		case <-c.doneChan:
			return udpNATPacket{}, io.ErrClosedPipe
		case <-c.readDeadline.Wait():
			return udpNATPacket{}, os.ErrDeadlineExceeded
		}
	}
}

func (s *udpNATService) reserveQueueBytes(cost int64) bool {
	for {
		current := s.queuedBytes.Load()
		if cost < 0 || current > udpNATServiceQueueLimit-cost {
			return false
		}
		if s.queuedBytes.CompareAndSwap(current, current+cost) {
			return true
		}
	}
}

func (s *udpNATService) Purge() {
	if s != nil {
		s.cacheAccess.Lock()
		defer s.cacheAccess.Unlock()
		s.cache.Purge()
	}
}

const (
	udpNATPendingReleaseCapacity = 1024
	udpNATPendingReleaseTTL      = 5 * time.Second
)

// ReleaseSocket closes the local-cgroup UDP session associated with a socket
// cookie. A bounded short-lived pending set covers the race where sock_release
// reaches userspace before the redirected datagram creates its NAT session.
// TC and shared sessions are deliberately excluded: they keep deadline-based
// cleanup and do not install a cgroup socket-release observer.
func (s *udpNATService) ReleaseSocket(socketCookie uint64) {
	if s == nil || socketCookie == 0 || s.closed.Load() {
		return
	}
	s.socketReleaseEvents.Add(1)
	now := time.Now()
	s.releaseAccess.Lock()
	conn := s.releaseConnections[socketCookie]
	if conn != nil {
		delete(s.releaseConnections, socketCookie)
		s.socketReleaseMatched.Add(1)
	} else {
		for cookie, expiry := range s.pendingReleases {
			if !expiry.After(now) {
				delete(s.pendingReleases, cookie)
			}
		}
		if len(s.pendingReleases) < udpNATPendingReleaseCapacity {
			s.pendingReleases[socketCookie] = now.Add(udpNATPendingReleaseTTL)
		} else {
			s.pendingReleaseCapacityRejected.Add(1)
		}
	}
	s.releaseAccess.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *udpNATService) diagnostics() UDPNATDiagnostics {
	if s == nil {
		return UDPNATDiagnostics{}
	}
	metrics := s.cache.Metrics()
	return UDPNATDiagnostics{
		ActiveSessions:    s.cache.Len(),
		CreatedSessions:   s.createdSessions.Load(),
		CapacityEvictions: metrics.Evictions,
		QueueDrops:        s.queueDrops.Load(),
		QueueDepth:        max(s.queueDepth.Load(), 0),
		// QueueCapacity is retained for wire compatibility; queue admission is
		// byte-based now, so it has no packet-count limit.
		QueueCapacity:                  0,
		QueueBytes:                     max(s.queuedBytes.Load(), 0),
		QueueByteCapacity:              udpNATServiceQueueLimit,
		WriteCalls:                     s.writeCalls.Load(),
		WriteBatches:                   s.writeBatches.Load(),
		WritePackets:                   s.writePackets.Load(),
		SendBusyDrops:                  s.sendBusyDrops.Load(),
		SendTooLargeDrops:              s.sendTooLargeDrops.Load(),
		ReplyRejectedDrops:             s.replyRejectedDrops.Load(),
		SocketReleaseEvents:            s.socketReleaseEvents.Load(),
		SocketReleaseMatched:           s.socketReleaseMatched.Load(),
		PendingReleaseCapacityRejected: s.pendingReleaseCapacityRejected.Load(),
	}
}

func (s *udpNATService) registerReleaseConnection(conn *udpNATConn) bool {
	if conn == nil || conn.key.Scope != udpSessionScopeLocalCgroup || conn.key.SocketCookie == 0 {
		return true
	}
	now := time.Now()
	s.releaseAccess.Lock()
	expiry, released := s.pendingReleases[conn.key.SocketCookie]
	if released {
		delete(s.pendingReleases, conn.key.SocketCookie)
		released = expiry.After(now)
	}
	if !released {
		s.releaseConnections[conn.key.SocketCookie] = conn
	}
	s.releaseAccess.Unlock()
	return !released
}

func (s *udpNATService) unregisterReleaseConnection(conn *udpNATConn) {
	if conn == nil || conn.key.Scope != udpSessionScopeLocalCgroup || conn.key.SocketCookie == 0 {
		return
	}
	s.releaseAccess.Lock()
	if s.releaseConnections[conn.key.SocketCookie] == conn {
		delete(s.releaseConnections, conn.key.SocketCookie)
	}
	s.releaseAccess.Unlock()
}

func (s *udpNATService) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.startAccess.Lock()
		s.closed.Store(true)
		s.startAccess.Unlock()
		close(s.cleanupDone)
		s.cleanupWait.Wait()
		s.cacheAccess.Lock()
		s.cache.Purge()
		s.cacheAccess.Unlock()
		s.cleanup.clear()
		s.releaseAccess.Lock()
		clear(s.releaseConnections)
		clear(s.pendingReleases)
		s.releaseAccess.Unlock()
	})
	return nil
}

type udpNATConn struct {
	service *udpNATService
	cache   *freelru.Cache[udpSessionKey, *udpNATConn]
	key     udpSessionKey
	writer  N.PacketWriter
	// timeout is the configured idle interval, protected by cacheAccess.
	timeout         time.Duration
	localAddr       M.Socksaddr
	handlerAccess   sync.RWMutex
	handler         N.UDPHandlerEx
	packetAccess    sync.Mutex
	packetQueue     []udpNATPacket
	packetHead      int
	packetSignal    chan struct{}
	queuedBytes     int64
	closeOnce       sync.Once
	doneChan        chan struct{}
	readDeadline    pipe.Deadline
	readWaitOptions N.ReadWaitOptions
	cleanupEntry    *udpNATCleanupEntry
	onClose         N.CloseHandlerFunc
	cleanupOnce     sync.Once
}

var (
	_ N.PacketConn                 = (*udpNATConn)(nil)
	_ canceler.PacketConn          = (*udpNATConn)(nil)
	_ udpio.ContextPacketReader    = (*udpNATConn)(nil)
	_ N.PacketBatchReadWaitCreator = (*udpNATConn)(nil)
	_ N.PacketBatchWriteCreator    = (*udpNATConn)(nil)
)

func (c *udpNATConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	packet, err := c.waitPacket(context.Background(), time.Time{})
	if err != nil {
		return M.Socksaddr{}, err
	}
	defer packet.buffer.Release()
	if buffer.IsFull() || (packet.buffer != nil && packet.buffer.Len() > buffer.FreeLen()) {
		err = io.ErrShortBuffer
	} else if packet.buffer != nil {
		_, err = buffer.Write(packet.buffer.Bytes())
	}
	return packet.destination, err
}

func (c *udpNATConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.isClosed() {
		buffer.Release()
		return net.ErrClosed
	}
	return c.writeResult(c.writer.WritePacket(buffer, destination), 1, false)
}

func (c *udpNATConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if writer, loaded := bufio.CreatePacketBatchWriter(c.writer); loaded {
		return &udpNATBatchWriter{conn: c, writer: writer}, true
	}
	return nil, false
}

type udpNATBatchWriter struct {
	conn   *udpNATConn
	writer N.PacketBatchWriter
}

func (w *udpNATBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if w.conn.isClosed() {
		buf.ReleaseMulti(buffers)
		return net.ErrClosed
	}
	return w.conn.writeResult(w.writer.WritePacketBatch(buffers, destinations), len(buffers), true)
}

func (c *udpNATConn) writeResult(err error, packets int, batchFlag ...bool) error {
	batch := len(batchFlag) > 0 && batchFlag[0]
	c.service.writeCalls.Add(1)
	c.service.writePackets.Add(uint64(packets))
	if batch {
		c.service.writeBatches.Add(1)
	}
	var drops udpWriteDrops
	fatal := collectUDPWriteDrops(err, &drops)
	if drops.Busy > 0 {
		c.service.sendBusyDrops.Add(uint64(drops.Busy))
	}
	if drops.TooLarge > 0 {
		c.service.sendTooLargeDrops.Add(uint64(drops.TooLarge))
	}
	if drops.rejected > 0 {
		c.service.replyRejectedDrops.Add(uint64(drops.rejected))
	}
	if fatal == nil && packets > drops.Busy+drops.TooLarge+drops.rejected {
		c.refresh()
	}
	return fatal
}

// Only explicit reports from the send path are recoverable. In particular,
// errors.Is(err, EMSGSIZE) on a joined error could also hide a fatal sibling.
type udpWriteDrops struct {
	udpio.DatagramWriteDrops
	rejected int
}

type udpReplyRejected struct {
	packets int
	cause   error
}

func (e *udpReplyRejected) Error() string {
	return fmt.Sprint("UDP replies rejected: ", e.packets, ": ", e.cause)
}
func (e *udpReplyRejected) Unwrap() error { return e.cause }
func (e *udpReplyRejected) reject(err error) {
	e.packets++
	if e.cause == nil {
		e.cause = err
	}
}
func (e *udpReplyRejected) err() error {
	if e.packets == 0 {
		return nil
	}
	return e
}
func rejectUDPReplies(rejected *udpReplyRejected, buffers []*buf.Buffer, err error) {
	buf.ReleaseMulti(buffers)
	for range buffers {
		rejected.reject(err)
	}
}

func collectUDPWriteDrops(err error, drops *udpWriteDrops) error {
	switch err := err.(type) {
	case nil:
		return nil
	case *udpio.DatagramWriteDrops:
		drops.Busy += err.Busy
		drops.TooLarge += err.TooLarge
		return nil
	case *udpReplyRejected:
		drops.rejected += err.packets
		return nil
	case interface{ Unwrap() []error }:
		var fatal error
		for _, inner := range err.Unwrap() {
			fatal = errors.Join(fatal, collectUDPWriteDrops(inner, drops))
		}
		return fatal
	default:
		return err
	}
}

// Refresh the expected cache generation and its LRU position together. The
// cleanup heap is intentionally left alone: its next check observes the new
// lifetime, just as it does for uplink activity.
func (c *udpNATConn) refresh() {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	if !c.service.closed.Load() && !c.isClosed() {
		c.cache.UpdateLifetime(c.key, c, c.timeout)
	}
}

func (c *udpNATConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.handlerAccess.Lock()
	c.readWaitOptions = options
	c.handlerAccess.Unlock()
	return false
}

func (c *udpNATConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	packet, err := c.waitPacket(context.Background(), time.Time{})
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	c.handlerAccess.RLock()
	options := c.readWaitOptions
	c.handlerAccess.RUnlock()
	return options.Copy(packet.buffer), packet.destination, nil
}

func (c *udpNATConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return c, true
}

func (c *udpNATConn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	buffer, destination, err := c.WaitReadPacket()
	if err != nil {
		return nil, nil, err
	}
	c.handlerAccess.RLock()
	options := c.readWaitOptions
	c.handlerAccess.RUnlock()
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = 1
	}
	c.packetAccess.Lock()
	count := min(batchSize, 1+len(c.packetQueue)-c.packetHead)
	buffers := make([]*buf.Buffer, 1, count)
	destinations := make([]M.Socksaddr, 1, count)
	buffers[0], destinations[0] = buffer, destination
	for len(buffers) < count {
		packet, loaded := c.dequeuePacketLocked()
		if !loaded {
			break
		}
		buffers = append(buffers, packet.buffer)
		destinations = append(destinations, packet.destination)
	}
	c.packetAccess.Unlock()
	for index := 1; index < len(buffers); index++ {
		buffers[index] = options.Copy(buffers[index])
	}
	return buffers, destinations, nil
}

func (c *udpNATConn) SetHandler(handler N.UDPHandlerEx) {
	c.handlerAccess.Lock()
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.Unlock()
		_ = common.Close(handler)
		return
	default:
	}
	c.handler = handler
	c.readWaitOptions = N.NewReadWaitOptions(nil, handler)
	readWaitOptions := c.readWaitOptions
	queuedPackets := c.packetQueue[c.packetHead:]
	c.service.queuedBytes.Add(-c.queuedBytes)
	c.service.queueDepth.Add(-int64(len(queuedPackets)))
	c.queuedBytes = 0
	c.packetQueue = nil
	c.packetHead = 0
	c.packetAccess.Unlock()
	c.handlerAccess.Unlock()
	for _, packet := range queuedPackets {
		if c.isClosed() {
			packet.buffer.Release()
			continue
		}
		handler.NewPacketEx(readWaitOptions.Copy(packet.buffer), packet.destination)
	}
}

func (c *udpNATConn) Timeout() time.Duration {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	return c.timeout
}

func (c *udpNATConn) SetTimeout(timeout time.Duration) bool {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	if timeout < 0 || c.service.closed.Load() || c.isClosed() {
		return false
	}
	updated := c.cache.UpdateLifetime(c.key, c, timeout)
	if !updated {
		return false
	}
	c.timeout = timeout
	if timeout == 0 {
		c.service.cleanup.remove(c.cleanupEntry)
	} else {
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now().Add(timeout))
	}
	return true
}

func (c *udpNATConn) Close() error {
	c.close()
	if !c.service.closed.Load() {
		c.service.cacheAccess.Lock()
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now())
		c.service.cacheAccess.Unlock()
	}
	return nil
}

func (c *udpNATConn) close() {
	c.closeOnce.Do(func() {
		c.service.unregisterReleaseConnection(c)
		c.handlerAccess.Lock()
		c.packetAccess.Lock()
		for {
			packet, loaded := c.dequeuePacketLocked()
			if !loaded {
				break
			}
			packet.buffer.Release()
		}
		c.packetQueue = nil
		handler := c.handler
		close(c.doneChan)
		c.packetAccess.Unlock()
		c.handlerAccess.Unlock()
		_ = common.Close(handler)
	})
}

func (c *udpNATConn) closeFromCache() {
	c.close()
	c.service.cleanup.remove(c.cleanupEntry)
	c.handleClose(net.ErrClosed)
}

// handleClose owns the cleanup callback passed to the downstream handler. The
// cache can evict a connection before the handler gets a chance to close it,
// so eviction must run the same callback. Once also protects the normal
// handler-close path from repeating map cleanup.
func (c *udpNATConn) handleClose(err error) {
	c.cleanupOnce.Do(func() {
		// Stop packet admission before retiring state. Otherwise a packet can
		// recreate client state in the gap between onClose and Close, leaving
		// kernel references without a live NAT session to own them.
		c.close()
		if c.onClose != nil {
			c.onClose(err)
		}
	})
}

func (c *udpNATConn) isClosed() bool {
	select {
	case <-c.doneChan:
		return true
	default:
		return false
	}
}

func (c *udpNATConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *udpNATConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *udpNATConn) SetDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *udpNATConn) SetReadDeadline(deadline time.Time) error {
	c.readDeadline.Set(deadline)
	return nil
}

func (c *udpNATConn) SetWriteDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *udpNATConn) Upstream() any {
	return c.writer
}
