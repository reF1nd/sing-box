package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const (
	peerPacketSlotMain4 = iota
	peerPacketSlotMain6
	peerPacketSlotPeer4
	peerPacketSlotPeer6
	peerPacketSlotCount

	peerPacketReadQueueSize  = 256
	peerPacketReadBufferSize = 65535
)

var (
	_ net.PacketConn     = (*peerPacketConn)(nil)
	_ N.NetPacketConn    = (*peerPacketConn)(nil)
	_ N.PacketReadWaiter = (*peerPacketConn)(nil)
)

type peerPacketEntry struct {
	buffer *buf.Buffer
	source M.Socksaddr
}

type peerPacketSlot struct {
	conn    net.PacketConn
	pktConn N.NetPacketConn
}

type peerPacketConn struct {
	endpoint *Endpoint
	stack    *peerStack
	domain   string

	ctx    context.Context
	cancel context.CancelCauseFunc

	access               sync.Mutex
	slots                [peerPacketSlotCount]*peerPacketSlot
	slotCreating         [peerPacketSlotCount]chan struct{}
	initialAddr          net.Addr
	writeDeadline        time.Time
	writeDeadlineChanged chan struct{}
	readWaitOptions      N.ReadWaitOptions
	readErr              error
	closed               bool

	readDeadline      pipe.Deadline
	writeDeadlineWait pipe.Deadline
	readQueue         chan peerPacketEntry
	readDone          chan struct{}
	wg                sync.WaitGroup
	closeOnce         sync.Once
}

func newPeerPacketConn(ctx context.Context, ep *Endpoint, stack *peerStack, domain string, destination M.Socksaddr) (*peerPacketConn, error) {
	connCtx, cancel := context.WithCancelCause(ep.ctx)
	pc := &peerPacketConn{
		endpoint:             ep,
		stack:                stack,
		domain:               domain,
		ctx:                  connCtx,
		cancel:               cancel,
		writeDeadlineChanged: make(chan struct{}),
		readDeadline:         pipe.MakeDeadline(),
		writeDeadlineWait:    pipe.MakeDeadline(),
		readQueue:            make(chan peerPacketEntry, peerPacketReadQueueSize),
		readDone:             make(chan struct{}),
	}
	if !ep.registerPacketConn(pc) {
		cancel(net.ErrClosed)
		return nil, net.ErrClosed
	}
	if destination.IsIP() {
		if _, err := pc.ensureSlot(ctx, destination); err != nil {
			_ = pc.Close()
			return nil, err
		}
	}
	return pc, nil
}

func (c *peerPacketConn) isClosed() bool {
	c.access.Lock()
	closed := c.closed
	c.access.Unlock()
	return closed
}

func (c *peerPacketConn) closeErrorLocked() error {
	if c.readErr != nil {
		return c.readErr
	}
	return net.ErrClosed
}

func (c *peerPacketConn) closeError() error {
	c.access.Lock()
	defer c.access.Unlock()
	return c.closeErrorLocked()
}

func (c *peerPacketConn) failAsync(err error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	if c.readErr == nil && err != nil {
		c.readErr = err
	}
	c.access.Unlock()
	go func() {
		_ = c.Close()
	}()
}

func (c *peerPacketConn) selectSlotIndex(destination M.Socksaddr) (slotIdx int, useMain bool, err error) {
	if !destination.IsIP() {
		return 0, false, E.New("invalid destination: ", destination)
	}
	addr := destination.Addr.Unmap()
	if !addr.IsValid() {
		return 0, false, E.New("invalid destination: ", destination)
	}
	if c.endpoint.LocalAddresses().Contains(addr) {
		return 0, false, E.New("local endpoint destination is not routable via remote peer packet conn: ", destination)
	}
	if !c.endpoint.isStarted() {
		return 0, false, net.ErrClosed
	}
	target := c.stack.peer
	wgDevice := c.endpoint.wgDevice
	if target == nil || wgDevice == nil {
		return 0, false, net.ErrClosed
	}
	useMain = wgDevice.Lookup(addr) == target
	switch {
	case useMain && !addr.Is6():
		return peerPacketSlotMain4, true, nil
	case useMain && addr.Is6():
		return peerPacketSlotMain6, true, nil
	case !useMain && !addr.Is6():
		return peerPacketSlotPeer4, false, nil
	default:
		return peerPacketSlotPeer6, false, nil
	}
}

func contextWriteError(ctx context.Context) error {
	if cause := context.Cause(ctx); cause != nil {
		if errors.Is(cause, os.ErrDeadlineExceeded) || errors.Is(cause, context.DeadlineExceeded) {
			return os.ErrDeadlineExceeded
		}
		return cause
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return ctx.Err()
}

func (c *peerPacketConn) lookupExistingSlot(destination M.Socksaddr) (*peerPacketSlot, error) {
	slotIdx, _, err := c.selectSlotIndex(destination)
	if err != nil {
		return nil, err
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil, c.closeErrorLocked()
	}
	return c.slots[slotIdx], nil
}

func (c *peerPacketConn) ensureSlot(ctx context.Context, destination M.Socksaddr) (*peerPacketSlot, error) {
	slotIdx, useMain, err := c.selectSlotIndex(destination)
	if err != nil {
		return nil, err
	}

	for {
		c.access.Lock()
		if c.closed {
			closeErr := c.closeErrorLocked()
			c.access.Unlock()
			return nil, closeErr
		}
		if existing := c.slots[slotIdx]; existing != nil {
			c.access.Unlock()
			return existing, nil
		}
		if waitCh := c.slotCreating[slotIdx]; waitCh != nil {
			c.access.Unlock()
			select {
			case <-waitCh:
				continue
			case <-c.readDone:
				return nil, c.closeError()
			case <-ctx.Done():
				return nil, contextWriteError(ctx)
			}
		}
		waitCh := make(chan struct{})
		c.slotCreating[slotIdx] = waitCh
		c.access.Unlock()

		slot, createErr := c.createSlot(ctx, slotIdx, useMain, destination)

		c.access.Lock()
		c.slotCreating[slotIdx] = nil
		close(waitCh)
		c.access.Unlock()

		return slot, createErr
	}
}

func (c *peerPacketConn) createSlot(ctx context.Context, slotIdx int, useMain bool, destination M.Socksaddr) (*peerPacketSlot, error) {
	if err := ctx.Err(); err != nil {
		return nil, contextWriteError(ctx)
	}
	if err := c.endpoint.ensureLinkStarted(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, contextWriteError(ctx)
		}
		return nil, err
	}
	if err := c.endpoint.currentCycleErrorForDomain(ctx, c.domain); err != nil {
		return nil, err
	}

	normalizedDest := M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	var (
		rawConn net.PacketConn
		err     error
	)
	if useMain {
		mainDevice := c.endpoint.device
		if mainDevice == nil {
			return nil, net.ErrClosed
		}
		rawConn, err = mainDevice.ListenPacket(ctx, normalizedDest)
	} else {
		peerDev, loadErr := c.stack.load()
		if loadErr != nil {
			return nil, loadErr
		}
		rawConn, err = peerDev.ListenPacket(ctx, normalizedDest)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, contextWriteError(ctx)
		}
		return nil, err
	}

	slot := &peerPacketSlot{
		conn:    rawConn,
		pktConn: bufio.NewPacketConn(rawConn),
	}

	c.access.Lock()
	if c.closed {
		closeErr := c.closeErrorLocked()
		c.access.Unlock()
		_ = rawConn.Close()
		return nil, closeErr
	}
	writeDeadline := c.writeDeadline
	if !writeDeadline.IsZero() {
		_ = rawConn.SetWriteDeadline(writeDeadline)
	}
	if c.initialAddr == nil {
		c.initialAddr = rawConn.LocalAddr()
	}
	c.slots[slotIdx] = slot
	c.wg.Go(func() {
		c.readLoop(slotIdx, slot)
	})
	c.access.Unlock()
	return slot, nil
}

func (c *peerPacketConn) newWriteSlotContext() (context.Context, func(), error) {
	select {
	case <-c.writeDeadlineWait.Wait():
		return nil, nil, os.ErrDeadlineExceeded
	default:
	}
	writeCtx, cancel := context.WithCancelCause(c.ctx)
	stop := make(chan struct{})
	var watcher sync.WaitGroup
	watcher.Go(func() {
		for {
			c.access.Lock()
			changed := c.writeDeadlineChanged
			c.access.Unlock()
			deadlineCh := c.writeDeadlineWait.Wait()
			select {
			case <-stop:
				return
			case <-writeCtx.Done():
				return
			case <-c.readDone:
				cancel(c.closeError())
				return
			case <-deadlineCh:
				cancel(os.ErrDeadlineExceeded)
				return
			case <-changed:
			}
		}
	})
	cleanup := func() {
		close(stop)
		watcher.Wait()
		cancel(nil)
	}
	return writeCtx, cleanup, nil
}

func (c *peerPacketConn) getSlotForWrite(destination M.Socksaddr) (*peerPacketSlot, error) {
	select {
	case <-c.writeDeadlineWait.Wait():
		return nil, os.ErrDeadlineExceeded
	default:
	}
	slot, err := c.lookupExistingSlot(destination)
	if err != nil || slot != nil {
		return slot, err
	}
	writeCtx, cleanup, err := c.newWriteSlotContext()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return c.ensureSlot(writeCtx, destination)
}

func (c *peerPacketConn) readLoop(slotIdx int, slot *peerPacketSlot) {
	for {
		buffer := buf.NewSize(peerPacketReadBufferSize)
		source, err := slot.pktConn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			if c.isClosed() {
				return
			}
			if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
				continue
			}
			c.access.Lock()
			detached := false
			if c.slots[slotIdx] == slot {
				c.slots[slotIdx] = nil
				detached = true
			}
			c.access.Unlock()
			if detached {
				_ = slot.conn.Close()
			}
			c.failAsync(err)
			return
		}
		entry := peerPacketEntry{
			buffer: buffer,
			source: source,
		}
		select {
		case c.readQueue <- entry:
		case <-c.readDone:
			buffer.Release()
			return
		default:
			buffer.Release()
		}
	}
}

func (c *peerPacketConn) nextPacket() (peerPacketEntry, error) {
	select {
	case <-c.readDone:
		return peerPacketEntry{}, c.closeError()
	default:
	}
	select {
	case <-c.readDeadline.Wait():
		return peerPacketEntry{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case entry := <-c.readQueue:
		return entry, nil
	default:
	}
	select {
	case <-c.readDone:
		return peerPacketEntry{}, c.closeError()
	case <-c.readDeadline.Wait():
		return peerPacketEntry{}, os.ErrDeadlineExceeded
	case entry := <-c.readQueue:
		return entry, nil
	}
}

func (c *peerPacketConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.access.Lock()
	c.readWaitOptions = options
	c.access.Unlock()
	return false
}

func (c *peerPacketConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	entry, err := c.nextPacket()
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	c.access.Lock()
	options := c.readWaitOptions
	c.access.Unlock()
	return options.Copy(entry.buffer), entry.source, nil
}

func (c *peerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	entry, err := c.nextPacket()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, entry.buffer.Bytes())
	entry.buffer.Release()
	return n, entry.source.UDPAddr(), nil
}

func (c *peerPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	entry, err := c.nextPacket()
	if err != nil {
		return M.Socksaddr{}, err
	}
	if buffer.FreeLen() < entry.buffer.Len() {
		entry.buffer.Release()
		return entry.source, io.ErrShortBuffer
	}
	_, err = buffer.Write(entry.buffer.Bytes())
	entry.buffer.Release()
	if err != nil {
		return M.Socksaddr{}, err
	}
	return entry.source, nil
}

func (c *peerPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() || destination.Port == 0 {
		return 0, E.New("invalid destination: ", destination)
	}
	normalizedDest := M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	slot, err := c.getSlotForWrite(normalizedDest)
	if err != nil {
		return 0, err
	}
	return slot.conn.WriteTo(p, normalizedDest.UDPAddr())
}

func (c *peerPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if !destination.IsIP() || destination.Port == 0 {
		buffer.Release()
		return E.New("invalid destination: ", destination)
	}
	normalizedDest := M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	slot, err := c.getSlotForWrite(normalizedDest)
	if err != nil {
		buffer.Release()
		return err
	}
	return slot.pktConn.WritePacket(buffer, normalizedDest)
}

func (c *peerPacketConn) LocalAddr() net.Addr {
	c.access.Lock()
	addr := c.initialAddr
	c.access.Unlock()
	if addr != nil {
		return addr
	}
	return &net.UDPAddr{}
}

func (c *peerPacketConn) SetDeadline(t time.Time) error {
	return E.Errors(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *peerPacketConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	c.readDeadline.Set(t)
	return nil
}

func (c *peerPacketConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return net.ErrClosed
	}
	c.writeDeadline = t
	c.writeDeadlineWait.Set(t)
	close(c.writeDeadlineChanged)
	c.writeDeadlineChanged = make(chan struct{})
	var conns []net.PacketConn
	for _, slot := range c.slots {
		if slot != nil {
			conns = append(conns, slot.conn)
		}
	}
	c.access.Unlock()
	var err error
	for _, conn := range conns {
		err = E.Errors(err, conn.SetWriteDeadline(t))
	}
	return err
}

func (c *peerPacketConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		c.endpoint.unregisterPacketConn(c)
		c.access.Lock()
		c.closed = true
		c.readDeadline.Set(time.Time{})
		c.writeDeadlineWait.Set(time.Time{})
		var slots []*peerPacketSlot
		for i, slot := range c.slots {
			if slot != nil {
				slots = append(slots, slot)
				c.slots[i] = nil
			}
		}
		c.access.Unlock()

		c.cancel(net.ErrClosed)
		close(c.readDone)

		for _, slot := range slots {
			closeErr = E.Errors(closeErr, slot.conn.Close())
		}

		c.wg.Wait()

		for {
			select {
			case entry := <-c.readQueue:
				entry.buffer.Release()
			default:
				return
			}
		}
	})
	return closeErr
}
