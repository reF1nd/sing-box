package endpoint

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const DefaultOnDemandPacketGrace = 30 * time.Second

// OnDemandOptions configures an OnDemandController for a single endpoint instance.
type OnDemandOptions struct {
	Enabled     bool
	PacketGrace time.Duration
	// ResumeOnPacket controls whether TouchPacket should schedule Resume when
	// a raw packet arrives during an in-flight Suspend or at the start of a new
	// grace window even if the caller observed a stale Ready()==true snapshot.
	ResumeOnPacket bool
	// Suspend puts the underlying transport to sleep. Returning false indicates
	// the backend is not yet in a suspendable state and should be retried once
	// NotifySuspendable is called.
	Suspend func() bool
	// Resume wakes the underlying transport when the endpoint becomes referenced
	// or receives an untracked raw packet (when ResumePacket is nil).
	Resume func()
	// ResumePacket optionally overrides Resume for raw packet wakes (e.g.
	// WireGuard system TUN packets that must respect networkPaused instead of
	// calling SetIdle(false)).
	ResumePacket func()
	// OnPolicy is called asynchronously outside the controller lock whenever the
	// keep-idle policy changes (for example, to propagate idle policy to internal
	// DNS resolver pools).
	OnPolicy func(keepIdle bool)
}

// OnDemandController serializes physical suspend/resume transitions for one
// on-demand endpoint instance and defers idle suspension while any activity
// lease or raw-packet grace window is active.
type OnDemandController struct {
	enabled        bool
	packetGrace    time.Duration
	resumeOnPacket bool
	suspendFn      func() bool
	resumeFn       func()
	resumePacketFn func()
	onPolicyFn     func(keepIdle bool)

	keepIdleAtomic          atomic.Bool
	activeCountAtomic       atomic.Int32
	packetGraceActiveAtomic atomic.Bool
	suspendingAtomic        atomic.Bool
	packetGraceDeadlineNano atomic.Int64

	access                sync.Mutex
	closed                bool
	keepIdle              bool
	activeCount           int
	packetGraceActive     bool
	packetGraceGen        uint64
	packetGraceTimer      *time.Timer
	draining              bool
	suspending            bool
	suspendRequested      bool
	suspendRetryPending   bool
	suspendableEpoch      uint64
	resumeRequested       bool
	packetResumeRequested bool
	policyDirty           bool
	stateUpdated          chan struct{}
}

func NewOnDemandController(options OnDemandOptions) *OnDemandController {
	grace := options.PacketGrace
	if grace <= 0 {
		grace = DefaultOnDemandPacketGrace
	}
	resumePacketFn := options.ResumePacket
	if resumePacketFn == nil {
		resumePacketFn = options.Resume
	}
	ctrl := &OnDemandController{
		enabled:        options.Enabled,
		packetGrace:    grace,
		resumeOnPacket: options.ResumeOnPacket,
		suspendFn:      options.Suspend,
		resumeFn:       options.Resume,
		resumePacketFn: resumePacketFn,
		onPolicyFn:     options.OnPolicy,
		keepIdle:       true,
		stateUpdated:   make(chan struct{}),
	}
	ctrl.keepIdleAtomic.Store(true)
	return ctrl
}

func (c *OnDemandController) Enabled() bool {
	return c != nil && c.enabled
}

// KeepIdle reports the latest keep-idle policy set by ReferenceManager.
func (c *OnDemandController) KeepIdle() bool {
	if c == nil || !c.enabled {
		return true
	}
	return c.keepIdleAtomic.Load()
}

// SetKeepIdleConnections updates the idle retention policy. When keep is false
// and no activity leases or packet grace windows remain, physical suspension is
// scheduled on the serialized executor.
func (c *OnDemandController) SetKeepIdleConnections(keep bool) {
	if c == nil || !c.enabled {
		return
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	policyChanged := c.keepIdle != keep
	c.keepIdle = keep
	c.keepIdleAtomic.Store(keep)
	if policyChanged && c.onPolicyFn != nil {
		c.policyDirty = true
	}
	if keep {
		c.stopPacketGraceLocked()
		c.suspendRequested = false
		c.suspendRetryPending = false
		c.packetResumeRequested = false
		if c.resumeFn != nil {
			c.resumeRequested = true
		}
	} else if c.activeCount == 0 && !c.packetGraceActive {
		c.resumeRequested = false
		c.packetResumeRequested = false
		c.suspendRequested = true
	}
	c.ensureDrainerLocked()
	c.access.Unlock()
}

// Acquire registers an active lease and waits for any already in-flight
// physical suspend to finish before returning. When disabled, it returns a
// no-op release function without blocking.
func (c *OnDemandController) Acquire(ctx context.Context) (func(), error) {
	if c == nil || !c.enabled {
		return noopRelease, nil
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil, net.ErrClosed
	}
	c.activeCount++
	c.activeCountAtomic.Store(int32(c.activeCount))
	c.suspendRequested = false
	c.suspendRetryPending = false
	for c.suspending && !c.closed {
		updated := c.stateUpdated
		c.access.Unlock()
		select {
		case <-updated:
		case <-ctx.Done():
			c.releaseLease()
			return nil, ctx.Err()
		}
		c.access.Lock()
	}
	if c.closed {
		c.activeCount--
		c.activeCountAtomic.Store(int32(c.activeCount))
		c.access.Unlock()
		return nil, net.ErrClosed
	}
	c.access.Unlock()
	return sync.OnceFunc(c.releaseLease), nil
}

// Hold registers an active lease without blocking (suitable for synchronous
// callbacks such as L3 flow trackers). Returns nil when disabled or closed.
func (c *OnDemandController) Hold() func() {
	if c == nil || !c.enabled {
		return nil
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.activeCount++
	c.activeCountAtomic.Store(int32(c.activeCount))
	c.suspendRequested = false
	c.suspendRetryPending = false
	c.access.Unlock()
	return sync.OnceFunc(c.releaseLease)
}

// TryAcquire attempts to acquire an active lease without blocking. It returns
// (release, true) immediately unless the controller is closed or a physical
// suspend is currently in flight (in which case callers should fall back to
// Acquire on an asynchronous goroutine).
func (c *OnDemandController) TryAcquire() (func(), bool) {
	if c == nil || !c.enabled {
		return noopRelease, true
	}
	c.access.Lock()
	if c.closed || c.suspending {
		c.access.Unlock()
		return nil, false
	}
	c.activeCount++
	c.activeCountAtomic.Store(int32(c.activeCount))
	c.suspendRequested = false
	c.suspendRetryPending = false
	c.access.Unlock()
	return sync.OnceFunc(c.releaseLease), true
}

// TouchPacket records raw packet activity that has no connection or flow owner
// (e.g. host-routed packets on a system TUN interface). It never blocks the
// caller: when referenced and no resume is needed it exits after a single
// atomic load; when unreferenced and already inside a grace window with no
// resume/suspend in flight it extends the exact deadline with a Dekker-ordered
// store/load check and zero lock/timer allocation. Tracked flows and ordinary
// connections (activeCount > 0) keep the endpoint alive via their own leases
// without arming a 30s raw-packet grace tail.
func (c *OnDemandController) TouchPacket(requestResume bool) {
	if c == nil || !c.enabled {
		return
	}
	if !requestResume {
		if c.keepIdleAtomic.Load() {
			return
		}
		if c.packetGraceActiveAtomic.Load() && !c.suspendingAtomic.Load() {
			if c.activeCountAtomic.Load() > 0 {
				return
			}
			c.packetGraceDeadlineNano.Store(time.Now().Add(c.packetGrace).UnixNano())
			if c.packetGraceActiveAtomic.Load() && !c.suspendingAtomic.Load() {
				return
			}
		}
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	c.suspendRequested = false
	c.suspendRetryPending = false
	wasGraceActive := c.packetGraceActive
	if !c.keepIdle && c.activeCount == 0 {
		deadline := time.Now().Add(c.packetGrace)
		c.packetGraceDeadlineNano.Store(deadline.UnixNano())
		if !wasGraceActive {
			c.armPacketGraceLocked(c.packetGrace)
		}
	}
	if c.resumePacketFn != nil && (requestResume || (c.resumeOnPacket && (c.suspending || (!wasGraceActive && c.activeCount == 0 && !c.keepIdle)))) {
		c.packetResumeRequested = true
		c.ensureDrainerLocked()
	}
	c.access.Unlock()
}

// WrapConn wraps conn with the lease release callback only when on-demand
// control is enabled; otherwise it returns conn unchanged with zero allocation.
func (c *OnDemandController) WrapConn(conn net.Conn, release func()) net.Conn {
	if c == nil || !c.enabled {
		return conn
	}
	return WrapConn(conn, release)
}

// WrapPacketConn wraps conn with the lease release callback only when on-demand
// control is enabled; otherwise it returns conn unchanged with zero allocation.
func (c *OnDemandController) WrapPacketConn(conn net.PacketConn, release func()) net.PacketConn {
	if c == nil || !c.enabled {
		return conn
	}
	return WrapPacketConn(conn, release)
}

// NotifySuspendable notifies the controller that the underlying backend has
// transitioned to a state where a previously deferred Suspend attempt can now
// be retried (for example, Tailscale entering ipn.Running).
func (c *OnDemandController) NotifySuspendable() {
	if c == nil || !c.enabled {
		return
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return
	}
	c.suspendableEpoch++
	c.suspendRetryPending = false
	if !c.keepIdle && c.activeCount == 0 && !c.packetGraceActive {
		c.suspendRequested = true
		c.ensureDrainerLocked()
	}
	c.access.Unlock()
}

// Close marks the controller closed, wakes any waiting Acquire callers with
// net.ErrClosed, cancels any pending packet grace timer, and waits for any
// in-flight physical transition to finish without waiting on external leases.
func (c *OnDemandController) Close() error {
	if c == nil {
		return nil
	}
	c.access.Lock()
	if !c.closed {
		c.closed = true
		c.stopPacketGraceLocked()
		c.suspendRequested = false
		c.suspendRetryPending = false
		c.resumeRequested = false
		c.packetResumeRequested = false
		c.policyDirty = false
		c.broadcastLocked()
	}
	for c.draining {
		updated := c.stateUpdated
		c.access.Unlock()
		<-updated
		c.access.Lock()
	}
	c.access.Unlock()
	return nil
}

func (c *OnDemandController) releaseLease() {
	c.access.Lock()
	c.activeCount--
	c.activeCountAtomic.Store(int32(c.activeCount))
	if c.activeCount == 0 && !c.closed && !c.keepIdle && !c.packetGraceActive {
		c.suspendRequested = true
		c.ensureDrainerLocked()
	}
	c.access.Unlock()
}

func (c *OnDemandController) armPacketGraceLocked(delay time.Duration) {
	c.packetGraceActive = true
	c.packetGraceActiveAtomic.Store(true)
	c.packetGraceGen++
	gen := c.packetGraceGen
	if c.packetGraceTimer != nil {
		c.packetGraceTimer.Stop()
	}
	c.packetGraceTimer = time.AfterFunc(delay, func() {
		c.onPacketGraceExpired(gen)
	})
}

func (c *OnDemandController) stopPacketGraceLocked() {
	c.packetGraceActive = false
	c.packetGraceActiveAtomic.Store(false)
	c.packetGraceGen++
	if c.packetGraceTimer != nil {
		c.packetGraceTimer.Stop()
		c.packetGraceTimer = nil
	}
}

func (c *OnDemandController) onPacketGraceExpired(gen uint64) {
	c.access.Lock()
	if c.closed || c.packetGraceGen != gen {
		c.access.Unlock()
		return
	}
	// Dekker-ordered handoff with TouchPacket's lock-free fast path:
	// clear packetGraceActiveAtomic BEFORE re-reading packetGraceDeadlineNano.
	c.packetGraceActiveAtomic.Store(false)
	if !c.keepIdle {
		deadline := time.Unix(0, c.packetGraceDeadlineNano.Load())
		if remaining := time.Until(deadline); remaining > 0 {
			c.armPacketGraceLocked(remaining)
			c.access.Unlock()
			return
		}
	}
	c.packetGraceActive = false
	c.packetGraceTimer = nil
	if !c.keepIdle && c.activeCount == 0 {
		c.suspendRequested = true
		c.ensureDrainerLocked()
	}
	c.access.Unlock()
}

func (c *OnDemandController) broadcastLocked() {
	close(c.stateUpdated)
	c.stateUpdated = make(chan struct{})
}

func (c *OnDemandController) ensureDrainerLocked() {
	if c.draining || c.closed {
		return
	}
	if !c.policyDirty && !c.resumeRequested && !c.packetResumeRequested && !c.suspendRequested {
		return
	}
	c.draining = true
	go c.drain()
}

func (c *OnDemandController) drain() {
	for {
		c.access.Lock()
		if c.closed {
			c.draining = false
			c.suspending = false
			c.suspendingAtomic.Store(false)
			c.broadcastLocked()
			c.access.Unlock()
			return
		}
		if c.policyDirty {
			keep := c.keepIdle
			c.policyDirty = false
			onPolicy := c.onPolicyFn
			c.access.Unlock()
			if onPolicy != nil {
				onPolicy(keep)
			}
			continue
		}
		if c.resumeRequested {
			c.resumeRequested = false
			c.packetResumeRequested = false
			resumeFn := c.resumeFn
			c.access.Unlock()
			if resumeFn != nil {
				resumeFn()
			}
			continue
		}
		if c.packetResumeRequested {
			c.packetResumeRequested = false
			resumePacketFn := c.resumePacketFn
			c.access.Unlock()
			if resumePacketFn != nil {
				resumePacketFn()
			}
			continue
		}
		if c.suspendRequested {
			c.suspendRequested = false
			if c.keepIdle || c.activeCount > 0 || c.packetGraceActive {
				c.access.Unlock()
				continue
			}
			suspendFn := c.suspendFn
			if suspendFn == nil {
				c.access.Unlock()
				continue
			}
			epoch := c.suspendableEpoch
			c.suspending = true
			c.suspendingAtomic.Store(true)
			c.access.Unlock()

			applied := suspendFn()

			c.access.Lock()
			c.suspending = false
			c.suspendingAtomic.Store(false)
			if !applied && !c.closed && !c.keepIdle && c.activeCount == 0 && !c.packetGraceActive {
				if c.suspendableEpoch != epoch {
					c.suspendRequested = true
				} else {
					c.suspendRetryPending = true
				}
			}
			c.broadcastLocked()
			c.access.Unlock()
			continue
		}
		c.draining = false
		c.broadcastLocked()
		c.access.Unlock()
		return
	}
}

func noopRelease() {}

// WrapConn attaches an on-demand release callback to conn's Close while
// preserving Upstream(), ReaderReplaceable/WriterReplaceable, and dual
// net.Conn + net.PacketConn implementations (such as connected UDP sockets).
func WrapConn(conn net.Conn, release func()) net.Conn {
	if conn == nil || release == nil {
		return conn
	}
	onceRelease := sync.OnceFunc(release)
	if packetConn, isPacketConn := conn.(net.PacketConn); isPacketConn {
		_, readerReplaceable := conn.(N.PacketReader)
		_, writerReplaceable := conn.(N.PacketWriter)
		return &onDemandDualConn{
			Conn:              conn,
			packetConn:        bufio.NewPacketConn(packetConn),
			readerReplaceable: readerReplaceable,
			writerReplaceable: writerReplaceable,
			release:           onceRelease,
		}
	}
	return &onDemandConn{
		Conn:    conn,
		release: onceRelease,
	}
}

// WrapPacketConn attaches an on-demand release callback to conn's Close while
// preserving N.NetPacketConn, Upstream(), and safe replaceable hints.
func WrapPacketConn(conn net.PacketConn, release func()) net.PacketConn {
	if conn == nil || release == nil {
		return conn
	}
	return &onDemandPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		release:       sync.OnceFunc(release),
	}
}

type onDemandConn struct {
	net.Conn
	release func()
}

func (c *onDemandConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func (c *onDemandConn) ReaderReplaceable() bool {
	return true
}

func (c *onDemandConn) WriterReplaceable() bool {
	return true
}

func (c *onDemandConn) Upstream() any {
	return c.Conn
}

type onDemandDualConn struct {
	net.Conn
	packetConn        N.NetPacketConn
	readerReplaceable bool
	writerReplaceable bool
	release           func()
}

func (c *onDemandDualConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.packetConn.ReadFrom(p)
}

func (c *onDemandDualConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.packetConn.WriteTo(p, addr)
}

func (c *onDemandDualConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return c.packetConn.ReadPacket(buffer)
}

func (c *onDemandDualConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.packetConn.WritePacket(buffer, destination)
}

func (c *onDemandDualConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func (c *onDemandDualConn) ReaderReplaceable() bool {
	return c.readerReplaceable
}

func (c *onDemandDualConn) WriterReplaceable() bool {
	return c.writerReplaceable
}

func (c *onDemandDualConn) Upstream() any {
	return c.Conn
}

type onDemandPacketConn struct {
	N.NetPacketConn
	release func()
}

func (c *onDemandPacketConn) Close() error {
	defer c.release()
	return c.NetPacketConn.Close()
}

func (c *onDemandPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *onDemandPacketConn) WriterReplaceable() bool {
	return true
}

func (c *onDemandPacketConn) Upstream() any {
	return c.NetPacketConn
}
