//go:build with_ebpf && (linux || android)

package dialer

import (
	"context"
	"net"
	"runtime"
	"sync"
	"syscall"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/database64128/tfo-go/v2"
)

// EBPFSelfBypassRegistry is the socket-lifecycle surface consumed by dialers
// and endpoint-specific listeners. The network manager adapts sing-ebpf's
// ownership token to this cookie-level contract so socket creators do not
// depend on the library's concrete tracker or registration types.
type EBPFSelfBypassRegistry interface {
	NeedsUserspaceRegistration() bool
	NeedsUserspaceUnregister() bool
	RegisterEBPFSocket(syscall.RawConn) (cookie uint64, active bool, err error)
	EBPFSocketCookie(syscall.RawConn) (uint64, error)
	UnregisterEBPFSocket(cookie uint64) error
}

type ebpfSelfBypassRegistryProvider interface {
	EBPFSelfBypassRegistry() EBPFSelfBypassRegistry
}

func EBPFSelfBypassRegistryFrom(networkManager adapter.NetworkManager) EBPFSelfBypassRegistry {
	provider, loaded := networkManager.(ebpfSelfBypassRegistryProvider)
	if !loaded {
		return nil
	}
	return provider.EBPFSelfBypassRegistry()
}

// bindEBPFSelfBypassConnLifecycle pairs userspace socket registration with the
// returned connection's Close method. Kernel sock_release cleanup remains the
// fast path when available; this closes the gap on kernels where only the
// userspace registration fallback can be used.
func bindEBPFSelfBypassConnLifecycle(networkManager adapter.NetworkManager, conn net.Conn) net.Conn {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return conn
	}
	if !tracker.NeedsUserspaceUnregister() {
		return conn
	}
	if lazyConn, loaded := conn.(*slowOpenConn); loaded {
		lazyConn.setCloseHandler(func(tcpConn *net.TCPConn) {
			rawConn, err := tcpConn.SyscallConn()
			if err == nil {
				if cookie, cookieErr := tracker.EBPFSocketCookie(rawConn); cookieErr == nil {
					_ = tracker.UnregisterEBPFSocket(cookie)
				}
			}
		})
		return conn
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return conn
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return conn
	}
	return &selfBypassConn{Conn: conn, cleanup: EBPFSelfBypassCleanup(networkManager, rawConn), rawConn: rawConn}
}

func bindEBPFSelfBypassPacketConnLifecycle(networkManager adapter.NetworkManager, conn net.PacketConn) net.PacketConn {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return conn
	}
	if !tracker.NeedsUserspaceUnregister() {
		return conn
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return conn
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return conn
	}
	return &selfBypassPacketConn{PacketConn: conn, cleanup: EBPFSelfBypassCleanup(networkManager, rawConn), rawConn: rawConn}
}

// RegisterEBPFSelfBypassPacketConn records a successfully created packet
// socket. Callers must invoke this after ListenPacket succeeds: a
// net.ListenConfig control callback runs before bind and cannot unregister a
// cookie when the bind fails.
func RegisterEBPFSelfBypassPacketConn(networkManager adapter.NetworkManager, conn net.PacketConn) error {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return nil
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return nil
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return err
	}
	_, _, err = tracker.RegisterEBPFSocket(rawConn)
	return err
}

type selfBypassConn struct {
	net.Conn
	cleanup   func()
	rawConn   syscall.RawConn
	closeOnce sync.Once
	closeErr  error
}

func (c *selfBypassConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *selfBypassConn) DisableGSO() bool { return N.IsGSODisabled(c.Conn) }

func (c *selfBypassConn) SyscallConn() (syscall.RawConn, error) { return c.rawConn, nil }

// Only I/O may unwrap this adapter. The original owner must still close the
// wrapper to unregister the cookie before the socket FD is released.
func (c *selfBypassConn) Upstream() any           { return c.Conn }
func (c *selfBypassConn) ReaderReplaceable() bool { return true }
func (c *selfBypassConn) WriterReplaceable() bool { return true }

type selfBypassPacketConn struct {
	net.PacketConn
	cleanup   func()
	rawConn   syscall.RawConn
	closeOnce sync.Once
	closeErr  error
}

func (c *selfBypassPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cleanup != nil {
			c.cleanup()
		}
		c.closeErr = c.PacketConn.Close()
	})
	return c.closeErr
}

func (c *selfBypassPacketConn) DisableGSO() bool { return N.IsGSODisabled(c.PacketConn) }

func (c *selfBypassPacketConn) SyscallConn() (syscall.RawConn, error) { return c.rawConn, nil }

func (c *selfBypassPacketConn) Upstream() any           { return c.PacketConn }
func (c *selfBypassPacketConn) ReaderReplaceable() bool { return true }
func (c *selfBypassPacketConn) WriterReplaceable() bool { return true }

// EBPFSelfBypassCleanup returns an idempotent cleanup callback for a socket
// registered by AppendEBPFSelfBypass. External socket owners should invoke it
// immediately before closing the socket when the runtime has no kernel release
// hook, such as Tailscale's custom packet listener path.
func EBPFSelfBypassCleanup(networkManager adapter.NetworkManager, rawConn syscall.RawConn) func() {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil || !tracker.NeedsUserspaceUnregister() {
		return nil
	}
	// Read the cookie before returning the callback. The socket may be closed
	// through another reference before the owner invokes this callback.
	cookie, err := tracker.EBPFSocketCookie(rawConn)
	if err != nil {
		return nil
	}
	var once sync.Once
	return func() {
		once.Do(func() { _ = tracker.UnregisterEBPFSocket(cookie) })
	}
}

type selfBypassDialAttemptKey struct{}

type selfBypassDialAttempt struct {
	tracker EBPFSelfBypassRegistry
	access  sync.Mutex
	pending map[uint64]struct{}
	done    bool
}

var errSelfBypassDialDone = E.New("eBPF self-bypass dial attempt already finished")

func newSelfBypassDialAttempt(tracker EBPFSelfBypassRegistry) *selfBypassDialAttempt {
	return &selfBypassDialAttempt{tracker: tracker, pending: make(map[uint64]struct{})}
}

func (a *selfBypassDialAttempt) register(rawConn syscall.RawConn) error {
	cookie, active, err := a.tracker.RegisterEBPFSocket(rawConn)
	if err != nil {
		return err
	}
	if !active {
		return nil
	}
	a.access.Lock()
	if a.done {
		a.access.Unlock()
		_ = a.tracker.UnregisterEBPFSocket(cookie)
		return errSelfBypassDialDone
	}
	a.pending[cookie] = struct{}{}
	a.access.Unlock()
	return nil
}

// commit keeps the returned connection registered. It reports false when the
// winner cannot be identified, in which case cleanup must not run.
func (a *selfBypassDialAttempt) commit(conn net.Conn) bool {
	if conn == nil {
		return false
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return false
	}
	rawConn, err := syscallConn.SyscallConn()
	if err != nil {
		return false
	}
	cookie, err := a.tracker.EBPFSocketCookie(rawConn)
	if err != nil {
		return false
	}
	a.access.Lock()
	delete(a.pending, cookie)
	a.access.Unlock()
	return true
}

func (a *selfBypassDialAttempt) cleanup() {
	a.access.Lock()
	a.done = true
	pending := make([]uint64, 0, len(a.pending))
	for cookie := range a.pending {
		pending = append(pending, cookie)
	}
	clear(a.pending)
	a.access.Unlock()
	for _, cookie := range pending {
		_ = a.tracker.UnregisterEBPFSocket(cookie)
	}
}

func selfBypassDialAttemptFromContext(ctx context.Context) *selfBypassDialAttempt {
	if ctx == nil {
		return nil
	}
	attempt, _ := ctx.Value(selfBypassDialAttemptKey{}).(*selfBypassDialAttempt)
	return attempt
}

func appendEBPFSelfBypassDialer(networkManager adapter.NetworkManager, dialer *net.Dialer) {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return
	}
	baseControl := dialer.Control
	baseControlContext := dialer.ControlContext
	dialer.ControlContext = func(ctx context.Context, network, address string, rawConn syscall.RawConn) error {
		if baseControlContext != nil {
			if err := baseControlContext(ctx, network, address, rawConn); err != nil {
				return err
			}
		} else if baseControl != nil {
			if err := baseControl(network, address, rawConn); err != nil {
				return err
			}
		}
		if attempt := selfBypassDialAttemptFromContext(ctx); attempt != nil {
			return attempt.register(rawConn)
		}
		if !tracker.NeedsUserspaceRegistration() {
			return nil
		}
		_, _, err := tracker.RegisterEBPFSocket(rawConn)
		return err
	}
}

func (d *DefaultDialer) selfBypassTracker() EBPFSelfBypassRegistry {
	if d.networkManager == nil {
		return nil
	}
	tracker := EBPFSelfBypassRegistryFrom(d.networkManager)
	if tracker == nil {
		return nil
	}
	if !tracker.NeedsUserspaceRegistration() {
		return nil
	}
	return tracker
}

func (d *DefaultDialer) dialWithSelfBypass(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	tracker := d.selfBypassTracker()
	if tracker == nil {
		return dialer.DialContext(ctx, network, address)
	}
	attempt := newSelfBypassDialAttempt(tracker)
	dialContext := context.WithValue(ctx, selfBypassDialAttemptKey{}, attempt)
	conn, err := dialer.DialContext(dialContext, network, address)
	if err != nil {
		attempt.cleanup()
		return conn, err
	}
	if attempt.commit(conn) {
		attempt.cleanup()
	}
	return conn, nil
}

func (d *DefaultDialer) dialSlowWithSelfBypass(dialer *tfo.Dialer, ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	tracker := d.selfBypassTracker()
	if tracker == nil {
		return DialSlowContext(dialer, ctx, d.netns, network, destination)
	}
	if dialer.DisableTFO || N.NetworkName(network) != N.NetworkTCP {
		address := destination.AddrString()
		switch N.NetworkName(network) {
		case N.NetworkTCP, N.NetworkUDP:
			address = destination.String()
		}
		return d.dialWithSelfBypass(ctx, dialer.Dialer, network, address)
	}
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &slowOpenConn{
		dialer:      dialer,
		ctx:         dialCtx,
		cancel:      cancel,
		netns:       d.netns,
		network:     network,
		destination: destination,
		create:      make(chan struct{}),
		done:        make(chan struct{}),
		dialFunc: func(dialCtx context.Context, dialer *tfo.Dialer, network string, address string, payload []byte) (net.Conn, error) {
			attempt := newSelfBypassDialAttempt(tracker)
			attemptCtx := context.WithValue(dialCtx, selfBypassDialAttemptKey{}, attempt)
			conn, err := dialer.DialContext(attemptCtx, network, address, payload)
			if err != nil {
				attempt.cleanup()
				return conn, err
			}
			if attempt.commit(conn) {
				attempt.cleanup()
			}
			return conn, nil
		},
	}, nil
}

// CloseUnclaimedEBPFSelfBypass releases a prepared self-bypass that no eBPF
// inbound claimed during initialization. The box registers it at construction,
// so it runs last when the box closes.
func CloseUnclaimedEBPFSelfBypass(networkManager adapter.NetworkManager) error {
	closer, loaded := networkManager.(interface {
		CloseUnclaimedEBPFSelfBypass() error
	})
	if !loaded {
		return nil
	}
	return closer.CloseUnclaimedEBPFSelfBypass()
}

func PrepareEBPFSelfBypass(networkManager adapter.NetworkManager, inbounds []option.Inbound) error {
	localInstances := 0
	for _, inbound := range inbounds {
		switch inbound.Type {
		case C.TypeEBPF:
			ebpfOptions, loaded := inbound.Options.(*option.EBPFInboundOptions)
			if !loaded {
				return E.New("invalid eBPF inbound options")
			}
			localEnabled, _ := ebpfOptions.EffectiveEnablement()
			if localEnabled {
				localInstances++
			}
		}
	}
	if localInstances > 1 {
		return E.New("only one local or hybrid eBPF inbound is supported")
	}
	if localInstances == 0 {
		return nil
	}
	var tracker *commonEBPF.SelfBypass
	var err error
	if runtime.GOOS == "android" {
		tracker, err = commonEBPF.NewSelfBypassWithCapacity(commonEBPF.CompactSelfBypassSocketCapacity)
	} else {
		tracker, err = commonEBPF.NewSelfBypass()
	}
	if err != nil {
		return err
	}
	setter, loaded := networkManager.(interface {
		SetEBPFSelfBypass(*commonEBPF.SelfBypass) error
	})
	if !loaded {
		_ = tracker.Close()
		return E.New("network manager does not support eBPF self-bypass sockets")
	}
	if err = setter.SetEBPFSelfBypass(tracker); err != nil {
		_ = tracker.Close()
		return err
	}
	return nil
}

// AppendEBPFSelfBypass appends the eBPF self-bypass registration callback to a
// socket control chain. It is also used by integrations that create sockets
// outside DefaultDialer, such as endpoint-specific network stacks.
func AppendEBPFSelfBypass(networkManager adapter.NetworkManager, controlFunc control.Func) control.Func {
	tracker := EBPFSelfBypassRegistryFrom(networkManager)
	if tracker == nil {
		return controlFunc
	}
	selfBypassFunc := func(_ string, _ string, rawConn syscall.RawConn) error {
		if !tracker.NeedsUserspaceRegistration() {
			return nil
		}
		_, _, err := tracker.RegisterEBPFSocket(rawConn)
		return err
	}
	return control.Append(controlFunc, selfBypassFunc)
}

func appendEBPFSelfBypass(networkManager adapter.NetworkManager, dialerControl, listenerControl control.Func) (control.Func, control.Func) {
	return AppendEBPFSelfBypass(networkManager, dialerControl), AppendEBPFSelfBypass(networkManager, listenerControl)
}
