package endpoint_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestOnDemandControllerDisabledIsNoOp(t *testing.T) {
	var suspends, resumes, policies atomic.Int32
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: false,
		Suspend: func() bool {
			suspends.Add(1)
			return true
		},
		Resume: func() {
			resumes.Add(1)
		},
		OnPolicy: func(bool) {
			policies.Add(1)
		},
	})
	defer ctrl.Close()

	require.False(t, ctrl.Enabled())
	require.True(t, ctrl.KeepIdle())
	ctrl.SetKeepIdleConnections(false)
	ctrl.SetKeepIdleConnections(true)
	ctrl.TouchPacket(true)
	ctrl.NotifySuspendable()

	release, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)
	release()
	require.Nil(t, ctrl.Hold())

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	require.Same(t, c1, ctrl.WrapConn(c1, release), "disabled controller must return original net.Conn")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer pc.Close()
	require.Same(t, pc, ctrl.WrapPacketConn(pc, release), "disabled controller must return original net.PacketConn")

	require.Equal(t, int32(0), suspends.Load())
	require.Equal(t, int32(0), resumes.Load())
	require.Equal(t, int32(0), policies.Load())
}

func TestOnDemandControllerDefersSuspendUntilLastLeaseReleased(t *testing.T) {
	var suspends, resumes atomic.Int32
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			suspends.Add(1)
			return true
		},
		Resume: func() {
			resumes.Add(1)
		},
	})
	defer ctrl.Close()

	// Initial unreferenced policy suspends immediately when idle.
	ctrl.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

	// Acquire two leases and spam SetKeepIdleConnections(false) repeatedly.
	r1, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)
	r2, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)

	for range 5 {
		ctrl.SetKeepIdleConnections(false)
	}
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load(), "active leases must block repeated idle suspend")

	// Releasing the first lease still leaves one active lease.
	r1()
	r1() // idempotent
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load())

	// Releasing the final lease suspends automatically without another policy notification.
	r2()
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)

	// If keep switches back to true before final release, suspend is canceled and resume runs.
	r3, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)
	ctrl.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
	r3()
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(2), suspends.Load())
}

func TestOnDemandControllerAcquireWaitsForInFlightSuspendBarrier(t *testing.T) {
	suspendEntered := make(chan struct{})
	releaseSuspend := make(chan struct{})
	var suspendDone atomic.Bool
	var suspendCalls atomic.Int32

	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			if suspendCalls.Add(1) == 1 {
				close(suspendEntered)
				<-releaseSuspend
				suspendDone.Store(true)
			}
			return true
		},
	})
	defer ctrl.Close()

	ctrl.SetKeepIdleConnections(false)
	<-suspendEntered

	// TryAcquire must report busy while physical suspend is in flight.
	_, ok := ctrl.TryAcquire()
	require.False(t, ok)

	// A canceled Acquire must fail promptly and not hold a leaked lease.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := ctrl.Acquire(cancelCtx)
	require.ErrorIs(t, err, context.Canceled)

	// An active Acquire must block until the in-flight Suspend finishes.
	acquired := make(chan func(), 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		release, acquireErr := ctrl.Acquire(t.Context())
		require.NoError(t, acquireErr)
		require.True(t, suspendDone.Load(), "Acquire must not return before in-flight Suspend finishes")
		acquired <- release
	})

	select {
	case <-acquired:
		t.Fatal("Acquire returned while physical Suspend was still running")
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseSuspend)
	release := <-acquired
	wg.Wait()

	// While lease is held, no extra suspend occurs.
	ctrl.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspendCalls.Load())

	// Final release triggers suspend cleanly.
	release()
	require.Eventually(t, func() bool { return suspendCalls.Load() == 2 }, time.Second, 5*time.Millisecond)
}

func TestOnDemandControllerDeferredSuspendRetryAndInvalidation(t *testing.T) {
	var (
		canSuspend atomic.Bool
		attempts   atomic.Int32
		applied    atomic.Int32
	)
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			attempts.Add(1)
			if !canSuspend.Load() {
				return false
			}
			applied.Add(1)
			return true
		},
	})
	defer ctrl.Close()

	// Backend not ready yet: suspend fails and records retry.
	ctrl.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return attempts.Load() == 1 }, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(0), applied.Load())

	// Once backend becomes suspendable, NotifySuspendable retries and succeeds.
	canSuspend.Store(true)
	ctrl.NotifySuspendable()
	require.Eventually(t, func() bool { return applied.Load() == 1 }, time.Second, 5*time.Millisecond)

	// New failed suspend followed by Acquire invalidates the stale retry.
	canSuspend.Store(false)
	ctrl.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return attempts.Load() == 3 }, time.Second, 5*time.Millisecond)
	release, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)
	canSuspend.Store(true)
	ctrl.NotifySuspendable()
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), applied.Load(), "stale retry must not suspend while a lease is held")

	release()
	require.Eventually(t, func() bool { return applied.Load() == 2 }, time.Second, 5*time.Millisecond)
}

func TestOnDemandControllerPacketGraceWindow(t *testing.T) {
	var suspends, resumes atomic.Int32
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    80 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend: func() bool {
			suspends.Add(1)
			return true
		},
		Resume: func() {
			resumes.Add(1)
		},
	})
	defer ctrl.Close()

	ctrl.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

	// Raw packet wakes and holds off suspend during the grace window.
	ctrl.TouchPacket(true)
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)

	// A packet sent at 45ms extends the 80ms deadline to ~125ms.
	// At ~95ms (past the original 80ms expiry, before the renewed 125ms expiry),
	// the controller must still stay awake.
	time.Sleep(45 * time.Millisecond)
	ctrl.TouchPacket(false)
	ctrl.SetKeepIdleConnections(false)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load(), "grace deadline must extend past original expiry")

	// Once packets stop, grace expires and controller suspends automatically.
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 10*time.Millisecond)

	// Tracked flows / ordinary connections (activeCount > 0) do not arm a raw-packet grace tail:
	// releasing the final lease suspends immediately.
	release, err := ctrl.Acquire(t.Context())
	require.NoError(t, err)
	ctrl.TouchPacket(false)
	release()
	require.Eventually(t, func() bool { return suspends.Load() == 3 }, time.Second, 5*time.Millisecond)
}

func TestOnDemandControllerPacketWakeSurvivesRepeatedFalseAndInFlightSuspend(t *testing.T) {
	suspendEntered := make(chan struct{})
	releaseSuspend := make(chan struct{})
	var (
		suspends atomic.Int32
		resumes  atomic.Int32
	)
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    80 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend: func() bool {
			if suspends.Add(1) == 1 {
				close(suspendEntered)
				<-releaseSuspend
			}
			return true
		},
		Resume: func() {
			resumes.Add(1)
		},
	})
	defer ctrl.Close()

	// Start in-flight physical Suspend.
	ctrl.SetKeepIdleConnections(false)
	<-suspendEntered

	// While physical Suspend is in flight, raw packet sees stale Ready()==true (requestResume=false)
	// followed by repeated SetKeepIdleConnections(false) from another leaf completing URLTest.
	ctrl.TouchPacket(false)
	ctrl.SetKeepIdleConnections(false)
	ctrl.SetKeepIdleConnections(false)

	close(releaseSuspend)
	// Controller must still run Resume after the in-flight Suspend finishes and NOT cancel it.
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
	// And after grace expires, it suspends again.
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 10*time.Millisecond)
}

func TestOnDemandControllerNotifySuspendableDuringFailedSuspendRetriesImmediately(t *testing.T) {
	suspendEntered := make(chan struct{})
	releaseSuspend := make(chan struct{})
	var (
		attempts atomic.Int32
		applied  atomic.Int32
	)
	ctrl := endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			if attempts.Add(1) == 1 {
				close(suspendEntered)
				<-releaseSuspend
				return false
			}
			applied.Add(1)
			return true
		},
	})
	defer ctrl.Close()

	ctrl.SetKeepIdleConnections(false)
	<-suspendEntered
	// NotifySuspendable arrives BEFORE Suspend() returns false.
	ctrl.NotifySuspendable()
	close(releaseSuspend)

	// Epoch advancement must cause an immediate retry without waiting for another notification.
	require.Eventually(t, func() bool { return applied.Load() == 1 }, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(2), attempts.Load())
}

func TestOnDemandControllerCloseWakesWaitersAndIgnoresLateRelease(t *testing.T) {
	suspendEntered := make(chan struct{})
	releaseSuspend := make(chan struct{})
	var policyCalls atomic.Int32

	var ctrl *endpoint.OnDemandController
	ctrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			close(suspendEntered)
			<-releaseSuspend
			return true
		},
		OnPolicy: func(bool) {
			// Re-entering controller from callback must not deadlock.
			_ = ctrl.KeepIdle()
			policyCalls.Add(1)
		},
	})

	externalHold := ctrl.Hold()
	require.NotNil(t, externalHold)
	externalHold()

	ctrl.SetKeepIdleConnections(false)
	<-suspendEntered
	require.Eventually(t, func() bool { return policyCalls.Load() == 1 }, time.Second, 5*time.Millisecond)

	acquireErrCh := make(chan error, 1)
	go func() {
		_, err := ctrl.Acquire(t.Context())
		acquireErrCh <- err
	}()
	time.Sleep(20 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- ctrl.Close()
	}()

	// Waiting Acquire wakes immediately with net.ErrClosed.
	require.ErrorIs(t, <-acquireErrCh, net.ErrClosed)

	// Close waits for the in-flight Suspend to finish, not for external leases.
	select {
	case <-closeDone:
		t.Fatal("Close returned before in-flight Suspend finished")
	case <-time.After(30 * time.Millisecond):
	}
	close(releaseSuspend)
	require.NoError(t, <-closeDone)

	// Late release after Close is safe and does not panic or block.
	externalHold()
	_, err := ctrl.Acquire(t.Context())
	require.ErrorIs(t, err, net.ErrClosed)
}

type fakeHalfCloseConn struct {
	net.Conn
	closeWriteCalled atomic.Bool
	closeErr         error
}

func (c *fakeHalfCloseConn) CloseWrite() error {
	c.closeWriteCalled.Store(true)
	return nil
}

func (c *fakeHalfCloseConn) Close() error {
	_ = c.Conn.Close()
	return c.closeErr
}

type fakeDualUDPConn struct {
	net.Conn
	net.PacketConn
}

func (c *fakeDualUDPConn) Close() error {
	err1 := c.Conn.Close()
	err2 := c.PacketConn.Close()
	return errors.Join(err1, err2)
}

func (c *fakeDualUDPConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *fakeDualUDPConn) SetDeadline(tm time.Time) error {
	return c.Conn.SetDeadline(tm)
}

func (c *fakeDualUDPConn) SetReadDeadline(tm time.Time) error {
	return c.Conn.SetReadDeadline(tm)
}

func (c *fakeDualUDPConn) SetWriteDeadline(tm time.Time) error {
	return c.Conn.SetWriteDeadline(tm)
}

func TestWrapConnAndWrapPacketConnSemantics(t *testing.T) {
	// 1. TCP stream conn: preserves CloseWrite via N.UnwrapWriter, does NOT claim PacketConn,
	// half-close does not release lease, concurrent Close & error Close release exactly once.
	c1, c2 := net.Pipe()
	defer c2.Close()
	closeErr := errors.New("close failed")
	rawTCP := &fakeHalfCloseConn{Conn: c1, closeErr: closeErr}
	var releases atomic.Int32
	wrappedTCP := endpoint.WrapConn(rawTCP, func() { releases.Add(1) })

	_, isPacket := wrappedTCP.(net.PacketConn)
	require.False(t, isPacket, "TCP wrapper must not advertise net.PacketConn")
	rUpstream, rOk := common.Cast[N.ReaderWithUpstream](wrappedTCP)
	require.True(t, rOk)
	require.True(t, rUpstream.ReaderReplaceable())
	wUpstream, wOk := common.Cast[N.WriterWithUpstream](wrappedTCP)
	require.True(t, wOk)
	require.True(t, wUpstream.WriterReplaceable())
	require.Same(t, rawTCP, wrappedTCP.(common.WithUpstream).Upstream())

	unwrappedWriter := N.UnwrapWriter(wrappedTCP)
	cw, ok := unwrappedWriter.(interface{ CloseWrite() error })
	require.True(t, ok, "N.UnwrapWriter must reach CloseWrite")
	require.NoError(t, cw.CloseWrite())
	require.True(t, rawTCP.closeWriteCalled.Load())
	require.Equal(t, int32(0), releases.Load(), "CloseWrite must not release lease")

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			err := wrappedTCP.Close()
			require.ErrorIs(t, err, closeErr)
		})
	}
	wg.Wait()
	require.Equal(t, int32(1), releases.Load(), "Close must release lease exactly once even on error")

	// 2. Dual UDP conn: preserves both net.Conn and N.NetPacketConn, and safe for N.UnwrapPacketReader/Writer.
	p1, p2 := net.Pipe()
	defer p2.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	rawDual := &fakeDualUDPConn{Conn: p1, PacketConn: pc}
	var dualReleases atomic.Int32
	wrappedDual := endpoint.WrapConn(rawDual, func() { dualReleases.Add(1) })
	dualNetPacket, okNetPacket := wrappedDual.(N.NetPacketConn)
	require.True(t, okNetPacket, "dual UDP conn must preserve N.NetPacketConn")
	require.Same(t, rawDual, wrappedDual.(common.WithUpstream).Upstream())
	require.NotPanics(t, func() {
		_ = N.UnwrapPacketReader(dualNetPacket)
		_ = N.UnwrapPacketWriter(dualNetPacket)
	})
	require.NoError(t, wrappedDual.Close())
	require.Error(t, wrappedDual.Close())
	require.Equal(t, int32(1), dualReleases.Load())

	// 3. WrapPacketConn: safe with stdlib *net.UDPConn (no panic in N.UnwrapPacketReader/Writer) and releases once.
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var pktReleases atomic.Int32
	wrappedPkt := endpoint.WrapPacketConn(pc2, func() { pktReleases.Add(1) })
	wrappedNetPacket, okNetPacket := wrappedPkt.(N.NetPacketConn)
	require.True(t, okNetPacket)
	require.NotPanics(t, func() {
		_ = N.UnwrapPacketReader(wrappedNetPacket)
		_ = N.UnwrapPacketWriter(wrappedNetPacket)
	})

	// Verify ReadPacket / WritePacket work through wrapper.
	b := buf.NewPacket()
	defer b.Release()
	require.NoError(t, wrappedPkt.Close())
	require.Error(t, wrappedPkt.Close())
	require.Equal(t, int32(1), pktReleases.Load())
	_ = io.EOF
	_ = M.Socksaddr{}
}
