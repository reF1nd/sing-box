package endpoint

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

func TestStartupCoordinatorSingleFlightAndCancel(t *testing.T) {
	parent := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	coord := NewStartupCoordinator("ep-a")
	coord.Initialize(parent, log.NewNOPFactory().Logger(), true, nil)

	var starts atomic.Int32
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var cleanupCount atomic.Int32

	startFn := func(scope *adapter.Scope) error {
		starts.Add(1)
		scope.Add(func() error {
			cleanupCount.Add(1)
			return nil
		})
		close(startedCh)
		<-releaseCh
		return nil
	}

	// First caller cancels its own ctx while startup is in flight; shared
	// startup must continue for the second caller and PostStart.
	ctx1, cancel1 := context.WithCancel(t.Context())
	err1Ch := make(chan error, 1)
	go func() {
		err1Ch <- coord.EnsureStarted(ctx1, nil, startFn)
	}()
	<-startedCh

	err2Ch := make(chan error, 1)
	go func() {
		err2Ch <- coord.EnsureStarted(t.Context(), nil, startFn)
	}()

	cancel1()
	require.ErrorIs(t, <-err1Ch, context.Canceled)

	close(releaseCh)
	require.NoError(t, <-err2Ch)
	require.Equal(t, int32(1), starts.Load())
	require.True(t, coord.Started())
	require.False(t, coord.InboundReady())

	// Second EnsureStarted (e.g. PostStart) is an idempotent no-op.
	require.NoError(t, coord.EnsureStarted(t.Context(), nil, startFn))
	require.Equal(t, int32(1), starts.Load())

	coord.EnableInbound()
	require.True(t, coord.InboundReady())

	require.NoError(t, parent.Close())
	require.False(t, coord.InboundReady())
	require.False(t, coord.Started())
	require.Equal(t, int32(1), cleanupCount.Load())
}

func TestStartupCoordinatorCloseWaitsAndReclaims(t *testing.T) {
	parent := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	coord := NewStartupCoordinator("ep-close")
	var onCloseCalled atomic.Bool
	coord.Initialize(parent, log.NewNOPFactory().Logger(), true, func() {
		onCloseCalled.Store(true)
	})

	startedCh := make(chan struct{})
	var cleanupOrder []int
	var cleanupMu sync.Mutex

	errCh := make(chan error, 1)
	go func() {
		errCh <- coord.EnsureStarted(t.Context(), nil, func(scope *adapter.Scope) error {
			scope.Add(func() error {
				cleanupMu.Lock()
				cleanupOrder = append(cleanupOrder, 1)
				cleanupMu.Unlock()
				return nil
			})
			close(startedCh)
			<-scope.Context().Done()
			scope.Add(func() error {
				cleanupMu.Lock()
				cleanupOrder = append(cleanupOrder, 2)
				cleanupMu.Unlock()
				return nil
			})
			return nil
		})
	}()
	<-startedCh

	require.NoError(t, parent.Close())
	require.True(t, onCloseCalled.Load())
	require.ErrorIs(t, <-errCh, net.ErrClosed)
	cleanupMu.Lock()
	require.Equal(t, []int{2, 1}, cleanupOrder)
	cleanupMu.Unlock()
}

func TestStartupCoordinatorPartialFailureReclaimsImmediately(t *testing.T) {
	parent := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	coord := NewStartupCoordinator("ep-fail")
	coord.Initialize(parent, log.NewNOPFactory().Logger(), true, nil)

	var cleaned atomic.Int32
	boom := errors.New("boom")
	err := coord.EnsureStarted(t.Context(), nil, func(scope *adapter.Scope) error {
		scope.Add(func() error {
			cleaned.Add(1)
			return nil
		})
		return boom
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, int32(1), cleaned.Load())
	require.False(t, coord.Started())

	// Subsequent caller sees cached failure without re-running startFn.
	err = coord.EnsureStarted(t.Context(), nil, func(scope *adapter.Scope) error {
		t.Fatal("startFn must not rerun after failure")
		return nil
	})
	require.ErrorIs(t, err, boom)
	require.NoError(t, parent.Close())
	require.Equal(t, int32(1), cleaned.Load())
}

func TestStartupGraphCycleDetection(t *testing.T) {
	graph := NewStartupGraph()
	nodeA := &StartupNode{tag: "ep-a"}
	nodeB := &StartupNode{tag: "ep-b"}
	nodeC := &StartupNode{tag: "ep-c"}

	// External callers (no owner) may wait concurrently without false cycles.
	r1, err := graph.BeginWait(t.Context(), nodeA)
	require.NoError(t, err)
	r2, err := graph.BeginWait(t.Context(), nodeA)
	require.NoError(t, err)
	r1()
	r2()

	// Direct self cycle: A -> A.
	ctxA := ContextWithStartupOwner(t.Context(), nodeA)
	_, err = graph.BeginWait(ctxA, nodeA)
	require.ErrorIs(t, err, ErrCircularStartupDependency)
	require.Contains(t, err.Error(), "ep-a -> ep-a")

	// Multi-node concurrent cycle: A -> B -> C -> A.
	relAB, err := graph.BeginWait(ctxA, nodeB)
	require.NoError(t, err)
	defer relAB()

	ctxB := ContextWithStartupOwner(t.Context(), nodeB)
	relBC, err := graph.BeginWait(ctxB, nodeC)
	require.NoError(t, err)

	ctxC := ContextWithStartupOwner(t.Context(), nodeC)
	_, err = graph.BeginWait(ctxC, nodeA)
	require.ErrorIs(t, err, ErrCircularStartupDependency)
	require.Contains(t, err.Error(), "ep-c -> ep-a -> ep-b -> ep-c")

	// Once B -> C is released, C -> A is no longer a cycle.
	relBC()
	relCA, err := graph.BeginWait(ctxC, nodeA)
	require.NoError(t, err)
	relCA()
}

type stubMarkerDialer struct {
	N.Dialer
	lastOwner *StartupNode
}

func (d *stubMarkerDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.lastOwner = StartupOwnerFromContext(ctx)
	return nil, nil
}

func (d *stubMarkerDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.lastOwner = StartupOwnerFromContext(ctx)
	return nil, nil
}

func TestWrapUnderlayDialerPreservesUpstreamAndTagsContext(t *testing.T) {
	inner := &stubMarkerDialer{}
	node := &StartupNode{tag: "wg-0"}
	wrapped := WrapUnderlayDialer(inner, node)

	casted, ok := common.Cast[*stubMarkerDialer](wrapped)
	require.True(t, ok)
	require.Same(t, inner, casted)

	_, err := wrapped.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.NoError(t, err)
	require.Same(t, node, inner.lastOwner)

	// Verify BeginWait works immediately under high concurrency without race.
	graph := NewStartupGraph()
	other := &StartupNode{tag: "ep-other"}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			rel, waitErr := graph.BeginWait(ContextWithStartupOwner(t.Context(), node), other)
			require.NoError(t, waitErr)
			time.Sleep(time.Millisecond)
			rel()
		})
	}
	wg.Wait()
}

func TestStartupDialContext(t *testing.T) {
	require.False(t, IsStartupDialFromContext(t.Context()))
	require.False(t, IsStartupDialFromContext(nil))
	startupCtx := ContextWithStartupDial(t.Context())
	require.True(t, IsStartupDialFromContext(startupCtx))
}
