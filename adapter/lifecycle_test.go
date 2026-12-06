package adapter

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

type blockingLifecycleComponent struct {
	mu           sync.Mutex
	order        []string
	initCalls    atomic.Int32
	startEntered chan struct{}
	releaseStart chan struct{}
	startCalls   atomic.Int32
}

func (c *blockingLifecycleComponent) record(name string) {
	c.mu.Lock()
	c.order = append(c.order, name)
	c.mu.Unlock()
}

func (c *blockingLifecycleComponent) snapshot() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.order))
	copy(out, c.order)
	return out
}

func (c *blockingLifecycleComponent) Start(stage StartStage, scope *Scope) error {
	switch stage {
	case StartStateInitialize:
		c.initCalls.Add(1)
		scope.Add(func() error {
			c.record("init")
			return nil
		})
	case StartStateStart:
		c.startCalls.Add(1)
		close(c.startEntered)
		<-c.releaseStart
		scope.Add(func() error {
			c.record("db-close")
			return nil
		})
		scope.Add(func() error {
			c.record("flush")
			return nil
		})
	}
	return nil
}

func TestScopeConcurrentCloseDrainsLateCleanupsInLIFOOrder(t *testing.T) {
	t.Parallel()

	scope := NewScope(t.Context(), log.NewNOPFactory().Logger())
	comp := &blockingLifecycleComponent{
		startEntered: make(chan struct{}),
		releaseStart: make(chan struct{}),
	}

	require.NoError(t, scope.Start("comp", comp, StartStateInitialize))

	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- scope.Start("comp", comp, StartStateStart)
	}()

	select {
	case <-comp.startEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for StartStateStart to begin")
	}

	// Concurrent Close must not deadlock waiting for the blocked Start.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- scope.Close()
	}()
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Scope.Close blocked while component Start was in flight")
	}

	// Earlier cleanup ran once; repeated Close while Start is still active is a no-op.
	require.Equal(t, []string{"init"}, comp.snapshot())
	require.NoError(t, scope.Close())
	require.Equal(t, []string{"init"}, comp.snapshot())

	// Release Start: late cleanups must drain strictly once in LIFO order before Start returns.
	close(comp.releaseStart)
	select {
	case err := <-startErrCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not exit after release")
	}

	require.Equal(t, []string{"init", "flush", "db-close"}, comp.snapshot())
	require.NoError(t, scope.Close())
	require.Equal(t, []string{"init", "flush", "db-close"}, comp.snapshot())
}

func TestScopeAddAfterCloseRunsImmediately(t *testing.T) {
	t.Parallel()

	scope := NewScope(t.Context(), log.NewNOPFactory().Logger())
	require.NoError(t, scope.Close())

	var calls atomic.Int32
	scope.Add(func() error {
		calls.Add(1)
		return nil
	})
	require.EqualValues(t, 1, calls.Load())
	require.NoError(t, scope.Close())
	require.EqualValues(t, 1, calls.Load())
}

func TestScopeStartAfterCloseDoesNotInvokeComponent(t *testing.T) {
	t.Parallel()

	scope := NewScope(t.Context(), log.NewNOPFactory().Logger())
	require.NoError(t, scope.Close())

	comp := &blockingLifecycleComponent{
		startEntered: make(chan struct{}),
		releaseStart: make(chan struct{}),
	}
	err := scope.Start("comp", comp, StartStateInitialize)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, comp.initCalls.Load())
	require.Zero(t, comp.startCalls.Load())
}
