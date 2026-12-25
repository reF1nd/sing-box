package leakcheck_test

import (
	"bytes"
	"context"
	"os"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/leakcheck"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

//go:noinline
func blockUntilReleased(ready chan<- struct{}, release <-chan struct{}) {
	close(ready)
	<-release
}

func waitReady(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func TestNonServiceLabelInheritsAcrossExitedCreator(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	childReady := make(chan struct{})
	childRelease := make(chan struct{})
	creatorDone := make(chan struct{})
	var (
		releaseOnce sync.Once
		childWG     sync.WaitGroup
	)
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(childRelease) })
		childWG.Wait()
	})

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	leakcheck.DoNonService(t.Context(), func(context.Context) {
		go func() {
			defer close(creatorDone)
			childWG.Go(func() {
				blockUntilReleased(childReady, childRelease)
			})
		}()
	})

	waitReady(t, creatorDone, "creator exit")
	waitReady(t, childReady, "child start")

	// Confirm the child goroutine is live in runtime.Stack with the non-service label
	// and without any common/leakcheck frame on its stack.
	require.Eventually(t, func() bool {
		dump := leakcheck.Dump(4 << 20)
		for block := range bytes.SplitSeq(dump, []byte("\n\n")) {
			if bytes.Contains(block, []byte("blockUntilReleased")) &&
				!bytes.Contains(block, []byte("\ngithub.com/sagernet/sing-box/common/leakcheck.")) &&
				bytes.Contains(block, []byte("sing_box.leakcheck")) {
				return true
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond)

	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "non-service child goroutine outliving creator must be excluded")
}

func TestNonServiceLabelRestoredAndWithoutNonServiceClears(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	var (
		callbackChildReady   = make(chan struct{})
		callbackChildRelease = make(chan struct{})
		afterChildReady      = make(chan struct{})
		afterChildRelease    = make(chan struct{})
		releaseOnce          sync.Once
		wg                   sync.WaitGroup
	)
	t.Cleanup(func() {
		releaseOnce.Do(func() {
			close(callbackChildRelease)
			close(afterChildRelease)
		})
		wg.Wait()
	})

	var check leakcheck.Check
	reports := make(chan leakcheck.Result, 1)
	check.Start(func() func(leakcheck.Result) {
		return func(r leakcheck.Result) {
			reports <- r
		}
	})

	parentCtx := pprof.WithLabels(t.Context(), pprof.Labels("caller", "kept"))
	pprof.SetGoroutineLabels(parentCtx)
	t.Cleanup(func() {
		pprof.SetGoroutineLabels(context.Background())
	})

	leakcheck.DoNonService(parentCtx, func(ctx context.Context) {
		leakcheck.WithoutNonService(ctx, func() {
			wg.Go(func() {
				callbackUnlabeledMarker(callbackChildReady, callbackChildRelease)
			})
		})
	})

	// After DoNonService returns, caller's labels must be restored without non-service marker.
	wg.Go(func() {
		postDoNonServiceMarker(afterChildReady, afterChildRelease)
	})

	waitReady(t, callbackChildReady, "callback child start")
	waitReady(t, afterChildReady, "post-DoNonService child start")

	check.Finish(leakcheck.ReasonStartError)

	select {
	case result := <-reports:
		stacks := string(result.Stacks)
		require.Contains(t, stacks, "callbackUnlabeledMarker")
		require.Contains(t, stacks, "postDoNonServiceMarker")
		require.Contains(t, stacks, "caller")
		require.Contains(t, stacks, "kept")
		require.NotContains(t, stacks, "sing_box.leakcheck")
	case <-time.After(C.StopTimeout + 3*time.Second):
		t.Fatal("expected leak report for callback and post-DoNonService children")
	}
}

func TestDisabledTracebackLabelsFallsBackConservatively(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=0")

	childReady := make(chan struct{})
	childRelease := make(chan struct{})
	var (
		releaseOnce sync.Once
		wg          sync.WaitGroup
	)
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(childRelease) })
		wg.Wait()
	})

	var check leakcheck.Check
	reports := make(chan leakcheck.Result, 1)
	check.Start(func() func(leakcheck.Result) {
		return func(r leakcheck.Result) {
			reports <- r
		}
	})

	leakcheck.DoNonService(t.Context(), func(context.Context) {
		wg.Go(func() {
			blockUntilReleased(childReady, childRelease)
		})
	})

	waitReady(t, childReady, "child start")
	check.Finish(leakcheck.ReasonStartError)

	select {
	case result := <-reports:
		require.Contains(t, string(result.Stacks), "blockUntilReleased")
	case <-time.After(C.StopTimeout + 3*time.Second):
		t.Fatal("expected conservative leak detection when tracebacklabels=0")
	}
}

//go:noinline
func callbackUnlabeledMarker(ready chan<- struct{}, release <-chan struct{}) {
	close(ready)
	<-release
}

//go:noinline
func postDoNonServiceMarker(ready chan<- struct{}, release <-chan struct{}) {
	close(ready)
	<-release
}

func TestBuildDefaultTracebackLabelsWithoutEnv(t *testing.T) {
	if os.Getenv("VERIFY_BUILD_TRACEBACKLABELS") == "" {
		t.Skip("set VERIFY_BUILD_TRACEBACKLABELS=1 with ffi.json runtime.godebugDefault ldflags to verify without GODEBUG env")
	}
	require.Empty(t, os.Getenv("GODEBUG"))

	childReady := make(chan struct{})
	childRelease := make(chan struct{})
	var (
		releaseOnce sync.Once
		wg          sync.WaitGroup
	)
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(childRelease) })
		wg.Wait()
	})

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	leakcheck.DoNonService(t.Context(), func(context.Context) {
		wg.Go(func() {
			blockUntilReleased(childReady, childRelease)
		})
	})

	waitReady(t, childReady, "child start")
	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "expected non-service child goroutine to be excluded via build default without GODEBUG env")
}
