//go:build linux

package process

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProcessPathGlobalHitSkipsUIDScan(t *testing.T) {
	var scopes []uint32
	c := newProcessPathCache(func(_ context.Context, uid uint32) (map[uint32][]string, error) {
		scopes = append(scopes, uid)
		if uid == processScanAllUsers {
			return map[uint32][]string{1: {"netd"}, 2: {"netd", "helper"}}, nil
		}
		return nil, nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 1, 10001, true)
	require.NoError(t, err)
	paths, err := c.find(context.Background(), 2, 10002, true)
	require.NoError(t, err)
	require.Equal(t, []string{"netd", "helper"}, paths)
	require.Equal(t, []uint32{10001, processScanAllUsers}, scopes)
}

func TestProcessPathNewInodeAndLoggingBudget(t *testing.T) {
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, uid uint32) (map[uint32][]string, error) {
		calls.Add(1)
		if uid == processScanAllUsers {
			return map[uint32][]string{uint32(calls.Load()): {"netd"}}, nil
		}
		return nil, nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 2, 10001, false)
	require.NoError(t, err)
	_, err = c.find(context.Background(), 4, 10001, false)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())
	// A deferred logging lookup must not poison the full lookup's cache.
	paths, err := c.find(context.Background(), 4, 10001, true)
	require.NoError(t, err)
	require.Equal(t, []string{"netd"}, paths)
	require.EqualValues(t, 4, calls.Load())
}

func TestProcessPathNegativeCache(t *testing.T) {
	var calls atomic.Int32
	var clock atomic.Int64
	c := newProcessPathCache(func(context.Context, uint32) (map[uint32][]string, error) { calls.Add(1); return nil, nil })
	c.now = func() time.Time { return time.Unix(0, clock.Load()) }
	defer c.close()
	for range 2 {
		_, err := c.find(context.Background(), 1, 10001, true)
		require.ErrorIs(t, err, ErrNotFound)
	}
	require.EqualValues(t, 2, calls.Load())
	// A different inode is not a cached miss, even within the lifetime.
	_, err := c.find(context.Background(), 2, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 4, calls.Load())
	clock.Store(int64(processPathMissLifetime + time.Nanosecond))
	_, err = c.find(context.Background(), 1, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 6, calls.Load())
}

func TestProcessPathConcurrentScanAndCancellation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	c := newProcessPathCache(func(context.Context, uint32) (map[uint32][]string, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return map[uint32][]string{1: {"one"}, 2: {"two"}}, nil
	})
	defer c.close()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := c.find(ctx, 1, 42, true); first <- err }()
	<-started
	cancel()
	require.ErrorIs(t, <-first, context.Canceled)
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			paths, err := c.find(context.Background(), 2, 42, true)
			require.NoError(t, err)
			require.Equal(t, []string{"two"}, paths)
		})
	}
	close(release)
	group.Wait()
	require.EqualValues(t, 1, calls.Load())
}

func TestProcessPathSingleActiveScanAcrossUIDs(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	c := newProcessPathCache(func(_ context.Context, scope uint32) (map[uint32][]string, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		if scope == 1001 {
			close(firstStarted)
			<-releaseFirst
			return map[uint32][]string{1: {"app1"}}, nil
		}
		return map[uint32][]string{2: {"app2"}}, nil
	})
	defer c.close()

	var wg sync.WaitGroup
	wg.Go(func() {
		paths, err := c.find(context.Background(), 1, 1001, true)
		require.NoError(t, err)
		require.Equal(t, []string{"app1"}, paths)
	})
	<-firstStarted
	for range 8 {
		wg.Go(func() {
			paths, err := c.find(context.Background(), 2, 1002, true)
			require.NoError(t, err)
			require.Equal(t, []string{"app2"}, paths)
		})
	}
	time.Sleep(20 * time.Millisecond)
	require.EqualValues(t, 1, inFlight.Load(), "cross-UID lookups must serialize behind the single active scan")
	close(releaseFirst)
	wg.Wait()
	require.EqualValues(t, 1, maxInFlight.Load())
}

func TestProcessPathResetDiscardsOldScan(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, _ uint32) (map[uint32][]string, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return map[uint32][]string{1: {"old"}}, nil
		}
		return map[uint32][]string{1: {"new"}}, nil
	})
	defer c.close()
	result := make(chan error, 1)
	go func() { _, err := c.find(context.Background(), 1, 42, true); result <- err }()
	<-started
	c.access.Lock()
	oldScan := c.activeScan
	c.access.Unlock()
	require.NotNil(t, oldScan)
	c.reset()
	require.ErrorIs(t, <-result, context.Canceled)
	paths, err := c.find(context.Background(), 1, 42, true)
	require.NoError(t, err)
	require.Equal(t, []string{"new"}, paths)
	close(release)
	<-oldScan.done
	require.Equal(t, []string{"new"}, c.cached(1, 42))
	c.close()
	_, err = c.find(context.Background(), 1, 42, true)
	require.ErrorIs(t, err, context.Canceled)
}

func TestProcessPathScanErrorIsNotNegativeCached(t *testing.T) {
	var calls atomic.Int32
	failure := errors.New("procfs unavailable")
	c := newProcessPathCache(func(context.Context, uint32) (map[uint32][]string, error) {
		if calls.Add(1) == 1 {
			return nil, failure
		}
		return map[uint32][]string{1: {"ok"}}, nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 1, 42, true)
	require.ErrorIs(t, err, failure)
	paths, err := c.find(context.Background(), 1, 42, true)
	require.NoError(t, err)
	require.Equal(t, []string{"ok"}, paths)
}

func TestProcessPathCacheCapacity(t *testing.T) {
	c := newProcessPathCache(func(context.Context, uint32) (map[uint32][]string, error) { return nil, nil })
	defer c.close()
	for i := range uint32(processPathMissCapacity + 10) {
		_, err := c.find(context.Background(), i, i, true)
		require.ErrorIs(t, err, ErrNotFound)
	}
	c.access.Lock()
	defer c.access.Unlock()
	require.LessOrEqual(t, len(c.snapshots), processPathCapacity)
	require.LessOrEqual(t, len(c.misses), processPathMissCapacity)
}

func TestProcessPathConcurrentMissTriggersFreshSharedScan(t *testing.T) {
	type findResult struct {
		paths []string
		err   error
	}
	waitSignal := func(ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}
	waitResult := func(ch <-chan findResult, label string) findResult {
		t.Helper()
		select {
		case res := <-ch:
			return res
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
			return findResult{}
		}
	}

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	joinedScan1 := make(chan struct{}, 4)
	joinedScan2 := make(chan struct{}, 2)
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, _ uint32) (map[uint32][]string, error) {
		switch calls.Add(1) {
		case 1:
			close(firstStarted)
			<-releaseFirst
			// Scan 1 already walked the PID before inodes 2 and 3 were opened.
			return map[uint32][]string{1: {"/app/one"}}, nil
		case 2:
			close(secondStarted)
			<-releaseSecond
			return map[uint32][]string{1: {"/app/one"}, 2: {"/app/two"}, 3: {"/app/three"}}, nil
		default:
			return map[uint32][]string{1: {"/app/one"}, 2: {"/app/two"}, 3: {"/app/three"}, 4: {"/app/four"}}, nil
		}
	})
	c.isAndroid = true
	c.onJoinScan = func(seq uint64) {
		switch seq {
		case 1:
			joinedScan1 <- struct{}{}
		case 2:
			joinedScan2 <- struct{}{}
		}
	}
	defer c.close()

	firstDone := make(chan findResult, 1)
	go func() {
		paths, err := c.find(context.Background(), 1, 10001, true)
		firstDone <- findResult{paths: paths, err: err}
	}()
	waitSignal(firstStarted, "scan 1 start")

	// Three required lookups and one logging lookup (distinct inode 4) arrive
	// while scan 1 is in flight. Required lookups must not treat scan 1 as an
	// authoritative miss, and instead share scan 2.
	secondDone := make(chan findResult, 1)
	thirdDone := make(chan findResult, 1)
	missingDone := make(chan findResult, 1)
	loggingDone := make(chan findResult, 1)
	go func() {
		paths, err := c.find(context.Background(), 2, 10001, true)
		secondDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 3, 10001, true)
		thirdDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 99, 10001, true)
		missingDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 4, 10001, false)
		loggingDone <- findResult{paths: paths, err: err}
	}()
	for range 4 {
		waitSignal(joinedScan1, "waiter joining scan 1")
	}

	close(releaseFirst)
	firstRes := waitResult(firstDone, "inode 1 result")
	require.NoError(t, firstRes.err)
	require.Equal(t, []string{"/app/one"}, firstRes.paths)
	loggingRes := waitResult(loggingDone, "logging inode 4 result")
	require.ErrorIs(t, loggingRes.err, ErrNotFound)

	waitSignal(secondStarted, "scan 2 start")
	for range 2 {
		waitSignal(joinedScan2, "waiter joining scan 2")
	}
	close(releaseSecond)

	secondRes := waitResult(secondDone, "inode 2 result")
	require.NoError(t, secondRes.err)
	require.Equal(t, []string{"/app/two"}, secondRes.paths)
	thirdRes := waitResult(thirdDone, "inode 3 result")
	require.NoError(t, thirdRes.err)
	require.Equal(t, []string{"/app/three"}, thirdRes.paths)
	missingRes := waitResult(missingDone, "inode 99 result")
	require.ErrorIs(t, missingRes.err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())

	// Inode 99 was genuinely absent from scan 2 (which started after the request),
	// so it is negative-cached and does not trigger a 3rd scan.
	_, err := c.find(context.Background(), 99, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())

	// Inode 4 was only searched by the logging lookup during scan 1, so it must
	// not be negative-cached; a required lookup refreshes and resolves it.
	paths, err := c.find(context.Background(), 4, 10001, true)
	require.NoError(t, err)
	require.Equal(t, []string{"/app/four"}, paths)
	require.EqualValues(t, 3, calls.Load())
}
