package group

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	adapterOutbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

const testLoadBalanceProbeURL = "http://probe.example.invalid/generate_204"

type loadBalanceContextMarkerKey struct{}

func newNoContentPipeConn(ctx context.Context, delay time.Duration) net.Conn {
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		request, err := http.ReadRequest(bufio.NewReader(serverConn))
		if err != nil {
			return
		}
		_ = request.Body.Close()
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		}
		_, _ = io.WriteString(serverConn, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	return clientConn
}

func requireMutexUnlocked(t *testing.T, mu *sync.Mutex, name string) {
	t.Helper()
	require.True(t, mu.TryLock(), "%s should be unlocked", name)
	mu.Unlock()
}

func requireMutexLocked(t *testing.T, mu *sync.Mutex, name string) {
	t.Helper()
	locked := !mu.TryLock()
	if !locked {
		mu.Unlock()
	}
	require.True(t, locked, "%s should be locked", name)
}

func waitMutexCycle(t *testing.T, mu *sync.Mutex, name string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		mu.Lock()
		mu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s to unlock", name)
	}
}

func waitSignal[T any](t *testing.T, ch <-chan T, desc string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		var zero T
		t.Fatalf("timed out waiting for %s", desc)
		return zero
	}
}

func requireNoSignal[T any](t *testing.T, ch <-chan T, desc string) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("unexpected %s: %v", desc, v)
	default:
	}
}

type errObservingContext struct {
	context.Context
	mu            *sync.Mutex
	once          sync.Once
	errCalled     chan struct{}
	heldLockOnErr atomic.Bool
}

func newErrObservingContext(ctx context.Context, mu *sync.Mutex) *errObservingContext {
	return &errObservingContext{
		Context:   ctx,
		mu:        mu,
		errCalled: make(chan struct{}),
	}
}

func (c *errObservingContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() {
		if c.mu.TryLock() {
			c.mu.Unlock()
		} else {
			c.heldLockOnErr.Store(true)
		}
		close(c.errCalled)
	})
	return err
}

func TestLoadBalanceURLTestRecursesAndForcesRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		pipeDial := func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			return newNoContentPipeConn(dialCtx, 10*time.Millisecond), nil
		}
		leafOne := &loadBalanceURLTestOutbound{tag: "leaf-one", dialFunc: pipeDial}
		leafTwo := &loadBalanceURLTestOutbound{tag: "leaf-two", dialFunc: pipeDial}
		manager := &loadBalanceURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
		history := urltest.NewHistoryStorage()
		nestedGroup := &LoadBalanceGroup{
			ctx:       ctx,
			tag:       "nested",
			outbound:  manager,
			logger:    log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{leafOne, leafTwo},
			link:      testLoadBalanceProbeURL,
			interval:  time.Hour,
			history:   history,
		}
		nested := &LoadBalance{
			Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, nestedGroup.tag, []string{N.NetworkTCP, N.NetworkUDP}, []string{leafOne.tag, leafTwo.tag}),
			group:   nestedGroup,
		}
		manager.outbounds[leafOne.tag] = leafOne
		manager.outbounds[leafTwo.tag] = leafTwo
		manager.outbounds[nested.Tag()] = nested
		history.StoreURLTestHistory(leafOne.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		history.StoreURLTestHistory(leafTwo.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
		group := &LoadBalanceGroup{
			ctx:       ctx,
			tag:       "top",
			outbound:  manager,
			logger:    log.NewNOPFactory().Logger(),
			outbounds: []adapter.Outbound{nested},
			link:      testLoadBalanceProbeURL,
			interval:  time.Hour,
			history:   history,
		}

		result, err := group.URLTest(ctx)
		require.NoError(t, err)
		require.Contains(t, result, leafOne.tag)
		require.Contains(t, result, leafTwo.tag)
		require.Contains(t, result, nested.Tag())
		require.NotContains(t, result, group.tag)
		require.Positive(t, result[nested.Tag()])
		require.Equal(t, uint16((uint32(result[leafOne.tag])+uint32(result[leafTwo.tag]))/2), result[nested.Tag()])
		require.Equal(t, result[nested.Tag()], history.LoadURLTestHistory(nested.Tag()).Delay)
		require.Equal(t, result[nested.Tag()], history.LoadURLTestHistory(group.tag).Delay)
		require.EqualValues(t, 1, leafOne.dialCount.Load())
		require.EqualValues(t, 1, leafTwo.dialCount.Load())

		fallback := &loadBalanceURLTestOutbound{tag: "fallback"}
		manager.outbounds[fallback.tag] = fallback
		history.StoreURLTestHistory(fallback.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: result[nested.Tag()] + 100})
		urlTestGroup := &URLTestGroup{
			outbound:  manager,
			outbounds: []adapter.Outbound{nested, fallback},
			history:   history,
		}
		selected, available := urlTestGroup.Select(N.NetworkTCP)
		require.True(t, available)
		require.Same(t, nested, selected)
	})
}

func TestURLTestTriggersNestedLoadBalance(t *testing.T) {
	var outerRequests atomic.Int32
	outerServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		outerRequests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer outerServer.Close()
	var nestedRequests atomic.Int32
	nestedServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		nestedRequests.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer nestedServer.Close()

	leafOne := &loadBalanceURLTestOutbound{tag: "leaf-one"}
	leafTwo := &loadBalanceURLTestOutbound{tag: "leaf-two"}
	manager := &loadBalanceURLTestOutboundManager{outbounds: make(map[string]adapter.Outbound)}
	history := urltest.NewHistoryStorage()
	nestedGroup := &LoadBalanceGroup{
		ctx:       context.Background(),
		tag:       "nested",
		outbound:  manager,
		logger:    log.NewNOPFactory().Logger(),
		outbounds: []adapter.Outbound{leafOne, leafTwo},
		link:      nestedServer.URL,
		interval:  time.Hour,
		history:   history,
	}
	nested := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, nestedGroup.tag, []string{N.NetworkTCP, N.NetworkUDP}, []string{leafOne.tag, leafTwo.tag}),
		group:   nestedGroup,
	}
	manager.outbounds[leafOne.tag] = leafOne
	manager.outbounds[leafTwo.tag] = leafTwo
	manager.outbounds[nested.Tag()] = nested

	result := URLTestOutbounds(context.Background(), manager, history, log.NewNOPFactory().Logger(), []adapter.Outbound{nested}, outerServer.URL, time.Hour, true)

	require.Zero(t, outerRequests.Load())
	require.EqualValues(t, 2, nestedRequests.Load())
	require.Contains(t, result, leafOne.tag)
	require.Contains(t, result, leafTwo.tag)
	require.Contains(t, result, nested.Tag())
	require.NotNil(t, history.LoadURLTestHistory(nested.Tag()))
}

func TestLoadBalanceURLTestHistoryUsesOldestLeafTime(t *testing.T) {
	history := urltest.NewHistoryStorage()
	oldestTime := time.Now().Add(-time.Hour)
	newestTime := time.Now()

	groupHistory := updateLoadBalanceURLTestHistoryFromLeaves(history, "load-balance", map[string]*adapter.URLTestHistory{
		"old": {Time: oldestTime, Delay: 100},
		"new": {Time: newestTime, Delay: 200},
	})

	require.NotNil(t, groupHistory)
	require.Equal(t, oldestTime, groupHistory.Time)
	require.Equal(t, uint16(150), groupHistory.Delay)
}

func TestLoadBalanceURLTestDeletesStaleGroupHistory(t *testing.T) {
	nested := &loadBalanceURLTestGroup{tag: "nested", members: []string{"missing"}}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{nested.tag: nested}}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(nested.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	history.StoreURLTestHistory("top", &adapter.URLTestHistory{Time: time.Now(), Delay: 1})

	require.Nil(t, updateLoadBalanceURLTestHistory(manager, history, "top", []adapter.Outbound{nested}))
	require.Nil(t, history.LoadURLTestHistory(nested.tag))
	require.Nil(t, history.LoadURLTestHistory("top"))

	cycleOne := &loadBalanceURLTestGroup{tag: "cycle-one", members: []string{"cycle-two"}}
	cycleTwo := &loadBalanceURLTestGroup{tag: "cycle-two", members: []string{"cycle-one"}}
	manager.outbounds[cycleOne.tag] = cycleOne
	manager.outbounds[cycleTwo.tag] = cycleTwo
	history.StoreURLTestHistory(cycleOne.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	history.StoreURLTestHistory(cycleTwo.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	require.Nil(t, updateLoadBalanceURLTestHistory(manager, history, cycleOne.tag, []adapter.Outbound{cycleOne}))
	require.Nil(t, history.LoadURLTestHistory(cycleOne.tag))
	require.Nil(t, history.LoadURLTestHistory(cycleTwo.tag))
}

func TestLoadBalanceURLTestUsesCallerContext(t *testing.T) {
	groupCtx, cancelGroup := context.WithCancel(t.Context())
	defer cancelGroup()
	callerCtx, cancelCaller := context.WithCancel(t.Context())
	defer cancelCaller()

	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	dialDone := make(chan struct{})
	releaseDial := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		releaseDial()
		select {
		case <-dialDone:
		case <-time.After(5 * time.Second):
		}
	})

	leaf := &loadBalanceURLTestOutbound{
		tag: "leaf",
		dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			defer close(dialDone)
			entered <- dialCtx
			<-release
			if err := dialCtx.Err(); err != nil {
				return nil, err
			}
			return nil, context.DeadlineExceeded
		},
	}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory(leaf.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 42})
	group := &LoadBalanceGroup{
		ctx:       groupCtx,
		outbound:  manager,
		logger:    log.NewNOPFactory().Logger(),
		outbounds: []adapter.Outbound{leaf},
		link:      testLoadBalanceProbeURL,
		interval:  time.Hour,
		history:   history,
	}

	type testResult struct {
		delays map[string]uint16
		err    error
	}
	done := make(chan testResult, 1)
	go func() {
		delays, err := group.URLTest(callerCtx)
		done <- testResult{delays: delays, err: err}
	}()

	leafCtx := waitSignal(t, entered, "URLTest leaf dial entry")
	cancelCaller()

	res := waitSignal(t, done, "URLTest return after caller cancel")
	require.NoError(t, res.err)
	require.Empty(t, res.delays)
	require.ErrorIs(t, leafCtx.Err(), context.Canceled)
	require.NoError(t, groupCtx.Err())
	require.EqualValues(t, 1, leaf.dialCount.Load())
	require.NotNil(t, history.LoadURLTestHistory(leaf.tag), "canceled URLTest must not delete existing leaf history")

	releaseDial()
	waitSignal(t, dialDone, "blocked dial cleanup")
}

func TestLoadBalanceAliveForNestedLoadBalance(t *testing.T) {
	leaf := &loadBalanceURLTestOutbound{tag: "leaf"}
	nestedInner := &loadBalanceURLTestGroup{tag: "nested-inner", members: []string{leaf.tag}}
	nestedOuter := &loadBalanceURLTestGroup{tag: "nested-outer", members: []string{nestedInner.tag}}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
		leaf.tag:        leaf,
		nestedInner.tag: nestedInner,
		nestedOuter.tag: nestedOuter,
	}}
	history := urltest.NewHistoryStorage()
	group := &LoadBalanceGroup{outbound: manager, history: history}

	require.False(t, group.AliveForTestUrl(nestedOuter))
	history.StoreURLTestHistory(leaf.tag, &adapter.URLTestHistory{Time: time.Now(), Delay: 1})
	require.True(t, group.AliveForTestUrl(nestedOuter))

	cycleOne := &loadBalanceURLTestGroup{tag: "cycle-one", members: []string{"cycle-two"}}
	cycleTwo := &loadBalanceURLTestGroup{tag: "cycle-two", members: []string{"cycle-one"}}
	manager.outbounds[cycleOne.tag] = cycleOne
	manager.outbounds[cycleTwo.tag] = cycleTwo
	require.False(t, group.AliveForTestUrl(cycleOne))
}

func TestLoadBalanceURLTestResetsTickerAfterCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			interval    = 200 * time.Millisecond
			probeTime   = 70 * time.Millisecond
			idleTimeout = 10 * time.Second
		)

		ctx := pause.WithDefaultManager(t.Context())
		pauseManager := service.FromContext[pause.Manager](ctx)
		history := urltest.NewHistoryStorage()
		ctx = service.ContextWithPtr(ctx, history)

		leaf := &loadBalanceURLTestOutbound{
			tag: "leaf",
			dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				return newNoContentPipeConn(dialCtx, probeTime), nil
			},
		}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
			leaf.tag: leaf,
		}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, interval, idleTimeout, 0, StrategyRoundRobin)
		require.NoError(t, err)
		defer func() {
			require.NoError(t, group.Close())
			synctest.Wait()
		}()

		// Initial PostStart probe finishes after probeTime.
		group.PostStart()
		time.Sleep(probeTime)
		synctest.Wait()
		require.EqualValues(t, 1, leaf.dialCount.Load())
		require.NotNil(t, history.LoadURLTestHistory(leaf.tag))
		requireMutexUnlocked(t, &group.checking, "group.checking after PostStart")

		// Start periodic ticker and verify reset occurs after probe completion:
		// round 2 starts at t=interval and finishes at t=interval+probeTime;
		// round 3 must NOT start at 2*interval (original un-reset tick) and MUST
		// start at 2*interval+probeTime.
		group.Touch()
		time.Sleep(interval - time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 1, leaf.dialCount.Load())

		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		time.Sleep(probeTime)
		synctest.Wait()
		requireMutexUnlocked(t, &group.checking, "group.checking after round 2")

		// At t=2*interval (interval-probeTime after round 2 completed), no 3rd probe yet.
		time.Sleep(interval - probeTime)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		// Just before 2*interval+probeTime, still 2 probes.
		time.Sleep(probeTime - time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		// At 2*interval+probeTime, the post-completion reset fires round 3.
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 3, leaf.dialCount.Load())

		time.Sleep(probeTime)
		synctest.Wait()
		requireMutexUnlocked(t, &group.checking, "group.checking after round 3")

		// While paused, a manual URLTest must execute and must not unpause the ticker.
		pauseManager.DevicePause()
		manualResult, err := group.URLTest(ctx)
		require.NoError(t, err)
		require.Contains(t, manualResult, leaf.tag)
		require.EqualValues(t, 4, leaf.dialCount.Load())
		requireMutexUnlocked(t, &group.checking, "group.checking after manual URLTest")

		time.Sleep(3 * interval)
		synctest.Wait()
		require.EqualValues(t, 4, leaf.dialCount.Load(), "manual URLTest while paused must not unpause periodic ticker")

		// Waking from pause resumes periodic checks after interval.
		pauseManager.DeviceWake()
		time.Sleep(interval)
		synctest.Wait()
		require.EqualValues(t, 5, leaf.dialCount.Load())

		time.Sleep(probeTime)
		synctest.Wait()
		requireMutexUnlocked(t, &group.checking, "group.checking after wake round")
	})
}

type loadBalanceURLTestOutbound struct {
	adapter.Outbound
	tag       string
	release   <-chan struct{}
	dialFunc  func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
	dialCount atomic.Int32
}

func (o *loadBalanceURLTestOutbound) Tag() string {
	return o.tag
}

func (o *loadBalanceURLTestOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP}
}

func (o *loadBalanceURLTestOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dialCount.Add(1)
	if o.dialFunc != nil {
		return o.dialFunc(ctx, network, destination)
	}
	if o.release != nil {
		<-o.release
		return nil, ctx.Err()
	}
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

type loadBalanceURLTestGroup struct {
	adapter.Outbound
	tag     string
	members []string
}

func (g *loadBalanceURLTestGroup) Tag() string {
	return g.tag
}

func (g *loadBalanceURLTestGroup) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP}
}

func (g *loadBalanceURLTestGroup) SelectConnection(*adapter.InboundContext) adapter.Outbound {
	return nil
}

func (g *loadBalanceURLTestGroup) Selected(string) adapter.Outbound  { return nil }
func (g *loadBalanceURLTestGroup) AttachConnection(io.Closer) func() { return func() {} }

func (g *loadBalanceURLTestGroup) All() []string {
	return g.members
}

func (g *loadBalanceURLTestGroup) URLTest(context.Context) (map[string]uint16, error) {
	return nil, nil
}

type loadBalanceURLTestOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *loadBalanceURLTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

func TestLoadBalanceInterfaceUpdatedRequiresStarted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		history := urltest.NewHistoryStorage()
		ctx = service.ContextWithPtr(ctx, history)

		leaf := &loadBalanceURLTestOutbound{
			tag: "leaf",
			dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				return newNoContentPipeConn(dialCtx, 10*time.Millisecond), nil
			},
		}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
		require.NoError(t, err)
		lb := &LoadBalance{
			Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
			ctx:     ctx,
			group:   group,
		}

		// Nil group must be ignored safely.
		(&LoadBalance{}).InterfaceUpdated(ctx)

		// Before PostStart, InterfaceUpdated must not trigger health checks.
		lb.InterfaceUpdated(ctx)
		synctest.Wait()
		require.Zero(t, leaf.dialCount.Load())

		// PostStart runs the initial health check; wait until both probe and unlock complete.
		group.PostStart()
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 1, leaf.dialCount.Load())
		require.NotNil(t, history.LoadURLTestHistory(leaf.tag))
		requireMutexUnlocked(t, &group.checking, "group.checking after PostStart")

		// After PostStart, InterfaceUpdated triggers a forced health check even with fresh history.
		lb.InterfaceUpdated(ctx)
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())
		requireMutexUnlocked(t, &group.checking, "group.checking after InterfaceUpdated")
		requireMutexUnlocked(t, &lb.checkAccess, "lb.checkAccess after InterfaceUpdated")

		// After Close (and repeated Close), InterfaceUpdated must not trigger health checks.
		require.NoError(t, group.Close())
		require.NoError(t, group.Close())
		lb.InterfaceUpdated(ctx)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())
	})
}

func TestLoadBalanceInterfaceUpdatedSerializesChecks(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	history := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, history)

	var (
		mu             sync.Mutex
		order          []string
		active         atomic.Int32
		maxActive      atomic.Int32
		enterCh        = make(chan string, 4)
		releaseByMark  = map[string]chan struct{}{
			"A": make(chan struct{}),
			"B": make(chan struct{}),
		}
		releaseOnceMap = map[string]func(){
			"A": sync.OnceFunc(func() { close(releaseByMark["A"]) }),
			"B": sync.OnceFunc(func() { close(releaseByMark["B"]) }),
		}
	)
	t.Cleanup(func() {
		releaseOnceMap["A"]()
		releaseOnceMap["B"]()
	})

	leaf := &loadBalanceURLTestOutbound{
		tag: "leaf",
		dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer active.Add(-1)

			marker, _ := dialCtx.Value(loadBalanceContextMarkerKey{}).(string)
			if marker != "" {
				mu.Lock()
				order = append(order, marker)
				mu.Unlock()
				enterCh <- marker
				if ch, ok := releaseByMark[marker]; ok {
					<-ch
				}
			} else {
				enterCh <- "startup"
			}
			return newNoContentPipeConn(dialCtx, 0), nil
		},
	}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
	group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
	require.NoError(t, err)
	defer func() { require.NoError(t, group.Close()) }()
	lb := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
		ctx:     ctx,
		group:   group,
	}

	group.PostStart()
	require.Equal(t, "startup", waitSignal(t, enterCh, "startup probe"))
	waitMutexCycle(t, &group.checking, "group.checking after startup")

	ctxA := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "A")
	ctxB := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "B")

	lb.InterfaceUpdated(ctxA)
	require.Equal(t, "A", waitSignal(t, enterCh, "update A entry"))
	requireMutexLocked(t, &lb.checkAccess, "lb.checkAccess during update A")
	requireMutexLocked(t, &group.checking, "group.checking during update A")

	returned := make(chan struct{})
	go func() {
		lb.InterfaceUpdated(ctxB)
		close(returned)
	}()
	waitSignal(t, returned, "non-blocking InterfaceUpdated(ctxB) return")
	requireNoSignal(t, enterCh, "update B starting before update A released")

	releaseOnceMap["A"]()
	require.Equal(t, "B", waitSignal(t, enterCh, "update B entry after update A"))
	requireMutexLocked(t, &lb.checkAccess, "lb.checkAccess during update B")

	releaseOnceMap["B"]()
	waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after update B")
	waitMutexCycle(t, &group.checking, "group.checking after update B")

	mu.Lock()
	gotOrder := append([]string(nil), order...)
	mu.Unlock()
	require.Equal(t, []string{"A", "B"}, gotOrder)
	require.EqualValues(t, 1, maxActive.Load())
	require.EqualValues(t, 3, leaf.dialCount.Load())
}

func TestLoadBalanceInterfaceUpdatedSkipsCanceledContext(t *testing.T) {
	t.Run("pre_canceled_checked_after_lock", func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		history := urltest.NewHistoryStorage()
		hook := observable.NewSubscriber[struct{}](16)
		defer hook.Close()
		history.AddUpdateHook(hook)
		updates, _ := hook.Subscription()
		ctx = service.ContextWithPtr(ctx, history)

		entered := make(chan struct{}, 2)
		leaf := &loadBalanceURLTestOutbound{
			tag: "leaf",
			dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				entered <- struct{}{}
				return newNoContentPipeConn(dialCtx, 0), nil
			},
		}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
		require.NoError(t, err)
		defer func() { require.NoError(t, group.Close()) }()
		lb := &LoadBalance{
			Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
			ctx:     ctx,
			group:   group,
		}

		group.PostStart()
		waitSignal(t, entered, "startup dial")
		waitMutexCycle(t, &group.checking, "group.checking after startup")
		for {
			select {
			case <-updates:
				continue
			default:
			}
			break
		}

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		obsCtx := newErrObservingContext(canceledCtx, &lb.checkAccess)

		lb.InterfaceUpdated(obsCtx)
		waitSignal(t, obsCtx.errCalled, "ctx.Err() check for pre-canceled update")
		waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after pre-canceled update")

		require.True(t, obsCtx.heldLockOnErr.Load(), "ctx.Err() must be checked after acquiring checkAccess")
		require.EqualValues(t, 1, leaf.dialCount.Load())
		requireNoSignal(t, updates, "history update notification for canceled InterfaceUpdated")
	})

	t.Run("canceled_while_queued_behind_active_update", func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		history := urltest.NewHistoryStorage()
		hook := observable.NewSubscriber[struct{}](16)
		defer hook.Close()
		history.AddUpdateHook(hook)
		updates, _ := hook.Subscription()
		ctx = service.ContextWithPtr(ctx, history)

		enterCh := make(chan string, 4)
		releaseA := make(chan struct{})
		releaseAOnce := sync.OnceFunc(func() { close(releaseA) })
		t.Cleanup(releaseAOnce)

		leaf := &loadBalanceURLTestOutbound{
			tag: "leaf",
			dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				marker, _ := dialCtx.Value(loadBalanceContextMarkerKey{}).(string)
				enterCh <- marker
				if marker == "A" {
					<-releaseA
				}
				return newNoContentPipeConn(dialCtx, 0), nil
			},
		}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
		require.NoError(t, err)
		defer func() { require.NoError(t, group.Close()) }()
		lb := &LoadBalance{
			Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
			ctx:     ctx,
			group:   group,
		}

		group.PostStart()
		require.Equal(t, "", waitSignal(t, enterCh, "startup probe"))
		waitMutexCycle(t, &group.checking, "group.checking after startup")

		ctxA := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "A")
		lb.InterfaceUpdated(ctxA)
		require.Equal(t, "A", waitSignal(t, enterCh, "update A entry"))

		ctxBBase, cancelB := context.WithCancel(context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "B"))
		obsB := newErrObservingContext(ctxBBase, &lb.checkAccess)
		lb.InterfaceUpdated(obsB)
		cancelB()

		// Release A; queued B acquires checkAccess, sees canceled ctx, and exits without dialing.
		releaseAOnce()
		waitSignal(t, obsB.errCalled, "queued B ctx.Err() check")
		waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after A and canceled B")
		waitMutexCycle(t, &group.checking, "group.checking after A and canceled B")

		require.True(t, obsB.heldLockOnErr.Load(), "queued B must check ctx.Err() while holding checkAccess")
		require.EqualValues(t, 2, leaf.dialCount.Load())
		require.NotNil(t, history.LoadURLTestHistory(leaf.tag))
		// Drain notifications from startup + A, then confirm a fresh update C still runs.
		for {
			select {
			case <-updates:
				continue
			default:
			}
			break
		}

		ctxC := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "C")
		lb.InterfaceUpdated(ctxC)
		require.Equal(t, "C", waitSignal(t, enterCh, "update C entry"))
		waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after update C")
		waitMutexCycle(t, &group.checking, "group.checking after update C")
		require.EqualValues(t, 3, leaf.dialCount.Load())
	})
}

func TestLoadBalanceInterfaceUpdatedPropagatesContext(t *testing.T) {
	groupCtx, cancelGroup := context.WithCancel(context.WithValue(pause.WithDefaultManager(t.Context()), loadBalanceContextMarkerKey{}, "group"))
	defer cancelGroup()
	history := urltest.NewHistoryStorage()
	groupCtx = service.ContextWithPtr(groupCtx, history)

	enterCh := make(chan context.Context, 4)
	releaseUpdate := make(chan struct{})
	var dialBlocked atomic.Bool
	dialExited := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(releaseUpdate) })
	t.Cleanup(func() {
		releaseOnce()
		if !dialBlocked.Load() {
			return
		}
		select {
		case <-dialExited:
		case <-time.After(5 * time.Second):
		}
	})

	leaf := &loadBalanceURLTestOutbound{
		tag: "leaf",
		dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			marker, _ := dialCtx.Value(loadBalanceContextMarkerKey{}).(string)
			if marker == "update-cancel" {
				dialBlocked.Store(true)
				defer close(dialExited)
				enterCh <- dialCtx
				<-releaseUpdate
				if err := dialCtx.Err(); err != nil {
					return nil, err
				}
				return nil, context.DeadlineExceeded
			}
			enterCh <- dialCtx
			return newNoContentPipeConn(dialCtx, 0), nil
		},
	}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
	group, err := NewLoadBalanceGroup(groupCtx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
	require.NoError(t, err)
	defer func() { require.NoError(t, group.Close()) }()
	lb := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
		ctx:     groupCtx,
		group:   group,
	}

	group.PostStart()
	startupCtx := waitSignal(t, enterCh, "startup probe")
	require.Equal(t, "group", startupCtx.Value(loadBalanceContextMarkerKey{}))
	waitMutexCycle(t, &group.checking, "group.checking after startup")
	require.NotNil(t, history.LoadURLTestHistory(leaf.tag))

	updateCtx, cancelUpdate := context.WithCancel(context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "update-cancel"))
	defer cancelUpdate()
	lb.InterfaceUpdated(updateCtx)

	leafCtx := waitSignal(t, enterCh, "InterfaceUpdated leaf dial")
	require.Equal(t, "update-cancel", leafCtx.Value(loadBalanceContextMarkerKey{}))
	_, hasDeadline := leafCtx.Deadline()
	require.True(t, hasDeadline)

	cancelUpdate()
	waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess release after updateCtx cancel")
	waitMutexCycle(t, &group.checking, "group.checking release after updateCtx cancel")
	require.ErrorIs(t, leafCtx.Err(), context.Canceled)
	require.NoError(t, groupCtx.Err())
	require.NotNil(t, history.LoadURLTestHistory(leaf.tag), "canceled InterfaceUpdated must not delete existing leaf history")

	releaseOnce()
	waitSignal(t, dialExited, "canceled dial goroutine exit")

	// Subsequent valid update must still succeed.
	nextCtx := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "update-next")
	lb.InterfaceUpdated(nextCtx)
	nextLeafCtx := waitSignal(t, enterCh, "subsequent valid InterfaceUpdated")
	require.Equal(t, "update-next", nextLeafCtx.Value(loadBalanceContextMarkerKey{}))
	waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after subsequent update")
	waitMutexCycle(t, &group.checking, "group.checking after subsequent update")
}

func TestLoadBalanceInterfaceUpdatedSkipsPausedGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		pauseManager := service.FromContext[pause.Manager](ctx)
		history := urltest.NewHistoryStorage()
		ctx = service.ContextWithPtr(ctx, history)

		leaf := &loadBalanceURLTestOutbound{
			tag: "leaf",
			dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				return newNoContentPipeConn(dialCtx, 10*time.Millisecond), nil
			},
		}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
		require.NoError(t, err)
		defer func() {
			require.NoError(t, group.Close())
			synctest.Wait()
		}()
		lb := &LoadBalance{
			Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
			ctx:     ctx,
			group:   group,
		}

		group.PostStart()
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 1, leaf.dialCount.Load())

		// DevicePause blocks InterfaceUpdated.
		pauseManager.DevicePause()
		lb.InterfaceUpdated(ctx)
		synctest.Wait()
		require.EqualValues(t, 1, leaf.dialCount.Load())

		// DeviceWake restores InterfaceUpdated.
		pauseManager.DeviceWake()
		lb.InterfaceUpdated(ctx)
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		// NetworkPause blocks InterfaceUpdated.
		pauseManager.NetworkPause()
		lb.InterfaceUpdated(ctx)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		// Overlapping DevicePause + NetworkPause: waking only one still blocks InterfaceUpdated.
		pauseManager.DevicePause()
		pauseManager.NetworkWake()
		lb.InterfaceUpdated(ctx)
		synctest.Wait()
		require.EqualValues(t, 2, leaf.dialCount.Load())

		// Clearing the last pause reason re-enables InterfaceUpdated.
		pauseManager.DeviceWake()
		lb.InterfaceUpdated(ctx)
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()
		require.EqualValues(t, 3, leaf.dialCount.Load())
	})
}

func TestLoadBalanceInterfaceUpdatedSkipsBusyStartupCheck(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	history := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, history)

	enterCh := make(chan int32, 4)
	releaseStartup := make(chan struct{})
	releaseStartupOnce := sync.OnceFunc(func() { close(releaseStartup) })
	t.Cleanup(releaseStartupOnce)

	leaf := &loadBalanceURLTestOutbound{
		tag: "leaf",
		dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			n := int32(0)
			if marker, ok := dialCtx.Value(loadBalanceContextMarkerKey{}).(int32); ok {
				n = marker
			}
			enterCh <- n
			if n == 0 {
				<-releaseStartup
			}
			return newNoContentPipeConn(dialCtx, 0), nil
		},
	}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
	group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
	require.NoError(t, err)
	defer func() { require.NoError(t, group.Close()) }()
	lb := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
		ctx:     ctx,
		group:   group,
	}

	group.PostStart()
	require.EqualValues(t, 0, waitSignal(t, enterCh, "startup probe entry"))
	requireMutexLocked(t, &group.checking, "group.checking while startup probe blocked")

	// InterfaceUpdated while PostStart holds group.checking must observe TryLock() miss
	// and finish immediately without blocking or queuing an extra check.
	obsCtx := newErrObservingContext(context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, int32(1)), &lb.checkAccess)
	lb.InterfaceUpdated(obsCtx)
	waitSignal(t, obsCtx.errCalled, "busy-startup InterfaceUpdated ctx.Err() check")
	waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess release after TryLock skip")
	require.True(t, obsCtx.heldLockOnErr.Load())
	requireMutexLocked(t, &group.checking, "startup probe must still be blocked")

	releaseStartupOnce()
	waitMutexCycle(t, &group.checking, "group.checking after startup release")
	require.EqualValues(t, 1, leaf.dialCount.Load())

	// Next InterfaceUpdated after startup completes must execute normally.
	nextCtx := context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, int32(2))
	lb.InterfaceUpdated(nextCtx)
	require.EqualValues(t, 2, waitSignal(t, enterCh, "post-startup InterfaceUpdated"))
	waitMutexCycle(t, &lb.checkAccess, "lb.checkAccess after post-startup update")
	waitMutexCycle(t, &group.checking, "group.checking after post-startup update")
	require.EqualValues(t, 2, leaf.dialCount.Load())
}

func TestLoadBalanceOnConnectionFailureUsesGroupContext(t *testing.T) {
	groupCtx := context.WithValue(pause.WithDefaultManager(t.Context()), loadBalanceContextMarkerKey{}, "group")
	history := urltest.NewHistoryStorage()
	groupCtx = service.ContextWithPtr(groupCtx, history)

	type dialSnapshot struct {
		marker any
		err    error
	}
	enterCh := make(chan dialSnapshot, 4)
	var blockNext atomic.Bool
	releaseBlocked := make(chan struct{})
	releaseBlockedOnce := sync.OnceFunc(func() { close(releaseBlocked) })
	t.Cleanup(releaseBlockedOnce)

	leaf := &loadBalanceURLTestOutbound{
		tag: "leaf",
		dialFunc: func(dialCtx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			enterCh <- dialSnapshot{
				marker: dialCtx.Value(loadBalanceContextMarkerKey{}),
				err:    dialCtx.Err(),
			}
			if blockNext.Swap(false) {
				<-releaseBlocked
			}
			return newNoContentPipeConn(dialCtx, 0), nil
		},
	}
	manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{leaf.tag: leaf}}
	group, err := NewLoadBalanceGroup(groupCtx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, testLoadBalanceProbeURL, time.Hour, time.Hour, 0, StrategyRoundRobin)
	require.NoError(t, err)
	defer func() { require.NoError(t, group.Close()) }()

	// Leave outer lb.ctx nil to preserve compatibility with tests like loadbalance_quic_test.go.
	lb := &LoadBalance{
		Adapter: adapterOutbound.NewAdapter(C.TypeLoadBalance, "lb", []string{N.NetworkTCP, N.NetworkUDP}, []string{leaf.tag}),
		group:   group,
	}

	group.PostStart()
	waitSignal(t, enterCh, "startup probe")
	waitMutexCycle(t, &group.checking, "group.checking after startup")
	require.NotNil(t, history.LoadURLTestHistory(leaf.tag))

	// A canceled request context must not cancel or override the group context used by OnConnectionFailure.
	reqCtx, cancelReq := context.WithCancel(context.WithValue(t.Context(), loadBalanceContextMarkerKey{}, "request"))
	cancelReq()
	lb.OnConnectionFailure(reqCtx)
	failSnap := waitSignal(t, enterCh, "OnConnectionFailure probe")
	require.Equal(t, "group", failSnap.marker)
	require.NoError(t, failSnap.err)
	waitMutexCycle(t, &group.checking, "group.checking after OnConnectionFailure")
	require.EqualValues(t, 2, leaf.dialCount.Load())

	// Concurrent check while a probe holds checking must skip via TryLock without blocking.
	blockNext.Store(true)
	lb.OnConnectionFailure(t.Context())
	waitSignal(t, enterCh, "blocked OnConnectionFailure probe")
	requireMutexLocked(t, &group.checking, "group.checking while blocked")
	busyDone := make(chan struct{})
	go func() {
		group.CheckOutbounds(group.ctx, true)
		close(busyDone)
	}()
	waitSignal(t, busyDone, "busy CheckOutbounds TryLock skip")
	requireMutexLocked(t, &group.checking, "blocked probe must still hold group.checking")
	releaseBlockedOnce()
	waitMutexCycle(t, &group.checking, "group.checking after unblocking")
	require.EqualValues(t, 3, leaf.dialCount.Load())
}
