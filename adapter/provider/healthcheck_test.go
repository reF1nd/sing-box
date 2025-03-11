package provider_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type probeNodeOptions struct {
	option.DialerOptions
	Dial func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

type probeNode struct {
	outbound.Adapter
	dial func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
}

func (n *probeNode) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return n.dial(ctx, network, destination)
}

func (*probeNode) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func newHealthCheckTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	return server
}

func newHealthCheckFixture(t *testing.T, url string, timeout time.Duration, nodes []option.Outbound) (*provider.Adapter, *urltest.HistoryStorage, *observable.Subscriber[struct{}]) {
	t.Helper()
	history := urltest.NewHistoryStorage()
	subscriber := observable.NewSubscriber[struct{}](64)
	t.Cleanup(func() { _ = subscriber.Close() })
	history.AddUpdateHook(subscriber)

	ctx := service.ContextWithPtr(t.Context(), history)
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	registry := outbound.NewRegistry()
	outbound.Register[probeNodeOptions](registry, "probe", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options probeNodeOptions) (adapter.Outbound, error) {
		return &probeNode{
			Adapter: outbound.NewAdapter("probe", tag, []string{"tcp"}, nil),
			dial:    options.Dial,
		}, nil
	})
	epManager := endpoint.NewManager(endpoint.NewRegistry())
	obManager := outbound.NewManager(registry, epManager, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epManager, stage))
		require.NoError(t, scope.Start("outbound", obManager, stage))
	}

	p := provider.NewAdapter(ctx, nil, obManager, epManager, factory, logger, "sub", "inline", option.ProviderHealthCheckOptions{
		URL:     url,
		Timeout: badoption.Duration(timeout),
	})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })
	if len(nodes) > 0 {
		p.UpdateNodes(nodes, nil)
	}
	return &p, history, subscriber
}

func directDial(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func drainNotifications(sub *observable.Subscriber[struct{}]) int {
	ch, _ := sub.Subscription()
	count := 0
	for {
		select {
		case <-ch:
			count++
		default:
			return count
		}
	}
}

func TestProviderHealthCheckBatchPublishAndSingleNotify(t *testing.T) {
	server := newHealthCheckTestServer(t)

	fastDone := make(chan struct{})
	slowEntered := make(chan struct{})
	releaseSlow := make(chan struct{})

	nodes := []option.Outbound{
		{
			Type: "probe",
			Tag:  "fast",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					conn, err := directDial(ctx, network, destination)
					close(fastDone)
					return conn, err
				},
			},
		},
		{
			Type: "probe",
			Tag:  "slow",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					close(slowEntered)
					select {
					case <-releaseSlow:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					return directDial(ctx, network, destination)
				},
			},
		},
		{
			Type: "probe",
			Tag:  "fail",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					return nil, errors.New("boom")
				},
			},
		},
	}

	p, history, sub := newHealthCheckFixture(t, server.URL, 5*time.Second, nodes)
	history.UpdateURLTestHistory(map[string]*adapter.URLTestHistory{
		"sub/fast": {Time: time.Now().Add(-time.Minute), Delay: 999},
		"sub/slow": {Time: time.Now().Add(-time.Minute), Delay: 888},
		"sub/fail": {Time: time.Now().Add(-time.Minute), Delay: 777},
	}, nil)
	require.Equal(t, 0, drainNotifications(sub))

	var (
		res map[string]uint16
		err error
		wg  sync.WaitGroup
	)
	wg.Go(func() {
		res, err = p.HealthCheck(t.Context())
	})

	<-fastDone
	<-slowEntered
	// Give the fast and failing workers time to complete; history must stay at old snapshot.
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, 0, drainNotifications(sub), "must not notify while batch is still in progress")
	require.Equal(t, uint16(999), history.LoadURLTestHistory("sub/fast").Delay)
	require.Equal(t, uint16(777), history.LoadURLTestHistory("sub/fail").Delay)

	// Re-entrant call while checking must return empty without notifying.
	reentrantRes, reentrantErr := p.HealthCheck(t.Context())
	require.NoError(t, reentrantErr)
	require.Empty(t, reentrantRes)
	require.Equal(t, 0, drainNotifications(sub))

	close(releaseSlow)
	wg.Wait()
	require.NoError(t, err)
	require.Contains(t, res, "sub/fast")
	require.Contains(t, res, "sub/slow")
	require.NotContains(t, res, "sub/fail")

	// Exactly one notification for the entire batch, and full snapshot is already visible.
	require.Equal(t, 1, drainNotifications(sub))
	require.NotNil(t, history.LoadURLTestHistory("sub/fast"))
	require.NotEqual(t, uint16(999), history.LoadURLTestHistory("sub/fast").Delay)
	require.NotNil(t, history.LoadURLTestHistory("sub/slow"))
	require.NotEqual(t, uint16(888), history.LoadURLTestHistory("sub/slow").Delay)
	require.Nil(t, history.LoadURLTestHistory("sub/fail"))
}

func TestProviderHealthCheckEmptyAndConcurrencyLimit(t *testing.T) {
	server := newHealthCheckTestServer(t)

	// Empty provider: zero updates, zero notifications.
	emptyProvider, _, emptySub := newHealthCheckFixture(t, server.URL, 2*time.Second, nil)
	res, err := emptyProvider.HealthCheck(t.Context())
	require.NoError(t, err)
	require.Empty(t, res)
	require.Equal(t, 0, drainNotifications(emptySub))

	// >10 nodes: all succeed, concurrency capped at 10, single notification.
	var (
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
	)
	const totalNodes = 15
	nodes := make([]option.Outbound, 0, totalNodes)
	for i := range totalNodes {
		nodes = append(nodes, option.Outbound{
			Type: "probe",
			Tag:  fmt.Sprintf("n%d", i),
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					time.Sleep(10 * time.Millisecond)
					inFlight.Add(-1)
					return directDial(ctx, network, destination)
				},
			},
		})
	}
	p, history, sub := newHealthCheckFixture(t, server.URL, 5*time.Second, nodes)
	res, err = p.HealthCheck(t.Context())
	require.NoError(t, err)
	require.Len(t, res, totalNodes)
	require.LessOrEqual(t, maxInFlight.Load(), int32(10))
	require.Equal(t, 1, drainNotifications(sub))
	for i := range totalNodes {
		require.NotNil(t, history.LoadURLTestHistory(fmt.Sprintf("sub/n%d", i)))
	}
}

func TestProviderHealthCheckTimeoutVsCallerCancelAndClose(t *testing.T) {
	server := newHealthCheckTestServer(t)

	// 1. Per-node timeout deletes history for that node while keeping healthy node.
	timeoutNodes := []option.Outbound{
		{
			Type:    "probe",
			Tag:     "ok",
			Options: &probeNodeOptions{Dial: directDial},
		},
		{
			Type: "probe",
			Tag:  "hang",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		},
	}
	pTimeout, historyTimeout, subTimeout := newHealthCheckFixture(t, server.URL, 100*time.Millisecond, timeoutNodes)
	historyTimeout.UpdateURLTestHistory(map[string]*adapter.URLTestHistory{
		"sub/hang": {Time: time.Now(), Delay: 123},
	}, nil)
	res, err := pTimeout.HealthCheck(t.Context())
	require.NoError(t, err)
	require.Contains(t, res, "sub/ok")
	require.NotContains(t, res, "sub/hang")
	require.Nil(t, historyTimeout.LoadURLTestHistory("sub/hang"))
	require.Equal(t, 1, drainNotifications(subTimeout))

	// 2. Caller cancellation preserves completed results and leaves canceled nodes untouched.
	okDone := make(chan struct{})
	cancelEntered := make(chan struct{})
	cancelNodes := []option.Outbound{
		{
			Type: "probe",
			Tag:  "done",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					conn, err := directDial(ctx, network, destination)
					close(okDone)
					return conn, err
				},
			},
		},
		{
			Type: "probe",
			Tag:  "canceled",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					close(cancelEntered)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		},
	}
	pCancel, historyCancel, subCancel := newHealthCheckFixture(t, server.URL, 5*time.Second, cancelNodes)
	historyCancel.UpdateURLTestHistory(map[string]*adapter.URLTestHistory{
		"sub/canceled": {Time: time.Now(), Delay: 456},
	}, nil)
	reqCtx, cancelReq := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() {
		res, err = pCancel.HealthCheck(reqCtx)
	})
	<-okDone
	<-cancelEntered
	time.Sleep(30 * time.Millisecond)
	cancelReq()
	wg.Wait()
	require.NoError(t, err)
	require.Contains(t, res, "sub/done")
	require.NotNil(t, historyCancel.LoadURLTestHistory("sub/done"))
	require.NotNil(t, historyCancel.LoadURLTestHistory("sub/canceled"), "canceled node must keep old history")
	require.Equal(t, uint16(456), historyCancel.LoadURLTestHistory("sub/canceled").Delay)
	require.Equal(t, 1, drainNotifications(subCancel))

	// 3. Pre-canceled caller context: zero probes, zero updates, zero notifications.
	var dialed atomic.Int32
	preCancelNodes := []option.Outbound{
		{
			Type: "probe",
			Tag:  "never",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					dialed.Add(1)
					return directDial(ctx, network, destination)
				},
			},
		},
	}
	pPre, _, subPre := newHealthCheckFixture(t, server.URL, 5*time.Second, preCancelNodes)
	preCtx, cancelPre := context.WithCancel(t.Context())
	cancelPre()
	res, err = pPre.HealthCheck(preCtx)
	require.NoError(t, err)
	require.Empty(t, res)
	require.Equal(t, int32(0), dialed.Load())
	require.Equal(t, 0, drainNotifications(subPre))

	// 4. Provider Close suppresses late publication.
	closeEntered := make(chan struct{})
	closeNodes := []option.Outbound{
		{
			Type: "probe",
			Tag:  "done",
			Options: &probeNodeOptions{
				Dial: directDial,
			},
		},
		{
			Type: "probe",
			Tag:  "blocked",
			Options: &probeNodeOptions{
				Dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					close(closeEntered)
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		},
	}
	pClose, historyClose, subClose := newHealthCheckFixture(t, server.URL, 5*time.Second, closeNodes)
	var wgClose sync.WaitGroup
	wgClose.Go(func() {
		_, _ = pClose.HealthCheck(t.Context())
	})
	<-closeEntered
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, pClose.Close())
	wgClose.Wait()
	require.Equal(t, 0, drainNotifications(subClose), "closed provider must not publish late results")
	require.Nil(t, historyClose.LoadURLTestHistory("sub/done"))
}
