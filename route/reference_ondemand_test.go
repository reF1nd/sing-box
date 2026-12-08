package route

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
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type testOnDemandOptions struct {
	ep *testOnDemandEndpoint
}

type testOnDemandEndpoint struct {
	endpoint.Adapter
	ctrl              *endpoint.OnDemandController
	multiplex         bool
	dialGate          func(ctx context.Context) error
	keepIdleFalseSeen atomic.Int32
	physicalSuspended atomic.Bool
	physicalSuspends  atomic.Int32
	dialCount         atomic.Int32

	connAccess sync.Mutex
	activeConn []net.Conn
}

var (
	_ adapter.OnDemandEndpoint       = (*testOnDemandEndpoint)(nil)
	_ adapter.OnDemandActivityHolder = (*testOnDemandEndpoint)(nil)
	_ adapter.OutboundWithMultiplex  = (*testOnDemandEndpoint)(nil)
)

func newTestOnDemandEndpoint(tag string, multiplex bool, dialGate func(context.Context) error) *testOnDemandEndpoint {
	ep := &testOnDemandEndpoint{
		Adapter:   endpoint.NewAdapter("test-od", tag, []string{"tcp"}, nil),
		multiplex: multiplex,
		dialGate:  dialGate,
	}
	ep.ctrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			ep.physicalSuspended.Store(true)
			ep.physicalSuspends.Add(1)
			// Simulate real MASQUE/WireGuard/OpenVPN Suspend(): tear down active tunnel connections.
			ep.connAccess.Lock()
			conns := ep.activeConn
			ep.activeConn = nil
			ep.connAccess.Unlock()
			for _, conn := range conns {
				_ = conn.Close()
			}
			return true
		},
		Resume: func() {
			ep.physicalSuspended.Store(false)
		},
	})
	return ep
}

func (e *testOnDemandEndpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(e.ctrl.Close)
	}
	return nil
}

func (e *testOnDemandEndpoint) OnDemand() bool {
	return true
}

func (e *testOnDemandEndpoint) MultiplexEnabled() bool {
	return e.multiplex
}

func (e *testOnDemandEndpoint) SetKeepIdleConnections(keep bool) {
	if !keep {
		e.keepIdleFalseSeen.Add(1)
	}
	e.ctrl.SetKeepIdleConnections(keep)
}

func (e *testOnDemandEndpoint) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	return e.ctrl.Acquire(ctx)
}

func (e *testOnDemandEndpoint) HoldOnDemandActivity() func() {
	return e.ctrl.Hold()
}

func (e *testOnDemandEndpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	release, err := e.ctrl.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	e.dialCount.Add(1)
	e.physicalSuspended.Store(false)
	if e.dialGate != nil {
		if err := e.dialGate(ctx); err != nil {
			release()
			return nil, err
		}
	}
	if e.physicalSuspended.Load() {
		release()
		return nil, errors.New("suspended")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, destination.String())
	if err != nil {
		release()
		return nil, err
	}
	e.connAccess.Lock()
	e.activeConn = append(e.activeConn, conn)
	e.connAccess.Unlock()
	return e.ctrl.WrapConn(conn, release), nil
}

func (*testOnDemandEndpoint) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func startReferenceOnDemandFixture(t *testing.T, endpoints ...*testOnDemandEndpoint) (*urltest.HistoryStorage, *ReferenceManager) {
	t.Helper()
	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(t.Context(), history)
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outRegistry := outbound.NewRegistry()
	outbound.Register[option.SOCKSOutboundOptions](outRegistry, "socks", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		return &testRefDynamicNode{Adapter: outbound.NewAdapter("socks", tag, []string{"tcp"}, nil)}, nil
	})
	epRegistry := endpoint.NewRegistry()
	endpoint.Register[testOnDemandOptions](epRegistry, "test-od", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, _ string, options testOnDemandOptions) (adapter.Endpoint, error) {
		return options.ep, nil
	})

	epManager := endpoint.NewManager(epRegistry)
	outManager := outbound.NewManager(outRegistry, epManager, option.OutboundReference{Tag: "default"})
	dnsDefault := &testIdleDNSTransport{tag: "dns-default"}
	dnsManager := &testRefDNSTransportManager{
		defaultTag: "dns-default",
		transports: map[string]*testIdleDNSTransport{"dns-default": dnsDefault},
	}

	ctx = service.ContextWith[adapter.OutboundManager](ctx, outManager)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, epManager)
	ctx = service.ContextWith[adapter.InboundManager](ctx, &testRefInboundManager{})
	ctx = service.ContextWith[adapter.ServiceManager](ctx, &testRefServiceManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, dnsManager)
	ctx = service.ContextWith[adapter.NetworkManager](ctx, &testRefNetworkManager{})
	ctx = service.ContextWith[adapter.HTTPClientManager](ctx, &testRefHTTPClientManager{})
	ctx = service.ContextWith[adapter.CertificateProviderManager](ctx, &testRefCertManager{})

	require.NoError(t, outManager.Create(ctx, nil, logger, "default", "socks", &option.SOCKSOutboundOptions{}))
	for _, ep := range endpoints {
		require.NoError(t, epManager.Create(ctx, nil, logger, ep.Tag(), "test-od", &testOnDemandOptions{ep: ep}))
	}

	refManager := NewReferenceManager(ctx, logger, option.Options{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epManager, stage))
		require.NoError(t, scope.Start("outbound", outManager, stage))
		require.NoError(t, scope.Start("reference", refManager, stage))
	}
	return history, refManager
}

func TestReferenceManagerConcurrentURLTestDoesNotSuspendActiveOnDemandEndpoints(t *testing.T) {
	// Reproduces 5 concurrent leaf URLTest probes (daemon.StartedService/URLTest & Clash /delay)
	// against unreferenced on_demand endpoints:
	// - ep0 finishes immediately and publishes StoreURLTestHistory -> NotifyUpdated -> ReferenceManager.update()
	// - ep1, ep2 are mid-handshake (DialContext blocked)
	// - ep3, ep4 are mid-HTTP HEAD request
	httpBlocked := make(chan struct{}, 2)
	releaseHTTP := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow-http" {
			httpBlocked <- struct{}{}
			select {
			case <-releaseHTTP:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	dialEntered := make(chan struct{}, 2)
	releaseDial := make(chan struct{})
	dialGate := func(ctx context.Context) error {
		dialEntered <- struct{}{}
		select {
		case <-releaseDial:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	endpoints := []*testOnDemandEndpoint{
		newTestOnDemandEndpoint("ep-fast", false, nil),
		newTestOnDemandEndpoint("ep-dial-1", false, dialGate),
		newTestOnDemandEndpoint("ep-dial-2", false, dialGate),
		newTestOnDemandEndpoint("ep-http-1", false, nil),
		newTestOnDemandEndpoint("ep-http-2", false, nil),
	}
	history, _ := startReferenceOnDemandFixture(t, endpoints...)

	// Initial ReferenceManager.update() suspends all 5 unreferenced endpoints once.
	for _, ep := range endpoints {
		require.Eventually(t, func() bool {
			return ep.physicalSuspends.Load() == 1 && ep.keepIdleFalseSeen.Load() == 1
		}, time.Second, 5*time.Millisecond, "initial suspend for %s", ep.Tag())
	}

	urls := []string{
		server.URL + "/fast",
		server.URL + "/fast",
		server.URL + "/fast",
		server.URL + "/slow-http",
		server.URL + "/slow-http",
	}

	results := make([]error, len(endpoints))
	fastStored := make(chan struct{})
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		targetURL := urls[i]
		wg.Go(func() {
			delay, err := urltest.URLTest(t.Context(), targetURL, ep)
			results[i] = err
			if err != nil {
				history.DeleteURLTestHistory(ep.Tag())
			} else {
				history.StoreURLTestHistory(ep.Tag(), &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: delay,
				})
			}
			if i == 0 {
				close(fastStored)
			}
		})
	}

	// Wait until slow endpoints are in flight (2 in dial, 2 in HTTP HEAD) and fast endpoint has stored history.
	<-dialEntered
	<-dialEntered
	<-httpBlocked
	<-httpBlocked
	<-fastStored

	// 1. After ReferenceManager processes NotifyUpdated for an unchanged unreferenced
	// state, duplicate keep=false notifications are suppressed and none of the 4
	// in-flight slow endpoints is physically suspended.
	time.Sleep(30 * time.Millisecond)
	for _, ep := range endpoints[1:] {
		require.Equal(t, int32(1), ep.keepIdleFalseSeen.Load(), "ReferenceManager must deduplicate unchanged keep=false for %s", ep.Tag())
		require.Equal(t, int32(1), ep.physicalSuspends.Load(), "%s must not be suspended while URLTest is active", ep.Tag())
	}

	// 2. Real reference state transitions (keep=true -> keep=false) and explicit
	// duplicate SetKeepIdleConnections(false) calls on the controller while URLTest
	// is still in flight must also NOT physically suspend active endpoints until
	// the final activity lease is released.
	for _, ep := range endpoints[1:] {
		ep.SetKeepIdleConnections(true)
		ep.SetKeepIdleConnections(false)
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(30 * time.Millisecond)
	for _, ep := range endpoints[1:] {
		require.GreaterOrEqual(t, ep.keepIdleFalseSeen.Load(), int32(3))
		require.Equal(t, int32(1), ep.physicalSuspends.Load(), "%s must stay unsuspended while URLTest lease is held", ep.Tag())
	}

	// Fast endpoint should already have suspended automatically after finishing.
	require.Eventually(t, func() bool {
		return endpoints[0].physicalSuspends.Load() >= 2 && endpoints[0].physicalSuspended.Load()
	}, time.Second, 5*time.Millisecond)

	// Release the remaining 4 endpoints; all 5 must succeed and then auto-suspend.
	close(releaseDial)
	close(releaseHTTP)
	wg.Wait()

	for i, ep := range endpoints {
		require.NoError(t, results[i], "URLTest failed for %s", ep.Tag())
		require.NotNil(t, history.LoadURLTestHistory(ep.Tag()), "missing history for %s", ep.Tag())
		require.Eventually(t, func() bool {
			return ep.physicalSuspended.Load() && ep.physicalSuspends.Load() >= 2
		}, time.Second, 5*time.Millisecond, "%s must suspend after URLTest finishes", ep.Tag())
	}
}

func TestOnDemandSingleProbeAndMultiplexWarmup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	single := newTestOnDemandEndpoint("ep-single", false, nil)
	muxEP := newTestOnDemandEndpoint("ep-mux", true, nil)
	startReferenceOnDemandFixture(t, single, muxEP)

	for _, ep := range []*testOnDemandEndpoint{single, muxEP} {
		require.Eventually(t, func() bool {
			return ep.physicalSuspends.Load() == 1
		}, time.Second, 5*time.Millisecond)
	}

	// 1. Single leaf probe with NO subsequent HistoryStorage notification still auto-suspends.
	_, err := urltest.URLTest(t.Context(), server.URL, single)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return single.physicalSuspended.Load() && single.physicalSuspends.Load() == 2
	}, time.Second, 5*time.Millisecond, "single probe must auto-suspend without extra NotifyUpdated")

	// 2. MultiplexEnabled() endpoint (e.g. WireGuard/Tailscale) runs warmup + measurement dial
	// without suspending between the two dials, then suspends once after URLTest returns.
	_, err = urltest.URLTest(t.Context(), server.URL, muxEP)
	require.NoError(t, err)
	require.Equal(t, int32(2), muxEP.dialCount.Load(), "multiplex endpoint must run warmup + probe dial")
	require.Eventually(t, func() bool {
		return muxEP.physicalSuspended.Load() && muxEP.physicalSuspends.Load() == 2
	}, time.Second, 5*time.Millisecond, "must suspend once after URLTest, not between warmup and probe")
	// Verify no extra suspend happened between warmup and probe (initial=1, final=2).
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(2), muxEP.physicalSuspends.Load(), fmt.Sprintf("expected exactly 2 suspends (initial + final), got %d", muxEP.physicalSuspends.Load()))
}
