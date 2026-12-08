package sstp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-sstp"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type fakeSSTPKeepIdleResolver struct {
	adapter.DNSTransport
	keepIdle atomic.Bool
	block    chan struct{}
	entered  chan struct{}
}

func (r *fakeSSTPKeepIdleResolver) SetKeepIdleConnections(keep bool) {
	r.keepIdle.Store(keep)
}
func (*fakeSSTPKeepIdleResolver) CloseIdleConnections() {}
func (*fakeSSTPKeepIdleResolver) Reset()                {}
func (r *fakeSSTPKeepIdleResolver) ExchangeAsync(ctx context.Context, msg *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() {
		resp, err := r.Exchange(ctx, msg)
		callback(resp, err)
	}()
}

func (r *fakeSSTPKeepIdleResolver) Exchange(ctx context.Context, msg *mDNS.Msg) (*mDNS.Msg, error) {
	if r.entered != nil {
		close(r.entered)
	}
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	reply := new(mDNS.Msg)
	reply.SetReply(msg)
	return reply, nil
}

type fakeSSTPPortDevice struct {
	device.Device
	v4 netip.Addr
	v6 netip.Addr
}

func (d fakeSSTPPortDevice) PortAddresses() (netip.Addr, netip.Addr) {
	return d.v4, d.v6
}

func TestSSTPOnDemandMultiDNSTransportLeaseAndPolicyPropagation(t *testing.T) {
	var suspends atomic.Int32
	local4 := netip.MustParseAddr("10.0.0.2")
	ep := &ClientEndpoint{
		endpointBase: &endpointBase{
			device: fakeSSTPPortDevice{v4: local4},
		},
		onDemand: true,
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			suspends.Add(1)
			return true
		},
		OnPolicy: ep.onKeepIdlePolicyChanged,
	})
	defer ep.onDemandCtrl.Close()

	entered := make(chan struct{})
	releaseQuery := make(chan struct{})
	resolver1 := &fakeSSTPKeepIdleResolver{
		block:   releaseQuery,
		entered: entered,
	}
	resolver1.keepIdle.Store(true)
	resolver2 := &fakeSSTPKeepIdleResolver{}
	resolver2.keepIdle.Store(true)

	dnsAddr := netip.MustParseAddr("10.0.0.53")
	ep.configuration.Store(tunnelConfiguration{
		dns: []netip.Addr{dnsAddr},
	})

	dnsT1 := &DNSTransport{
		ctx:                    t.Context(),
		endpoint:               ep,
		acceptDefaultResolvers: true,
		local4:                 local4,
		servers:                []netip.Addr{dnsAddr},
		resolvers:              []adapter.DNSTransport{resolver1},
	}
	dnsT2 := &DNSTransport{
		ctx:                    t.Context(),
		endpoint:               ep,
		acceptDefaultResolvers: true,
		local4:                 local4,
		servers:                []netip.Addr{dnsAddr},
		resolvers:              []adapter.DNSTransport{resolver2},
	}
	ep.registerDNSTransport(dnsT1)
	ep.registerDNSTransport(dnsT2)

	// Setting keep-idle to false must propagate to ALL registered DNS transports.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !resolver1.keepIdle.Load() && !resolver2.keepIdle.Load() && suspends.Load() == 1
	}, time.Second, 5*time.Millisecond)

	// Hold an active lease around an in-flight DNS exchange and verify repeated suspend requests are deferred.
	release, ok := ep.onDemandCtrl.TryAcquire()
	require.True(t, ok)

	query := new(mDNS.Msg)
	query.SetQuestion("example.internal.", mDNS.TypeA)
	done := make(chan error, 1)
	go dnsT1.exchange(t.Context(), query, func(_ *mDNS.Msg, err error) {
		release()
		done <- err
	})

	<-entered
	for range 4 {
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load())

	close(releaseQuery)
	require.NoError(t, <-done)
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)

	// Unregister dnsT2: subsequent policy change updates dnsT1 only.
	ep.unregisterDNSTransport(dnsT2)
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return resolver1.keepIdle.Load() }, time.Second, 5*time.Millisecond)
	require.False(t, resolver2.keepIdle.Load())

	// Registering a new DNS transport while keep-idle is false immediately syncs it.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return !resolver1.keepIdle.Load() }, time.Second, 5*time.Millisecond)
	resolver3 := &fakeSSTPKeepIdleResolver{}
	resolver3.keepIdle.Store(true)
	dnsT3 := &DNSTransport{
		ctx:       t.Context(),
		endpoint:  ep,
		servers:   []netip.Addr{dnsAddr},
		resolvers: []adapter.DNSTransport{resolver3},
	}
	ep.registerDNSTransport(dnsT3)
	require.False(t, resolver3.keepIdle.Load())
}

func TestSSTPOnDemandExchangeAsyncEntryPaths(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), coldStartTestNetworkManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, coldStartTestDNSTransportManager{})
	ctx = service.ContextWith[*endpoint.StartupGraph](ctx, endpoint.NewStartupGraph())
	ctx = service.ContextWith[adapter.DNSRouter](ctx, coldStartTestDNSRouter{
		lookup: func(_ context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	logger := log.NewNOPFactory().Logger()

	t.Run("cancel_while_waiting_releases_lease_and_suspends", func(t *testing.T) {
		rawEP, err := NewClientEndpoint(ctx, nil, logger, "sstp-dns-cancel", option.SSTPClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: 443,
			},
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:  true,
					Insecure: true,
				},
			},
			Username: "user",
			Password: "secret",
			OnDemand: true,
		})
		require.NoError(t, err)
		ep := rawEP.(*ClientEndpoint)

		var suspends atomic.Int32
		ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
			Enabled:        true,
			ResumeOnPacket: true,
			Suspend: func() bool {
				suspends.Add(1)
				ep.client.Suspend()
				return true
			},
			Resume: func() {
				ep.client.Resume()
			},
			OnPolicy: ep.onKeepIdlePolicyChanged,
		})
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { require.NoError(t, scope.Close()) })
		require.NoError(t, ep.Start(adapter.StartStateInitialize, scope))

		ep.SetKeepIdleConnections(false)
		require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

		dnsT := &DNSTransport{ctx: ctx, endpoint: ep}
		query := new(mDNS.Msg)
		query.SetQuestion("example.internal.", mDNS.TypeA)
		queryCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		dnsT.ExchangeAsync(queryCtx, query, func(_ *mDNS.Msg, err error) {
			done <- err
		})
		time.Sleep(30 * time.Millisecond)
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)
	})

	t.Run("invalid_question_fails_fast_without_lease", func(t *testing.T) {
		var suspends atomic.Int32
		ep := &ClientEndpoint{
			endpointBase: &endpointBase{},
			onDemand:     true,
		}
		ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
			Enabled: true,
			Suspend: func() bool {
				suspends.Add(1)
				return true
			},
		})
		defer ep.onDemandCtrl.Close()
		ep.SetKeepIdleConnections(false)
		require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

		dnsT := &DNSTransport{ctx: ctx, endpoint: ep}
		done := make(chan error, 1)
		dnsT.ExchangeAsync(ctx, new(mDNS.Msg), func(_ *mDNS.Msg, err error) {
			done <- err
		})
		require.Error(t, <-done)
		time.Sleep(20 * time.Millisecond)
		require.Equal(t, int32(1), suspends.Load())
	})
}

func TestSSTPPreMatchFlowEmptyDestinationProbeDoesNotWakeOnDemand(t *testing.T) {
	var resumes atomic.Int32
	ep := &ClientEndpoint{
		endpointBase:    &endpointBase{},
		onDemand:        true,
		suspendDone:     make(chan struct{}),
		startup:         endpoint.NewStartupCoordinator("sstp-probe"),
		testClientReady: func() bool { return false },
		testClientResume: func() {
			resumes.Add(1)
		},
	}
	ep.suspended.Store(true)
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		ResumeOnPacket: true,
		Suspend:        ep.suspendClient,
		Resume: func() {
			_ = ep.resumeClient(context.Background())
		},
	})
	defer ep.onDemandCtrl.Close()

	// Empty destination capability probe (used by TUN inbound startup) must return PreMatchFlow without waking.
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkTCP, netip.Addr{}))
	require.Equal(t, adapter.PreMatchFlow, ep.PreMatchFlow(N.NetworkUDP, netip.Addr{}))
	time.Sleep(30 * time.Millisecond)
	require.Zero(t, resumes.Load())
	require.True(t, ep.suspended.Load())

	// A real IP destination wakes the unreferenced on-demand client.
	require.Equal(t, adapter.PreMatchContinue, ep.PreMatchFlow(N.NetworkTCP, netip.MustParseAddr("198.51.100.10")))
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}

func TestSSTPSuspendBarrierWaitsForOldTunnelCloseBeforeNewAcquire(t *testing.T) {
	var (
		mu             sync.Mutex
		rawReady       = true
		statusCh       = make(chan struct{})
		suspendStarted = make(chan struct{})
		resumes        atomic.Int32
	)
	setReady := func(v bool) {
		mu.Lock()
		rawReady = v
		close(statusCh)
		statusCh = make(chan struct{})
		mu.Unlock()
	}

	ep := &ClientEndpoint{
		endpointBase: &endpointBase{},
		onDemand:     true,
		suspendDone:  make(chan struct{}),
		testClientReady: func() bool {
			mu.Lock()
			defer mu.Unlock()
			return rawReady
		},
		testStatusUpdated: func() <-chan struct{} {
			mu.Lock()
			defer mu.Unlock()
			return statusCh
		},
		testClientSuspend: func() {
			select {
			case <-suspendStarted:
			default:
				close(suspendStarted)
			}
		},
		testClientResume: func() {
			resumes.Add(1)
		},
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		ResumeOnPacket: true,
		Suspend:        ep.suspendClient,
		Resume: func() {
			_ = ep.resumeClient(context.Background())
		},
	})
	defer func() {
		ep.closeSuspendWait()
		_ = ep.onDemandCtrl.Close()
	}()

	// Trigger suspend while old tunnel still reports rawReady=true.
	ep.SetKeepIdleConnections(false)
	<-suspendStarted

	// clientReady() must immediately report false while suspended even before old writer closes.
	require.False(t, ep.clientReady())

	// A concurrent Acquire must block behind the suspend barrier until old tunnel clears rawReady.
	acquired := make(chan func(), 1)
	go func() {
		release, err := ep.onDemandCtrl.Acquire(t.Context())
		if err == nil {
			acquired <- release
		}
	}()
	select {
	case <-acquired:
		t.Fatal("Acquire returned before old SSTP tunnel finished closing during Suspend")
	case <-time.After(30 * time.Millisecond):
	}

	// Simulate sing-sstp close() clearing writer and signaling StatusUpdated.
	setReady(false)
	var release func()
	select {
	case release = <-acquired:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Acquire after old tunnel closed")
	}
	defer release()

	// Old tunnel is gone and endpoint is still marked suspended until resumeClient runs.
	require.False(t, ep.clientReady())
	require.NoError(t, ep.resumeClient(t.Context()))
	require.Equal(t, int32(1), resumes.Load())
	require.False(t, ep.suspended.Load())
}

func TestSSTPSuspendBarrierWaitsForStatusReadyAfterWriterCleared(t *testing.T) {
	var (
		mu             sync.Mutex
		writerReady    = true
		statusReady    = true
		statusCh       = make(chan struct{})
		suspendStarted = make(chan struct{})
	)
	signalStatus := func() {
		close(statusCh)
		statusCh = make(chan struct{})
	}

	ep := &ClientEndpoint{
		endpointBase: &endpointBase{},
		onDemand:     true,
		suspendDone:  make(chan struct{}),
		testClientReady: func() bool {
			mu.Lock()
			defer mu.Unlock()
			return writerReady
		},
		testClientStatusReady: func() bool {
			mu.Lock()
			defer mu.Unlock()
			return statusReady
		},
		testStatusUpdated: func() <-chan struct{} {
			mu.Lock()
			defer mu.Unlock()
			return statusCh
		},
		testClientSuspend: func() {
			select {
			case <-suspendStarted:
			default:
				close(suspendStarted)
			}
		},
		testClientResume: func() {},
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		ResumeOnPacket: true,
		Suspend:        ep.suspendClient,
		Resume: func() {
			_ = ep.resumeClient(context.Background())
		},
	})
	defer func() {
		ep.closeSuspendWait()
		_ = ep.onDemandCtrl.Close()
	}()

	ep.SetKeepIdleConnections(false)
	<-suspendStarted

	acquired := make(chan func(), 1)
	go func() {
		release, err := ep.onDemandCtrl.Acquire(t.Context())
		if err == nil {
			acquired <- release
		}
	}()

	// Stage 1: sing-sstp close() clears writer first while status.Ready is still true.
	mu.Lock()
	writerReady = false
	signalStatus()
	mu.Unlock()

	select {
	case <-acquired:
		t.Fatal("Acquire returned while sing-sstp status.Ready was still true")
	case <-time.After(30 * time.Millisecond):
	}

	// Stage 2: sing-sstp close() clears status.Ready and signals StatusUpdated.
	mu.Lock()
	statusReady = false
	signalStatus()
	mu.Unlock()

	select {
	case release := <-acquired:
		defer release()
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Acquire after both writer and status.Ready cleared")
	}
}

type ondemandConfigDevice struct {
	device.Device
	onUpdate func()
}

func (d *ondemandConfigDevice) UpdateConfiguration(device.Configuration) error {
	if d.onUpdate != nil {
		d.onUpdate()
	}
	return nil
}

func (d *ondemandConfigDevice) Start() error { return nil }

func TestSSTPFirstConfigureInvalidatedBySuspendAndImmediateReacquire(t *testing.T) {
	inUpdate := make(chan struct{})
	proceedUpdate := make(chan struct{})
	suspendStarted := make(chan struct{})

	ep := &ClientEndpoint{
		endpointBase: &endpointBase{
			device: &ondemandConfigDevice{
				onUpdate: func() {
					close(inUpdate)
					<-proceedUpdate
				},
			},
		},
		onDemand:        true,
		suspendDone:     make(chan struct{}),
		testClientReady: func() bool { return false },
		testClientSuspend: func() {
			select {
			case <-suspendStarted:
			default:
				close(suspendStarted)
			}
		},
		testClientResume: func() {},
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		ResumeOnPacket: true,
		Suspend:        ep.suspendClient,
		Resume: func() {
			_ = ep.resumeClient(context.Background())
		},
	})
	defer func() {
		ep.closeSuspendWait()
		_ = ep.onDemandCtrl.Close()
	}()

	cfgErrCh := make(chan error, 1)
	go func() {
		cfgErrCh <- ep.configureTunnel(sstp.TunnelConfiguration{
			MTU:       1400,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.30.0.2/24")},
		})
	}()
	<-inUpdate

	// Suspend bumps configEpoch while first configureTunnel is in flight, then immediate
	// Acquire/Resume clears suspended back to false before configureTunnel resumes.
	ep.SetKeepIdleConnections(false)
	<-suspendStarted
	release, err := ep.onDemandCtrl.Acquire(t.Context())
	require.NoError(t, err)
	defer release()
	require.NoError(t, ep.resumeClient(t.Context()))
	require.False(t, ep.suspended.Load())

	close(proceedUpdate)
	require.ErrorIs(t, <-cfgErrCh, net.ErrClosed, "stale first configureTunnel must return net.ErrClosed even after immediate re-acquire")
	require.False(t, ep.hasCurrentConfiguration())
}

func TestSSTPDelayedFirstConfigureFromSuspendedAttemptRejectedAfterReacquire(t *testing.T) {
	attempt1Ctx, cancelAttempt1 := context.WithCancel(t.Context())
	defer cancelAttempt1()
	suspendStarted := make(chan struct{})

	ep := &ClientEndpoint{
		endpointBase: &endpointBase{
			device: &ondemandConfigDevice{},
		},
		onDemand:        true,
		suspendDone:     make(chan struct{}),
		testClientReady: func() bool { return false },
		testClientSuspend: func() {
			cancelAttempt1()
			select {
			case <-suspendStarted:
			default:
				close(suspendStarted)
			}
		},
		testClientResume: func() {},
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		ResumeOnPacket: true,
		Suspend:        ep.suspendClient,
		Resume: func() {
			_ = ep.resumeClient(context.Background())
		},
	})
	defer func() {
		ep.closeSuspendWait()
		_ = ep.onDemandCtrl.Close()
	}()

	// Attempt 1 binds during underlay dial BEFORE configureTunnel is ever called.
	_, err := ep.beginAttempt(attempt1Ctx)
	require.NoError(t, err)

	// Suspend runs while attempt 1 has not yet published writer/status.Ready, then
	// immediate Acquire/Resume sets suspended=false before attempt 1 enters configureTunnel.
	ep.SetKeepIdleConnections(false)
	<-suspendStarted
	release, err := ep.onDemandCtrl.Acquire(t.Context())
	require.NoError(t, err)
	defer release()
	require.NoError(t, ep.resumeClient(t.Context()))
	require.False(t, ep.suspended.Load())

	// Attempt 1's delayed first configureTunnel call MUST fail closed with net.ErrClosed.
	err = ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.30.0.2/24")},
	})
	require.ErrorIs(t, err, net.ErrClosed, "delayed first configureTunnel from suspended attempt must be rejected even after re-acquire")
	require.False(t, ep.hasCurrentConfiguration())
	require.False(t, ep.tunnelReady())

	// Attempt 2 starts cleanly on the new epoch and publishes configuration normally.
	attempt2Ctx, cancelAttempt2 := context.WithCancel(t.Context())
	defer cancelAttempt2()
	_, err = ep.beginAttempt(attempt2Ctx)
	require.NoError(t, err)
	require.NoError(t, ep.configureTunnel(sstp.TunnelConfiguration{
		MTU:       1400,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.30.0.3/24")},
	}))
	require.True(t, ep.hasCurrentConfiguration())
}

func TestSSTPConcurrentResumeSuspendStatusNotificationNoRace(t *testing.T) {
	ep := &ClientEndpoint{
		endpointBase:      &endpointBase{},
		onDemand:          true,
		suspendDone:       make(chan struct{}),
		statusUpdated:     make(chan struct{}),
		testClientReady:   func() bool { return false },
		testClientSuspend: func() {},
		testClientResume:  func() {},
	}
	defer ep.closeSuspendWait()

	ep.statusAccess.Lock()
	initialCh := ep.statusUpdated
	ep.statusAccess.Unlock()

	require.NoError(t, ep.resumeClient(t.Context()))
	select {
	case <-initialCh:
	default:
		t.Fatal("resumeClient did not broadcast statusUpdated")
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 64 {
				_ = ep.resumeClient(t.Context())
			}
		})
		wg.Go(func() {
			for range 64 {
				_ = ep.suspendClient()
			}
		})
	}
	wg.Wait()

	nilStatusEP := &ClientEndpoint{
		endpointBase:      &endpointBase{},
		onDemand:          true,
		suspendDone:       make(chan struct{}),
		testClientReady:   func() bool { return false },
		testClientSuspend: func() {},
		testClientResume:  func() {},
	}
	defer nilStatusEP.closeSuspendWait()
	require.True(t, nilStatusEP.suspendClient())
	require.NoError(t, nilStatusEP.resumeClient(t.Context()))
}
