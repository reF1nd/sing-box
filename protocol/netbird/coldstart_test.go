//go:build with_netbird

package netbird

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type coldStartTestNetworkManager struct {
	adapter.NetworkManager
}

func (coldStartTestNetworkManager) InterfaceFinder() control.InterfaceFinder { return nil }
func (coldStartTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return nil
}
func (coldStartTestNetworkManager) DefaultOptions() adapter.NetworkOptions   { return adapter.NetworkOptions{} }
func (coldStartTestNetworkManager) AutoDetectInterface() bool                { return false }
func (coldStartTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }
func (coldStartTestNetworkManager) UpdateInterfaces() error                  { return nil }

type coldStartTestEndpointManager struct {
	adapter.EndpointManager
}

func (coldStartTestEndpointManager) Endpoints() []adapter.Endpoint { return nil }

type coldStartTestDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (coldStartTestDNSTransportManager) Transports() []adapter.DNSTransport { return nil }
func (coldStartTestDNSTransportManager) Default() adapter.DNSTransport      { return nil }

type coldStartTestDNSRouter struct {
	adapter.DNSRouter
	lookup func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r coldStartTestDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(ctx, domain, options)
}

func TestNetBirdColdStartDirectSelfCycleInboundGateAndAuthStates(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), coldStartTestNetworkManager{})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, coldStartTestEndpointManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, coldStartTestDNSTransportManager{})
	ctx = service.ContextWith[*endpoint.StartupGraph](ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewEndpoint(ctx, nil, logger, "nb-cold", option.NetBirdEndpointOptions{
		StateDirectory: t.TempDir(),
	})
	require.NoError(t, err)
	nbEP := rawEP.(*Endpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, nbEP.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, nbEP.Start(adapter.StartStateStart, scope))

	// Inbound must be gated before PostStart enables it.
	verdict := nbEP.JudgeFlow(6, netip.MustParseAddrPort("100.64.0.2:12345"), netip.MustParseAddrPort("1.1.1.1:443"), nil)
	require.Equal(t, tun.ActionAccept, verdict.Action)

	// Peer DNS must refuse queries before PostStart enables inbound.
	refused, err := nbEP.exchangePeerDNS(ctx, new(mDNS.Msg).SetQuestion("peer.netbird.cloud.", mDNS.TypeA))
	require.NoError(t, err)
	require.Equal(t, mDNS.RcodeRefused, refused.Rcode)

	// Direct self-dependency must fail immediately without starting the endpoint.
	selfCtx := endpoint.ContextWithStartupOwner(ctx, nbEP.startup.Node())
	_, err = nbEP.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	require.False(t, nbEP.startup.Started())

	// DNS transport direct self-dependency must also fail immediately without starting.
	dnsTransport := &DNSTransport{endpoint: nbEP}
	_, err = dnsTransport.Exchange(selfCtx, new(mDNS.Msg).SetQuestion("peer.netbird.cloud.", mDNS.TypeA))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
	require.False(t, nbEP.startup.Started())

	// Invalid DNS question count must fail fast without starting endpoint.
	_, err = dnsTransport.Exchange(ctx, new(mDNS.Msg))
	require.Error(t, err)
	require.False(t, nbEP.startup.Started())

	// Interactive auth challenge fast-fails during cold start with ErrInteractiveAuthRequired,
	// and after PostStart enables inbound with ErrLoginRequired.
	startupCtx := endpoint.ContextWithStartupDial(ctx)
	challengeSnap := &netbird.Snapshot{
		Challenge: &netbird.Challenge{
			ID:       "auth-1",
			LocalURL: "https://login.netbird.example/auth",
		},
	}
	err = nbEP.pendingAuthError(startupCtx, challengeSnap)
	require.ErrorIs(t, err, endpoint.ErrInteractiveAuthRequired)
	require.Contains(t, err.Error(), "https://login.netbird.example/auth")

	nbEP.testStartClient = func(*adapter.Scope) error { return nil }
	require.NoError(t, nbEP.Start(adapter.StartStatePostStart, scope))
	require.True(t, nbEP.isInboundReady())
	err = nbEP.pendingAuthError(ctx, challengeSnap)
	require.ErrorIs(t, err, endpoint.ErrLoginRequired)

	// Online snapshot must never report pending auth.
	require.NoError(t, nbEP.pendingAuthError(startupCtx, &netbird.Snapshot{
		Online:    true,
		Challenge: challengeSnap.Challenge,
	}))
}

func TestNetBirdColdStartUnderlayLookupCycleFastFailsPrepareDial(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), coldStartTestNetworkManager{})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, coldStartTestEndpointManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, coldStartTestDNSTransportManager{})
	ctx = service.ContextWith[*endpoint.StartupGraph](ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	var nbEP *Endpoint
	ctx = service.ContextWith[adapter.DNSRouter](ctx, coldStartTestDNSRouter{
		lookup: func(lookupCtx context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
			_, err := nbEP.DialContext(lookupCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:53"))
			return nil, err
		},
	})

	rawEP, err := NewEndpoint(ctx, nil, logger, "nb-cycle", option.NetBirdEndpointOptions{
		StateDirectory: t.TempDir(),
	})
	require.NoError(t, err)
	nbEP = rawEP.(*Endpoint)

	nbEP.testStartClient = func(scope *adapter.Scope) error {
		env, err := nbEP.newEnvironment()
		if err != nil {
			return err
		}
		nbEP.readyAccess.Lock()
		nbEP.started.Store(true)
		nbEP.notifyReadyUpdatedLocked()
		nbEP.readyAccess.Unlock()
		go func() {
			_, _ = env.Control.Lookup(scope.Context(), "api.netbird.example")
		}()
		return nil
	}

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, nbEP.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, nbEP.Start(adapter.StartStateStart, scope))

	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err = nbEP.DialContext(waitCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
}

func TestNetBirdCloseDuringColdStartDoesNotLeaveStartedTrue(t *testing.T) {
	startEntered := make(chan struct{})
	startResume := make(chan struct{})

	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeNetBird, "nb-close-race", nil, nil),
		ctx:          t.Context(),
		logger:       log.NewNOPFactory().Logger(),
		client:       netbird.NewClient(netbird.Options{Hostname: "test", AppName: "sing-box", AppVersion: "test"}),
		startup:      endpoint.NewStartupCoordinator("nb-close-race"),
		startupGraph: endpoint.NewStartupGraph(),
		readyUpdated: make(chan struct{}),
	}
	ep.testStartClient = func(scope *adapter.Scope) error {
		close(startEntered)
		<-startResume
		if scope.Context().Err() != nil {
			return scope.Context().Err()
		}
		ep.readyAccess.Lock()
		if ep.startup.Closed() {
			ep.readyAccess.Unlock()
			return net.ErrClosed
		}
		ep.started.Store(true)
		ep.notifyReadyUpdatedLocked()
		ep.readyAccess.Unlock()
		return nil
	}

	parentScope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	ep.startup.Initialize(parentScope, log.NewNOPFactory().Logger(), true, func() {
		ep.readyAccess.Lock()
		ep.started.Store(false)
		ep.notifyReadyUpdatedLocked()
		ep.readyAccess.Unlock()
	})

	startDone := make(chan error, 1)
	go func() {
		startDone <- ep.ensureStarted(t.Context())
	}()

	select {
	case <-startEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for start")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- parentScope.Close()
	}()
	require.Eventually(t, func() bool {
		return ep.startup.Closed()
	}, 2*time.Second, time.Millisecond)

	close(startResume)

	require.NoError(t, <-closeDone)
	require.Error(t, <-startDone)
	require.False(t, ep.started.Load())
	require.False(t, ep.isStarted())
}

func TestNetBirdOnDemandDevicePauseReturnsErrSuspended(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	pauseManager := service.FromContext[pause.Manager](ctx)
	pauseManager.DevicePause()

	client := netbird.NewClient(netbird.Options{Hostname: "test", AppName: "sing-box", AppVersion: "test"})
	client.SetSuspended(true)
	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter(C.TypeNetBird, "nb-paused", nil, nil),
		ctx:          ctx,
		logger:       log.NewNOPFactory().Logger(),
		onDemand:     true,
		client:       client,
		startup:      endpoint.NewStartupCoordinator("nb-paused"),
		startupGraph: endpoint.NewStartupGraph(),
		readyUpdated: make(chan struct{}),
		testStartClient: func(*adapter.Scope) error {
			return nil
		},
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	ep.startup.Initialize(scope, log.NewNOPFactory().Logger(), true, ep.notifyReadyUpdated)
	ep.started.Store(true)

	err := ep.prepareDial(ctx)
	require.ErrorIs(t, err, endpoint.ErrSuspended)
	require.True(t, client.Snapshot().Suspended, "device-paused dial must not resume suspended client")
}
