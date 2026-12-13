package ikev2

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type fakeIKEv2KeepIdleResolver struct {
	adapter.DNSTransport
	keepIdle atomic.Bool
	block    chan struct{}
	entered  chan struct{}
}

func (r *fakeIKEv2KeepIdleResolver) SetKeepIdleConnections(keep bool) {
	r.keepIdle.Store(keep)
}
func (*fakeIKEv2KeepIdleResolver) CloseIdleConnections() {}
func (*fakeIKEv2KeepIdleResolver) Reset()                {}
func (r *fakeIKEv2KeepIdleResolver) ExchangeAsync(ctx context.Context, msg *dns.Msg, callback func(*dns.Msg, error)) {
	go func() {
		resp, err := r.Exchange(ctx, msg)
		callback(resp, err)
	}()
}

func (r *fakeIKEv2KeepIdleResolver) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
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
	reply := new(dns.Msg)
	reply.SetReply(msg)
	return reply, nil
}

func TestIKEv2OnDemandDNSLeaseAndPolicyPropagation(t *testing.T) {
	var suspends atomic.Int32
	ep := &ClientEndpoint{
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
	resolver := &fakeIKEv2KeepIdleResolver{
		block:   releaseQuery,
		entered: entered,
	}
	resolver.keepIdle.Store(true)

	dnsT := &DNSTransport{
		endpoint:               ep,
		acceptDefaultResolvers: true,
		resolvers:              []adapter.DNSTransport{resolver},
		defaultResolvers:       []adapter.DNSTransport{resolver},
	}
	ep.stateAccess.Lock()
	ep.dnsTransport = dnsT
	ep.stateAccess.Unlock()

	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !resolver.keepIdle.Load() && suspends.Load() == 1
	}, time.Second, 5*time.Millisecond)

	release, ok := ep.onDemandCtrl.TryAcquire()
	require.True(t, ok)

	query := new(dns.Msg)
	query.SetQuestion("example.internal.", dns.TypeA)
	done := make(chan error, 1)
	go dnsT.exchangeReadyAsync(t.Context(), query, func(_ *dns.Msg, err error) {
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

	ep.SetKeepIdleConnections(true)
	dnsT.syncKeepIdleConnections()
	require.True(t, resolver.keepIdle.Load())
	ep.SetKeepIdleConnections(false)
	dnsT.syncKeepIdleConnections()
	require.False(t, resolver.keepIdle.Load())
}

func TestIKEv2OnDemandExchangeAsyncEntryPaths(t *testing.T) {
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
		rawEP, err := NewClientEndpoint(ctx, nil, logger, "ikev2-dns-cancel", option.IKEv2ClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: 500,
			},
			PreSharedKey: "test-psk",
			OnDemand:     true,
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

		dnsT := &DNSTransport{endpoint: ep}
		query := new(dns.Msg)
		query.SetQuestion("example.internal.", dns.TypeA)
		queryCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		dnsT.ExchangeAsync(queryCtx, query, func(_ *dns.Msg, err error) {
			done <- err
		})
		time.Sleep(30 * time.Millisecond)
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)
		// Caller cancellation must not record failed candidate addresses.
		require.False(t, ep.recordFailedAddrOnSuspend.Load())
		ep.addressAccess.Lock()
		require.Empty(t, ep.failedOnDemandAddrs)
		ep.addressAccess.Unlock()
	})

	t.Run("dns_config_error_releases_lease_and_suspends", func(t *testing.T) {
		rawEP, err := NewClientEndpoint(ctx, nil, logger, "ikev2-dns-err", option.IKEv2ClientEndpointOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: 500,
			},
			PreSharedKey: "test-psk",
			OnDemand:     true,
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

		wantErr := errors.New("dns configuration failed")
		ep.stateAccess.Lock()
		ep.updateState(func(state *clientState) {
			state.dnsConfigErr = wantErr
		})
		ep.stateAccess.Unlock()

		ep.SetKeepIdleConnections(false)
		require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

		dnsT := &DNSTransport{endpoint: ep}
		query := new(dns.Msg)
		query.SetQuestion("example.internal.", dns.TypeA)
		done := make(chan error, 1)
		dnsT.ExchangeAsync(ctx, query, func(_ *dns.Msg, err error) {
			done <- err
		})
		require.ErrorIs(t, <-done, wantErr)
		require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)
	})

	t.Run("invalid_question_fails_fast_without_lease", func(t *testing.T) {
		var suspends atomic.Int32
		ep := &ClientEndpoint{onDemand: true}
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

		dnsT := &DNSTransport{endpoint: ep}
		done := make(chan error, 1)
		dnsT.ExchangeAsync(ctx, new(dns.Msg), func(_ *dns.Msg, err error) {
			done <- err
		})
		require.Error(t, <-done)
		time.Sleep(20 * time.Millisecond)
		require.Equal(t, int32(1), suspends.Load())
	})
}

func TestIKEv2OnDemandAddressFiltering(t *testing.T) {
	addrA := netip.MustParseAddr("198.51.100.1")
	addrB := netip.MustParseAddr("198.51.100.2")
	addrC := netip.MustParseAddr("198.51.100.3")

	ep := &ClientEndpoint{onDemand: true}

	// Simulate caller cancellation: dialed A, suspended without timeout -> A must NOT be excluded.
	ep.recordOnDemandDialAddr(addrA)
	ep.onBeforeSuspend()
	orig := []netip.Addr{addrA, addrB}
	got := ep.filterOnDemandAddresses(orig)
	require.Equal(t, []netip.Addr{addrA, addrB}, got)

	// Simulate timeout on A -> A is excluded regardless of DNS round-robin order ([A, B] or [B, A]).
	ep.recordOnDemandDialAddr(addrA)
	ep.recordFailedAddrOnSuspend.Store(true)
	ep.onBeforeSuspend()
	ab := []netip.Addr{addrA, addrB}
	ba := []netip.Addr{addrB, addrA}
	require.Equal(t, []netip.Addr{addrB}, ep.filterOnDemandAddresses(ab))
	require.Equal(t, []netip.Addr{addrB}, ep.filterOnDemandAddresses(ba))
	// Must not mutate input slices (DNS cache isolation).
	require.Equal(t, []netip.Addr{addrA, addrB}, ab)
	require.Equal(t, []netip.Addr{addrB, addrA}, ba)

	// Simulate B also failing on a 3-address list -> only C remains.
	ep.recordOnDemandDialAddr(addrB)
	ep.recordFailedAddrOnSuspend.Store(true)
	ep.onBeforeSuspend()
	require.Equal(t, []netip.Addr{addrC}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB, addrC}))

	// Once all candidates are exhausted, failure set resets and full list is returned.
	ep.recordOnDemandDialAddr(addrC)
	ep.recordFailedAddrOnSuspend.Store(true)
	ep.onBeforeSuspend()
	require.Equal(t, []netip.Addr{addrA, addrB, addrC}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB, addrC}))

	// Interface update clears recorded failures.
	ep.recordOnDemandDialAddr(addrA)
	ep.recordFailedAddrOnSuspend.Store(true)
	ep.onBeforeSuspend()
	require.Equal(t, []netip.Addr{addrB}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB}))
	ep.clearOnDemandAddressFailures()
	require.Equal(t, []netip.Addr{addrA, addrB}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB}))

	// Transitioning to referenced (keepIdle=true) stops filtering immediately and clears failures.
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:  true,
		OnPolicy: ep.onKeepIdlePolicyChanged,
	})
	defer ep.onDemandCtrl.Close()
	ep.SetKeepIdleConnections(false)
	ep.recordOnDemandDialAddr(addrA)
	ep.recordFailedAddrOnSuspend.Store(true)
	ep.onBeforeSuspend()
	require.Equal(t, []netip.Addr{addrB}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB}))

	ep.SetKeepIdleConnections(true)
	require.Equal(t, []netip.Addr{addrA, addrB}, ep.filterOnDemandAddresses([]netip.Addr{addrA, addrB}))
	require.Eventually(t, func() bool {
		ep.addressAccess.Lock()
		defer ep.addressAccess.Unlock()
		return len(ep.failedOnDemandAddrs) == 0
	}, time.Second, 5*time.Millisecond)
}

func TestIKEv2PreMatchFlowICMPRespectsDevicePause(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	pauseMgr := service.FromContext[pause.Manager](ctx)
	var resumes atomic.Int32
	ep := &ClientEndpoint{
		ctx:      ctx,
		onDemand: true,
	}
	ep.state.Store(&clientState{started: true})
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    time.Second,
		ResumeOnPacket: true,
		Suspend:        func() bool { return true },
		Resume:         func() { resumes.Add(1) },
	})
	defer ep.onDemandCtrl.Close()
	ep.SetKeepIdleConnections(false)

	remoteIP := netip.MustParseAddr("198.51.100.11")
	pauseMgr.DevicePause()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "ICMP PreMatchFlow must not wake IKEv2 while DevicePause is active")

	pauseMgr.DeviceWake()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
