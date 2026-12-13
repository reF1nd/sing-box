package openvpn

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type fakeOpenVPNKeepIdleResolver struct {
	adapter.DNSTransport
	keepIdle atomic.Bool
	block    chan struct{}
	entered  chan struct{}
}

func (r *fakeOpenVPNKeepIdleResolver) SetKeepIdleConnections(keep bool) {
	r.keepIdle.Store(keep)
}
func (*fakeOpenVPNKeepIdleResolver) CloseIdleConnections() {}
func (*fakeOpenVPNKeepIdleResolver) Reset()                {}
func (r *fakeOpenVPNKeepIdleResolver) ExchangeAsync(ctx context.Context, msg *dns.Msg, callback func(*dns.Msg, error)) {
	go func() {
		resp, err := r.Exchange(ctx, msg)
		callback(resp, err)
	}()
}

func (r *fakeOpenVPNKeepIdleResolver) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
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

func TestOpenVPNOnDemandDNSLeaseAndPolicyPropagation(t *testing.T) {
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
	resolver := &fakeOpenVPNKeepIdleResolver{
		block:   releaseQuery,
		entered: entered,
	}
	resolver.keepIdle.Store(true)

	dnsT := &DNSTransport{
		endpoint:               ep,
		acceptDefaultResolvers: true,
		defaultResolvers:       []adapter.DNSTransport{resolver},
	}
	ep.stateAccess.Lock()
	ep.dnsTransport = dnsT
	ep.stateAccess.Unlock()

	// Unreferenced policy propagates keep=false to internal DNS resolver and suspends when idle.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !resolver.keepIdle.Load() && suspends.Load() == 1
	}, time.Second, 5*time.Millisecond)

	// Start an ExchangeAsync while endpoint holds an activity lease via exchangeReadyAsync.
	// Note: ep.client is nil in this unit fixture, so test the hot path directly via Acquire + exchangeReadyAsync.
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
	// Repeated keep=false while DNS query is in flight must not suspend endpoint.
	for range 4 {
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load())

	// Finishing DNS query releases lease and triggers automatic suspend.
	close(releaseQuery)
	require.NoError(t, <-done)
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)

	// Re-syncing policy after policy transitions always converges to authoritative KeepIdle().
	ep.SetKeepIdleConnections(true)
	dnsT.syncKeepIdleConnections()
	require.True(t, resolver.keepIdle.Load())
	ep.SetKeepIdleConnections(false)
	dnsT.syncKeepIdleConnections()
	require.False(t, resolver.keepIdle.Load())
}

func TestOpenVPNPreMatchFlowICMPRespectsDevicePause(t *testing.T) {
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

	remoteIP := netip.MustParseAddr("198.51.100.13")
	pauseMgr.DevicePause()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "ICMP PreMatchFlow must not wake OpenVPN while DevicePause is active")

	pauseMgr.DeviceWake()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
