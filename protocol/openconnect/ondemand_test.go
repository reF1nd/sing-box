package openconnect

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

type fakeOpenConnectKeepIdleResolver struct {
	adapter.DNSTransport
	keepIdle atomic.Bool
	block    chan struct{}
	entered  chan struct{}
}

func (r *fakeOpenConnectKeepIdleResolver) SetKeepIdleConnections(keep bool) {
	r.keepIdle.Store(keep)
}
func (*fakeOpenConnectKeepIdleResolver) CloseIdleConnections() {}
func (*fakeOpenConnectKeepIdleResolver) Reset()                {}
func (r *fakeOpenConnectKeepIdleResolver) ExchangeAsync(ctx context.Context, msg *dns.Msg, callback func(*dns.Msg, error)) {
	go func() {
		resp, err := r.Exchange(ctx, msg)
		callback(resp, err)
	}()
}

func (r *fakeOpenConnectKeepIdleResolver) Exchange(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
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

func TestOpenConnectOnDemandDNSLeaseAndPolicyPropagation(t *testing.T) {
	var suspends atomic.Int32
	ep := &Endpoint{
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
	resolver := &fakeOpenConnectKeepIdleResolver{
		block:   releaseQuery,
		entered: entered,
	}
	resolver.keepIdle.Store(true)

	dnsT := &DNSTransport{
		endpoint:         ep,
		defaultResolvers: []adapter.DNSTransport{resolver},
	}
	ep.dnsTransportAccess.Lock()
	ep.dnsTransport = dnsT
	ep.dnsTransportAccess.Unlock()

	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !resolver.keepIdle.Load() && suspends.Load() == 1
	}, time.Second, 5*time.Millisecond)

	release, ok := ep.onDemandCtrl.TryAcquire()
	require.True(t, ok)

	query := new(dns.Msg)
	query.SetQuestion("corp.example.", dns.TypeA)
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

func TestOpenConnectPreMatchFlowICMPRespectsDevicePause(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	pauseMgr := service.FromContext[pause.Manager](ctx)
	var resumes atomic.Int32
	ep := &Endpoint{
		loopContext: ctx,
		onDemand:    true,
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

	remoteIP := netip.MustParseAddr("198.51.100.12")
	pauseMgr.DevicePause()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "ICMP PreMatchFlow must not wake OpenConnect while DevicePause is active")

	pauseMgr.DeviceWake()
	require.Equal(t, adapter.PreMatchDrop, ep.PreMatchFlow(N.NetworkICMP, remoteIP))
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
