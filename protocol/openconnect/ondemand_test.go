package openconnect

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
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
