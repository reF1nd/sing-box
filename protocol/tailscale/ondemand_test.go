//go:build with_tailscale

package tailscale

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

type fakeKeepIdleResolver struct {
	adapter.DNSTransport
	keepIdle atomic.Bool
	calls    atomic.Int32
}

func (r *fakeKeepIdleResolver) SetKeepIdleConnections(keep bool) {
	r.keepIdle.Store(keep)
	r.calls.Add(1)
}
func (*fakeKeepIdleResolver) CloseIdleConnections() {}
func (*fakeKeepIdleResolver) Reset()                {}
func (*fakeKeepIdleResolver) Exchange(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	reply := new(dns.Msg)
	reply.SetReply(msg)
	return reply, nil
}

func TestTailscaleOnDemandSuspendRetryAndDNSPolicyPropagation(t *testing.T) {
	var (
		canSuspend atomic.Bool
		suspends   atomic.Int32
	)
	ep := &Endpoint{
		onDemand: true,
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled: true,
		Suspend: func() bool {
			if !canSuspend.Load() {
				return false
			}
			suspends.Add(1)
			ep.suspended.Store(true)
			return true
		},
		OnPolicy: ep.onKeepIdlePolicyChanged,
	})
	defer ep.onDemandCtrl.Close()

	routeResolver := &fakeKeepIdleResolver{}
	defaultResolver := &fakeKeepIdleResolver{}
	bootstrapResolver := &fakeKeepIdleResolver{}
	routeResolver.keepIdle.Store(true)
	defaultResolver.keepIdle.Store(true)
	bootstrapResolver.keepIdle.Store(true)

	dnsT := &DNSTransport{
		endpoint:           ep,
		routes:             map[string][]adapter.DNSTransport{"example.ts.net.": {routeResolver}},
		defaultResolvers:   []adapter.DNSTransport{defaultResolver},
		bootstrapResolvers: []adapter.DNSTransport{bootstrapResolver},
	}
	ep.setDNSTransport(dnsT)

	// Unreferenced policy propagates keep=false to route, default, and bootstrap resolvers,
	// and records deferred suspend retry while backend is not Running.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !routeResolver.keepIdle.Load() && !defaultResolver.keepIdle.Load() && !bootstrapResolver.keepIdle.Load()
	}, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(0), suspends.Load())

	// Holding an activity lease prevents NotifySuspendable from suspending even when backend becomes Running.
	release, err := ep.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	canSuspend.Store(true)
	ep.onDemandCtrl.NotifySuspendable()
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(0), suspends.Load())

	// Releasing lease suspends immediately.
	release()
	require.Eventually(t, func() bool { return suspends.Load() == 1 && ep.suspended.Load() }, time.Second, 5*time.Millisecond)

	// Management invalidation increments generation without clobbering suspended=true.
	ep.suspendAccess.Lock()
	prevGen := ep.resumeGen
	ep.suspendAccess.Unlock()
	ep.invalidateResumeState()
	ep.suspendAccess.Lock()
	require.Greater(t, ep.resumeGen, prevGen)
	ep.suspendAccess.Unlock()
	require.True(t, ep.suspended.Load(), "invalidateResumeState must not clear suspended=true prematurely")
}

func TestTailscaleSuspendPhysicalDefersWhileResumeAttemptOrPendingInFlight(t *testing.T) {
	ep := &Endpoint{
		onDemand: true,
	}
	ep.suspended.Store(true)

	// Queued async requestResume (resumePending=true before resumeAttempt is registered)
	// must also defer suspension and request retry.
	ep.resumePending.Store(true)
	require.False(t, ep.suspendPhysical())
	ep.resumePending.Store(false)

	// Registered resumeAttempt while suspended is still true must defer suspension.
	ep.suspendAccess.Lock()
	ep.resumeAttempt = &tailscaleResumeAttempt{done: make(chan struct{})}
	ep.suspendAccess.Unlock()
	require.False(t, ep.suspendPhysical())

	// Once both clear and backend is not running, suspended=true reports already suspended.
	ep.suspendAccess.Lock()
	ep.resumeAttempt = nil
	ep.suspendAccess.Unlock()
	require.True(t, ep.suspendPhysical())
}
