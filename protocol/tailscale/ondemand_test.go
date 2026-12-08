//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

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
		resumes    atomic.Int32
	)
	ep := &Endpoint{
		Adapter:   endpoint.NewAdapter("tailscale", "ts", []string{"tcp", "udp", "icmp"}, nil),
		onDemand:  true,
		resolvers: make(map[*tailscale.Resolver]*resolverTransport),
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    60 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend: func() bool {
			if !canSuspend.Load() {
				return false
			}
			suspends.Add(1)
			ep.suspended.Store(true)
			return true
		},
		Resume: func() {
			resumes.Add(1)
			ep.suspended.Store(false)
		},
		OnPolicy: func(bool) {
			ep.syncResolverKeepIdleConnections()
		},
	})
	defer ep.onDemandCtrl.Close()

	resolver1 := &fakeKeepIdleResolver{}
	resolver2 := &fakeKeepIdleResolver{}
	resolver1.keepIdle.Store(true)
	resolver2.keepIdle.Store(true)
	ep.resolvers[new(tailscale.Resolver)] = &resolverTransport{transport: resolver1}
	ep.resolvers[new(tailscale.Resolver)] = &resolverTransport{transport: resolver2}

	// Unreferenced policy propagates keep=false to internal DNS resolver pool,
	// and records deferred suspend retry while backend is not online.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !resolver1.keepIdle.Load() && !resolver2.keepIdle.Load()
	}, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(0), suspends.Load())

	// Holding an activity lease prevents NotifySuspendable from suspending even when backend becomes online.
	release, err := ep.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	canSuspend.Store(true)
	ep.onDemandCtrl.NotifySuspendable()
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(0), suspends.Load())

	// Releasing lease suspends immediately.
	release()
	require.Eventually(t, func() bool { return suspends.Load() == 1 && ep.suspended.Load() }, time.Second, 5*time.Millisecond)

	// Derived exit-node outbound delegates OnDemandActivityHolder to base endpoint controller.
	ctx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	derived := device.NewPeerOutbound(ctx, ep, "ts[exit_node=exit1]", adapter.DNSQueryOptions{}, func(context.Context) (N.Dialer, error) {
		return nil, nil
	})
	holder, ok := derived.(adapter.OnDemandActivityHolder)
	require.True(t, ok, "derived exit-node outbound must implement OnDemandActivityHolder")
	exitRelease, err := holder.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load(), "derived exit-node lease must defer base endpoint suspension")
	exitRelease()
	require.Eventually(t, func() bool { return suspends.Load() == 2 && ep.suspended.Load() }, time.Second, 5*time.Millisecond)

	// Outbound raw packet wakes suspended endpoint and re-suspends after packet grace.
	ep.onOutboundPacket()
	require.Eventually(t, func() bool { return resumes.Load() == 1 && !ep.suspended.Load() }, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return suspends.Load() == 3 && ep.suspended.Load() }, time.Second, 10*time.Millisecond)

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

	// Once both clear and backend is not online, suspended=true reports already suspended.
	ep.suspendAccess.Lock()
	ep.resumeAttempt = nil
	ep.suspendAccess.Unlock()
	require.True(t, ep.suspendPhysical())
}

func TestTailscaleSuspendBarrierBlocksPrematureResumeAndDNSFastPath(t *testing.T) {
	closeCtx, cancelClose := context.WithCancel(t.Context())
	defer cancelClose()

	var (
		stateMu        sync.Mutex
		snapshot       *tailscale.Snapshot
		changedCh      chan struct{}
		suspendBegan   = make(chan struct{})
		releaseSuspend = make(chan struct{})
		resumeBegan    = make(chan struct{})
		releaseResume  = make(chan struct{})
		suspendGen     atomic.Int32
		resumeGen      atomic.Int32
	)
	onlineNet := &control.NetworkMap{
		Self: &control.Node{
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.10/32")},
		},
	}
	publish := func(online bool, state string) {
		stateMu.Lock()
		prevCh := changedCh
		nextCh := make(chan struct{})
		next := &tailscale.Snapshot{
			State:   state,
			Online:  online,
			Changed: nextCh,
		}
		if online {
			next.Network = onlineNet
		}
		snapshot = next
		changedCh = nextCh
		stateMu.Unlock()
		if prevCh != nil {
			close(prevCh)
		}
	}
	publish(true, tailscale.StateRunning)

	ep := &Endpoint{
		Adapter:   endpoint.NewAdapter("tailscale", "ts-barrier", []string{"tcp", "udp", "icmp"}, nil),
		closeCtx:  closeCtx,
		onDemand:  true,
		resolvers: make(map[*tailscale.Resolver]*resolverTransport),
		testSnapshot: func() *tailscale.Snapshot {
			stateMu.Lock()
			defer stateMu.Unlock()
			return snapshot
		},
		testSetSuspended: func(suspended bool) {
			if suspended {
				if suspendGen.Add(1) == 1 {
					close(suspendBegan)
					go func() {
						<-releaseSuspend
						publish(false, tailscale.StateStopped)
					}()
				} else {
					go publish(false, tailscale.StateStopped)
				}
			} else {
				if resumeGen.Add(1) == 1 {
					close(resumeBegan)
					go func() {
						<-releaseResume
						publish(true, tailscale.StateRunning)
					}()
				} else {
					go publish(true, tailscale.StateRunning)
				}
			}
		},
	}
	ep.started.Store(true)
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    50 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend:        ep.suspendPhysical,
		Resume:         ep.requestResume,
	})
	defer func() {
		cancelClose()
		_ = ep.onDemandCtrl.Close()
	}()

	// Start unreferenced suspend; SetSuspended(true) fires, but snapshot stays Online=true
	// until releaseSuspend simulates slow interface reconfiguration finishing.
	ep.SetKeepIdleConnections(false)
	select {
	case <-suspendBegan:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for suspendPhysical to call SetSuspended(true)")
	}
	require.Eventually(t, ep.suspended.Load, time.Second, time.Millisecond)

	// While suspend is mid-flight and snapshot is still Online=true:
	// 1. TryAcquire must fail so DNSTransport cannot take the stale Online fast path.
	release, ok := ep.onDemandCtrl.TryAcquire()
	require.False(t, ok, "TryAcquire must return false while suspendPhysical awaits !Online")
	require.Nil(t, release)
	require.False(t, ep.isReadyForDestination(ep.currentSnapshot(), M.Socksaddr{}, false),
		"isReadyForDestination must reject stale Online snapshot while suspended")

	// 2. Concurrent Acquire + resume (as done by derived exit-node dial and DNS slow path)
	// must block behind suspendPhysical and must NOT resolve using the stale pre-suspend snapshot.
	type acquireResult struct {
		release func()
		err     error
	}
	acquired := make(chan acquireResult, 1)
	go func() {
		rel, err := ep.AcquireOnDemandActivity(t.Context())
		if err != nil {
			acquired <- acquireResult{err: err}
			return
		}
		if err := ep.resume(t.Context()); err != nil {
			rel()
			acquired <- acquireResult{err: err}
			return
		}
		acquired <- acquireResult{release: rel}
	}()

	select {
	case res := <-acquired:
		if res.release != nil {
			res.release()
		}
		t.Fatalf("Acquire+resume returned prematurely before suspend completed: err=%v", res.err)
	case <-time.After(40 * time.Millisecond):
	}
	require.Equal(t, int32(0), resumeGen.Load(), "SetSuspended(false) must not run before suspend completes")

	// Finish physical suspend (publishes Online=false); barrier opens and triggers resume.
	close(releaseSuspend)
	select {
	case <-resumeBegan:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resume after suspend published !Online")
	}

	// While resume is still waiting for post-resume Online=true, Acquire+resume must remain blocked.
	select {
	case res := <-acquired:
		if res.release != nil {
			res.release()
		}
		t.Fatalf("resume returned before post-resume Online snapshot: err=%v", res.err)
	case <-time.After(30 * time.Millisecond):
	}

	// Publish post-resume Online=true; Acquire+resume now completes cleanly while holding lease.
	close(releaseResume)
	var leaseRelease func()
	select {
	case res := <-acquired:
		require.NoError(t, res.err)
		leaseRelease = res.release
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for resume to complete")
	}
	require.False(t, ep.suspended.Load())
	require.True(t, ep.isReadyForDestination(ep.currentSnapshot(), M.Socksaddr{}, false))

	// Releasing the lease allows automatic re-suspension.
	leaseRelease()
	require.Eventually(t, func() bool {
		return ep.suspended.Load() && !ep.currentSnapshot().Online
	}, 2*time.Second, 5*time.Millisecond)
}
