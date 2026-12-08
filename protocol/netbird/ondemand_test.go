//go:build with_netbird

package netbird

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-netbird"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestNetBirdOnDemandControllerDerivedExitPacketGraceAndDevicePause(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())
	pauseMgr := service.FromContext[pause.Manager](ctx)

	var (
		stateMu   sync.Mutex
		suspended atomic.Bool
		suspends  atomic.Int32
		resumes   atomic.Int32
		changedCh = make(chan struct{})
	)
	updateSuspended := func(s bool) {
		stateMu.Lock()
		suspended.Store(s)
		close(changedCh)
		changedCh = make(chan struct{})
		stateMu.Unlock()
	}

	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter("netbird", "nb", []string{"tcp", "udp", "icmp"}, nil),
		ctx:          ctx,
		onDemand:     true,
		readyUpdated: make(chan struct{}),
		testSnapshot: func() *netbird.Snapshot {
			stateMu.Lock()
			ch := changedCh
			s := suspended.Load()
			stateMu.Unlock()
			return &netbird.Snapshot{
				Suspended: s,
				Online:    !s,
				Changed:   ch,
			}
		},
		testSetSuspended: func(s bool) {
			if s {
				suspends.Add(1)
			} else {
				resumes.Add(1)
			}
			updateSuspended(s)
		},
	}
	ep.started.Store(true)
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    60 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend:        ep.suspendPhysical,
		Resume:         ep.resumePhysical,
	})
	defer ep.onDemandCtrl.Close()

	// Unreferenced suspend triggers physical suspension immediately when idle.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return suspends.Load() == 1 && suspended.Load()
	}, time.Second, 5*time.Millisecond)

	// Holding an activity lease defers repeated SetKeepIdleConnections(false).
	release, err := ep.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load())
	release()
	require.Eventually(t, func() bool {
		return suspends.Load() == 2 && suspended.Load()
	}, time.Second, 5*time.Millisecond)

	// Derived exit-node outbound delegates OnDemandActivityHolder to base endpoint.
	derived := device.NewPeerOutbound(ctx, ep, "nb[exit_node=exit1]", adapter.DNSQueryOptions{}, func(context.Context) (N.Dialer, error) {
		return nil, nil
	})
	holder, ok := derived.(adapter.OnDemandActivityHolder)
	require.True(t, ok, "derived exit-node outbound must implement OnDemandActivityHolder")
	exitRelease, err := holder.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(2), suspends.Load(), "derived exit-node lease must defer base endpoint suspension")
	exitRelease()
	require.Eventually(t, func() bool {
		return suspends.Load() == 3 && suspended.Load()
	}, time.Second, 5*time.Millisecond)

	// Raw outbound packet wakes suspended endpoint and re-suspends after packet grace.
	ep.onOutboundPacket()
	require.Eventually(t, func() bool {
		return resumes.Load() == 1 && !suspended.Load()
	}, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool {
		return suspends.Load() == 4 && suspended.Load()
	}, time.Second, 10*time.Millisecond)

	// During DevicePause, raw packets must not wake suspended endpoint, and
	// WritePackets / prepareDial must fail with endpoint.ErrSuspended.
	pauseMgr.DevicePause()
	ep.onOutboundPacket()
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), resumes.Load(), "raw packet must not wake suspended endpoint during DevicePause")
	require.ErrorIs(t, ep.WritePackets([][]byte{{0x45}}), endpoint.ErrSuspended)
	require.ErrorIs(t, ep.prepareDial(t.Context()), endpoint.ErrSuspended)
	pauseMgr.DeviceWake()

	// Becoming referenced resumes endpoint.
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool {
		return resumes.Load() == 2 && !suspended.Load()
	}, time.Second, 5*time.Millisecond)
}

func TestNetBirdDNSTransportOnDemandLeaseAcrossSearchDomains(t *testing.T) {
	var (
		stateMu   sync.Mutex
		suspended atomic.Bool
		suspends  atomic.Int32
		changedCh = make(chan struct{})
	)
	dnsConfig := &netbird.DNS{
		Enabled:       true,
		Suffix:        "netbird.cloud",
		SearchDomains: []string{"first.example.", "second.example."},
	}

	ep := &Endpoint{
		Adapter:      endpoint.NewAdapter("netbird", "nb-dns", []string{"tcp", "udp", "icmp"}, nil),
		onDemand:     true,
		readyUpdated: make(chan struct{}),
		testSnapshot: func() *netbird.Snapshot {
			stateMu.Lock()
			ch := changedCh
			s := suspended.Load()
			stateMu.Unlock()
			snap := &netbird.Snapshot{
				Suspended: s,
				Online:    !s,
				Changed:   ch,
			}
			if !s {
				snap.DNS = dnsConfig
			}
			return snap
		},
		testSetSuspended: func(s bool) {
			stateMu.Lock()
			suspended.Store(s)
			if s {
				suspends.Add(1)
			}
			close(changedCh)
			changedCh = make(chan struct{})
			stateMu.Unlock()
		},
	}
	ep.started.Store(true)
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    50 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend:        ep.suspendPhysical,
		Resume:         ep.resumePhysical,
	})
	defer ep.onDemandCtrl.Close()

	// 1. Single-query ExchangeAsync holds lease until async callback completes.
	singleStarted := make(chan struct{})
	releaseSingle := make(chan struct{})
	dnsTransport := &DNSTransport{
		endpoint:           ep,
		acceptSearchDomain: true,
		testExchangeDNS: func(_ context.Context, message *mDNS.Msg, _ bool) (*mDNS.Msg, error) {
			name := message.Question[0].Name
			switch name {
			case "app.netbird.cloud.":
				close(singleStarted)
				<-releaseSingle
				reply := new(mDNS.Msg)
				reply.SetReply(message)
				return reply, nil
			case "short.first.example.":
				reply := new(mDNS.Msg)
				reply.SetReply(message)
				reply.Rcode = mDNS.RcodeNameError
				return reply, nil
			default:
				<-releaseSingle
				reply := new(mDNS.Msg)
				reply.SetReply(message)
				return reply, nil
			}
		},
	}

	singleDone := make(chan error, 1)
	singleQuery := new(mDNS.Msg)
	singleQuery.SetQuestion("app.netbird.cloud.", mDNS.TypeA)
	dnsTransport.ExchangeAsync(t.Context(), singleQuery, func(response *mDNS.Msg, err error) {
		if err == nil && response == nil {
			singleDone <- netbird.ErrNotReady
			return
		}
		singleDone <- err
	})
	<-singleStarted

	// Mark unreferenced while single query is in flight: suspend must be deferred.
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(0), suspends.Load(), "in-flight single DNS exchange must defer suspension")

	close(releaseSingle)
	require.NoError(t, <-singleDone)
	require.Eventually(t, func() bool {
		return suspends.Load() == 1 && suspended.Load()
	}, time.Second, 5*time.Millisecond)

	// 2. Multi-candidate search-domain query keeps lease through ALL candidates
	// until the final ExchangeSequential callback fires.
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return !suspended.Load() }, time.Second, 5*time.Millisecond)

	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	var attempted []string
	var attemptMu sync.Mutex
	dnsTransport.testExchangeDNS = func(_ context.Context, message *mDNS.Msg, _ bool) (*mDNS.Msg, error) {
		name := message.Question[0].Name
		attemptMu.Lock()
		attempted = append(attempted, name)
		attemptMu.Unlock()
		reply := new(mDNS.Msg)
		reply.SetReply(message)
		if name == "short.first.example." {
			reply.Rcode = mDNS.RcodeNameError
			return reply, nil
		}
		if name == "short.second.example." {
			close(secondStarted)
			<-releaseSecond
		}
		return reply, nil
	}

	searchDone := make(chan *mDNS.Msg, 1)
	searchErr := make(chan error, 1)
	searchQuery := new(mDNS.Msg)
	searchQuery.SetQuestion("short.", mDNS.TypeA)
	dnsTransport.ExchangeAsync(t.Context(), searchQuery, func(response *mDNS.Msg, err error) {
		searchErr <- err
		searchDone <- response
	})

	select {
	case <-secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second search-domain candidate")
	}

	// Mark unreferenced while second candidate is still in flight: must NOT suspend yet.
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load(), "in-flight search-domain DNS exchange must defer suspension until final callback")

	close(releaseSecond)
	require.NoError(t, <-searchErr)
	resp := <-searchDone
	require.NotNil(t, resp)
	require.Equal(t, "short.", resp.Question[0].Name)
	require.Eventually(t, func() bool {
		return suspends.Load() == 2 && suspended.Load()
	}, time.Second, 5*time.Millisecond)

	attemptMu.Lock()
	require.GreaterOrEqual(t, len(attempted), 2)
	attemptMu.Unlock()
}
