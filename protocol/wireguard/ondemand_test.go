package wireguard

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/device"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

func TestWireGuardEndpointOnDemandControllerSemantics(t *testing.T) {
	var suspends, resumes, packetWakes atomic.Int32
	ep := &Endpoint{
		Adapter:  endpoint.NewAdapter("wireguard", "wg", []string{"tcp", "udp", "icmp"}, nil),
		onDemand: true,
	}
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    50 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend: func() bool {
			suspends.Add(1)
			return true
		},
		Resume: func() {
			resumes.Add(1)
		},
		ResumePacket: func() {
			packetWakes.Add(1)
		},
	})
	defer ep.onDemandCtrl.Close()

	// Initial unreferenced suspend.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

	// AcquireOnDemandActivity holds off repeated SetKeepIdleConnections(false) without calling SetIdle(false).
	release, err := ep.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	for range 4 {
		ep.SetKeepIdleConnections(false)
	}
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(1), suspends.Load())
	require.Equal(t, int32(0), resumes.Load(), "traffic acquire must not call SetIdle(false)")

	// Releasing final activity triggers suspend.
	release()
	require.Eventually(t, func() bool { return suspends.Load() == 2 }, time.Second, 5*time.Millisecond)

	// Derived peer outbound delegates OnDemandActivityHolder to base endpoint controller.
	ctx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
	derived := device.NewPeerOutbound(ctx, ep, "wg[peer=second]", adapter.DNSQueryOptions{}, func(context.Context) (N.Dialer, error) {
		return nil, nil
	})
	holder, ok := derived.(adapter.OnDemandActivityHolder)
	require.True(t, ok, "derived peer outbound must implement OnDemandActivityHolder")
	peerRelease, err := holder.AcquireOnDemandActivity(t.Context())
	require.NoError(t, err)
	ep.SetKeepIdleConnections(false)
	time.Sleep(30 * time.Millisecond)
	require.Equal(t, int32(2), suspends.Load(), "derived peer lease must defer base endpoint suspension")
	peerRelease()
	require.Eventually(t, func() bool { return suspends.Load() == 3 }, time.Second, 5*time.Millisecond)

	// Raw system packet uses ResumePacket (WakeForPacket), never SetIdle(false), holds off suspend during grace,
	// then suspends on expiry.
	ep.wakeNeeded.Store(true)
	ep.onOutboundPacket()
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return packetWakes.Load() == 1 }, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "packet wake must not call SetIdle(false)")
	require.Equal(t, int32(3), suspends.Load())
	require.Eventually(t, func() bool { return suspends.Load() == 4 }, time.Second, 10*time.Millisecond)

	// Becoming referenced calls Resume (SetIdle(false)).
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
