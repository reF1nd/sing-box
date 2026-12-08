package wireguard

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/stretchr/testify/require"
)

func TestWireGuardEndpointOnDemandControllerSemantics(t *testing.T) {
	var suspends, resumes, packetWakes atomic.Int32
	ep := &Endpoint{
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

	// Raw system packet uses ResumePacket (WakeForPacket), never SetIdle(false), holds off suspend during grace,
	// then suspends on expiry.
	ep.onDemandCtrl.TouchPacket(true)
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return packetWakes.Load() == 1 }, time.Second, 5*time.Millisecond)
	require.Equal(t, int32(0), resumes.Load(), "packet wake must not call SetIdle(false)")
	require.Equal(t, int32(2), suspends.Load())
	require.Eventually(t, func() bool { return suspends.Load() == 3 }, time.Second, 10*time.Millisecond)

	// Becoming referenced calls Resume (SetIdle(false)).
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return resumes.Load() == 1 }, time.Second, 5*time.Millisecond)
}
