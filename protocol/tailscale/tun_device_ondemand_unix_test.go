//go:build with_tailscale && !windows

package tailscale

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	singTun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	wgTun "github.com/sagernet/wireguard-go/tun"
	"github.com/stretchr/testify/require"
)

type fakeTailscaleSystemTUN struct {
	singTun.Tun
	payload []byte
}

func (f *fakeTailscaleSystemTUN) Read(p []byte) (int, error) {
	return copy(p, f.payload), nil
}

func (f *fakeTailscaleSystemTUN) Close() error { return nil }

func TestTailscaleSystemTUNReadWakesSuspendedOnDemandEndpoint(t *testing.T) {
	var suspends, resumes atomic.Int32
	ep := &Endpoint{
		onDemand: true,
	}
	ep.suspended.Store(true)
	ep.onDemandCtrl = endpoint.NewOnDemandController(endpoint.OnDemandOptions{
		Enabled:        true,
		PacketGrace:    60 * time.Millisecond,
		ResumeOnPacket: true,
		Suspend: func() bool {
			suspends.Add(1)
			ep.suspended.Store(true)
			return true
		},
		Resume: func() {
			resumes.Add(1)
			ep.suspended.Store(false)
		},
	})
	defer ep.onDemandCtrl.Close()

	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool { return suspends.Load() == 1 }, time.Second, 5*time.Millisecond)

	dev, err := newTunDeviceAdapter(&fakeTailscaleSystemTUN{payload: make([]byte, singTun.PacketOffset+20)}, 1500, logger.NOP(), func() {
		if ep.onDemand {
			ep.onDemandCtrl.TouchPacket(ep.suspended.Load())
		}
	})
	require.NoError(t, err)
	defer dev.Close()

	slab := make([]byte, 2048)
	var pkts [1]wgTun.ReadPacket
	n, err := dev.Read(slab, pkts[:])
	require.NoError(t, err)
	require.Equal(t, 1, n)

	// System TUN outbound packet must wake suspended Tailscale endpoint and then re-suspend after grace.
	require.Eventually(t, func() bool { return resumes.Load() == 1 && !ep.suspended.Load() }, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return suspends.Load() == 2 && ep.suspended.Load() }, time.Second, 10*time.Millisecond)
}
