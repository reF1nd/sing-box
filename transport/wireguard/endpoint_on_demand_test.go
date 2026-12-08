package wireguard

import (
	"context"
	"errors"
	"net"
	"testing"

	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	wgTun "github.com/sagernet/wireguard-go/tun"

	"github.com/stretchr/testify/require"
)

var errOnDemandDeviceReached = errors.New("on-demand device reached")

type onDemandTestDevice struct {
	Device
}

func (*onDemandTestDevice) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errOnDemandDeviceReached
}

func (*onDemandTestDevice) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errOnDemandDeviceReached
}

func demandEndpoint(t *testing.T, endpoint *Endpoint, path string) error {
	t.Helper()
	destination := M.ParseSocksaddr("192.0.2.1:443")
	var err error
	switch path {
	case "tcp":
		_, err = endpoint.DialContext(t.Context(), "tcp", destination)
	case "udp":
		_, err = endpoint.ListenPacket(t.Context(), destination)
	case "l3":
		packet := make([]byte, 20)
		packet[0] = 0x45
		err = endpoint.WritePackets([][]byte{packet})
	}
	if errors.Is(err, errOnDemandDeviceReached) {
		return nil
	}
	return err
}

func TestEndpointOnDemandReferenceTransitions(t *testing.T) {
	for _, system := range []bool{false, true} {
		mode := "userspace"
		if system {
			mode = "system"
		}
		for _, path := range []string{"tcp", "udp", "l3"} {
			t.Run(mode+"/"+path, func(t *testing.T) {
				endpoint, pauseManager, bind := newTestEndpoint(t)
				endpoint.options.System = system
				endpoint.tunDevice = &onDemandTestDevice{}
				endpoint.SetIdle(true)
				pauseManager.DevicePause()
				waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
				waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
				pauseManager.DeviceWake()
				require.NoError(t, endpoint.BindUpdate())
				require.True(t, endpoint.suspended.Load())
				require.EqualValues(t, 1, bind.opens.Load(), "network updates must not wake an idle endpoint")

				// Referenced endpoints resume immediately in both system and
				// userspace modes.
				endpoint.SetIdle(false)
				require.False(t, endpoint.suspended.Load())
				require.EqualValues(t, 2, bind.opens.Load())
				require.NoError(t, demandEndpoint(t, endpoint, path))
				require.False(t, endpoint.suspended.Load())
				require.EqualValues(t, 2, bind.opens.Load())

				endpoint.SetIdle(true)
				require.NoError(t, demandEndpoint(t, endpoint, path))
				require.False(t, endpoint.suspended.Load())
				require.EqualValues(t, 3, bind.opens.Load(), "traffic can resume the endpoint after another idle transition")
			})
		}
	}
}

func TestEndpointOnDemandRetriesFailedStart(t *testing.T) {
	for _, path := range []string{"tcp", "udp", "l3"} {
		t.Run(path, func(t *testing.T) {
			endpoint, _, bind := newTestEndpoint(t)
			endpoint.tunDevice = &onDemandTestDevice{}
			endpoint.SetIdle(true)
			bind.failNext.Store(true)
			require.Error(t, demandEndpoint(t, endpoint, path))
			require.EqualValues(t, 2, bind.opens.Load())
			require.NoError(t, demandEndpoint(t, endpoint, path))
			require.EqualValues(t, 3, bind.opens.Load())
		})
	}
}

func TestEndpointCanceledDemandPreservesIdleDuringNetworkPause(t *testing.T) {
	endpoint, pauseManager, bind := newTestEndpoint(t)
	endpoint.tunDevice = &onDemandTestDevice{}
	endpoint.SetIdle(true)
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	destination := M.ParseSocksaddr("192.0.2.1:443")
	_, err := endpoint.DialContext(ctx, "tcp", destination)
	require.ErrorIs(t, err, context.Canceled)
	_, err = endpoint.ListenPacket(ctx, destination)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, demandEndpoint(t, endpoint, "l3"), errNetworkPaused)
	require.True(t, endpoint.suspended.Load())
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
	require.True(t, endpoint.suspended.Load())
	require.EqualValues(t, 1, bind.opens.Load())
	require.NoError(t, demandEndpoint(t, endpoint, "tcp"))
	require.EqualValues(t, 2, bind.opens.Load())
}

type fakeSystemTUN struct {
	tun.Tun
	payload []byte
}

func (f *fakeSystemTUN) Read(p []byte) (int, error) {
	n := copy(p, f.payload)
	return n, nil
}
func (*fakeSystemTUN) Write(p []byte) (int, error) { return len(p), nil }
func (*fakeSystemTUN) Close() error                { return nil }

func TestSystemDeviceReadWakesSuspendedEndpointRespectingNetworkPause(t *testing.T) {
	endpoint, pauseManager, bind := newTestEndpoint(t)
	var touched int
	sysDev := &systemDevice{
		options: DeviceOptions{
			MTU: 1500,
			OnSystemPacket: func() {
				touched++
				if endpoint.Suspended() {
					endpoint.WakeForPacket()
				}
			},
		},
		device: &fakeSystemTUN{payload: make([]byte, 24)},
	}

	endpoint.SetIdle(true)
	require.True(t, endpoint.Suspended())

	// During network pause, system TUN packet must NOT clear suspended or open bind.
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
	slab := make([]byte, 2048)
	var pkts [1]wgTun.ReadPacket
	n, err := sysDev.Read(slab, pkts[:])
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 1, touched)
	require.True(t, endpoint.Suspended(), "network pause must keep WireGuard suspended")
	require.EqualValues(t, 1, bind.opens.Load())

	// Once network resumes, a failed first Up() must keep suspended=true so the
	// next system TUN packet retries and succeeds.
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
	require.True(t, endpoint.Suspended())
	bind.failNext.Store(true)
	n, err = sysDev.Read(slab, pkts[:])
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 2, touched)
	require.True(t, endpoint.Suspended(), "failed Up() must preserve suspended=true for retry")
	require.EqualValues(t, 2, bind.opens.Load())

	// Second packet retries and wakes the device cleanly.
	n, err = sysDev.Read(slab, pkts[:])
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 3, touched)
	require.False(t, endpoint.Suspended(), "subsequent system TUN packet must retry and wake WireGuard")
	require.EqualValues(t, 3, bind.opens.Load())

	// Referenced SetIdle(false) failing Up() also preserves suspended=true so a subsequent packet retries.
	endpoint.SetIdle(true)
	require.True(t, endpoint.Suspended())
	bind.failNext.Store(true)
	endpoint.SetIdle(false)
	require.True(t, endpoint.Suspended(), "failed SetIdle(false) Up() must keep suspended=true")
	require.EqualValues(t, 4, bind.opens.Load())
	n, err = sysDev.Read(slab, pkts[:])
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.False(t, endpoint.Suspended(), "subsequent packet must recover after failed SetIdle(false)")
	require.EqualValues(t, 5, bind.opens.Load())
}
