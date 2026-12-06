package wireguard

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"

	"github.com/stretchr/testify/require"
)

func TestEndpointWakeRestoresBind(t *testing.T) {
	for _, deviceWakeFirst := range []bool{false, true} {
		name := "network-wake-first"
		if deviceWakeFirst {
			name = "device-wake-first"
		}
		t.Run(name, func(t *testing.T) {
			endpoint, pauseManager, bind := newTestEndpoint(t)
			pauseManager.DevicePause()
			waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
			networkWake := func() { waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake) }
			firstWake, lastWake := networkWake, pauseManager.DeviceWake
			if deviceWakeFirst {
				firstWake, lastWake = lastWake, firstWake
			}
			if err := endpoint.BindUpdate(); err != nil {
				t.Fatal(err)
			}
			if got := bind.opens.Load(); got != 1 {
				t.Fatalf("bind reopened while still paused: opens=%d", got)
			}
			firstWake()
			wantOpens := int32(2)
			if deviceWakeFirst {
				wantOpens = 1
			}
			if got := bind.opens.Load(); got != wantOpens {
				t.Fatalf("unexpected bind state after first wake: opens=%d, want %d", got, wantOpens)
			}
			lastWake()
			if got := bind.opens.Load(); got != 2 {
				t.Fatalf("bind did not reopen on network wake: opens=%d", got)
			}
		})
	}
}

func TestEndpointDeviceSleepAllowsTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		endpoint, pauseManager, bind := newTestEndpoint(t)
		closes := bind.closes.Load()
		pauseManager.DevicePause()
		if got := bind.closes.Load(); got != closes {
			t.Fatalf("device sleep closed the bind: closes=%d, want %d", got, closes)
		}
		started := time.Now()
		if err := endpoint.ensureDeviceStarted(t.Context()); err != nil {
			t.Fatalf("device sleep blocked connection startup: %v", err)
		}
		packet := make([]byte, 20)
		packet[0] = 0x45
		if err := endpoint.WritePackets([][]byte{packet}); err != nil {
			t.Fatalf("device sleep blocked packet write: %v", err)
		}
		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatalf("traffic waited for device wake: %v", elapsed)
		}
		if got := bind.opens.Load(); got != 1 {
			t.Fatalf("device sleep restarted the bind: opens=%d", got)
		}
		if err := endpoint.BindUpdate(); err != nil {
			t.Fatal(err)
		}
		if got := bind.opens.Load(); got != 2 {
			t.Fatalf("device sleep blocked bind update: opens=%d", got)
		}
		pauseManager.DeviceWake()
		if got := bind.opens.Load(); got != 2 {
			t.Fatalf("device wake restarted the bind: opens=%d", got)
		}
	})
}

func TestEndpointTrafficRetriesFailedNetworkWake(t *testing.T) {
	endpoint, pauseManager, bind := newTestEndpoint(t)
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
	bind.failNext.Store(true)
	waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
	if got := bind.opens.Load(); got != 2 {
		t.Fatalf("network wake did not attempt to reopen bind: opens=%d", got)
	}
	if err := endpoint.WritePackets(nil); err != nil {
		t.Fatal(err)
	}
	if got := bind.opens.Load(); got != 3 {
		t.Fatalf("traffic did not retry failed network wake: opens=%d", got)
	}
}

func TestEndpointBindUpdateWithoutDevice(t *testing.T) {
	endpoint := &Endpoint{}
	if err := endpoint.BindUpdate(); err != nil {
		t.Fatalf("bind update before start: %v", err)
	}
	endpoint, _, _ = newTestEndpoint(t)
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.BindUpdate(); err != nil {
		t.Fatalf("bind update after close: %v", err)
	}
}

func TestEndpointWritePacketsDoesNotWaitForWake(t *testing.T) {
	for _, testCase := range []struct {
		name  string
		pause func(pause.Manager)
	}{
		{"network", func(manager pause.Manager) { manager.NetworkPause() }},
		{"both", func(manager pause.Manager) {
			manager.DevicePause()
			manager.NetworkPause()
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				endpoint, pauseManager, _ := newTestEndpoint(t)
				testCase.pause(pauseManager)
				packet := make([]byte, 20)
				packet[0] = 0x45
				started := time.Now()
				err := endpoint.WritePackets([][]byte{packet})
				if !errors.Is(err, errNetworkPaused) {
					t.Fatalf("expected paused error, got %v", err)
				}
				if elapsed := time.Since(started); elapsed != 0 {
					t.Fatalf("port write waited for network wake: %v", elapsed)
				}
			})
		})
	}
}

func TestEndpointWritePacketsAfterClose(t *testing.T) {
	endpoint, pauseManager, _ := newTestEndpoint(t)
	pauseManager.NetworkPause()
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.WritePackets(nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed error, got %v", err)
	}
}

func TestEndpointConcurrentPauseAndPacketWrites(t *testing.T) {
	endpoint, pauseManager, _ := newTestEndpoint(t)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			pauseManager.DevicePause()
			pauseManager.NetworkPause()
			pauseManager.NetworkWake()
			pauseManager.DeviceWake()
		}
	})
	wg.Go(func() {
		for range 100 {
			if err := endpoint.WritePackets(nil); err != nil && !errors.Is(err, errNetworkPaused) {
				t.Errorf("write during pause transition: %v", err)
			}
		}
	})
	wg.Wait()
}

// Network pause callbacks update the device asynchronously.
func waitNetworkPauseUpdate(t *testing.T, endpoint *Endpoint, update func()) {
	t.Helper()
	endpoint.pauseAccess.Lock()
	updated := endpoint.pauseUpdated
	endpoint.pauseAccess.Unlock()
	update()
	select {
	case <-updated:
	case <-time.After(5 * time.Second):
		t.Fatal("network pause update did not finish")
	}
}

func newTestEndpoint(t *testing.T) (*Endpoint, pause.Manager, *testEndpointBind) {
	t.Helper()
	ctx := pause.WithDefaultManager(t.Context())
	pauseManager := service.FromContext[pause.Manager](ctx)
	bind := &testEndpointBind{}
	tunDevice := &testEndpointDevice{
		done:   make(chan struct{}),
		events: make(chan wgTun.Event),
	}
	wgDevice := device.NewDevice(ctx, tunDevice, bind, &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   t.Logf,
	}, 1)
	endpoint := &Endpoint{
		options:      EndpointOptions{Context: ctx, Logger: logger.NOP()},
		pause:        pauseManager,
		pauseUpdated: make(chan struct{}),
		done:         make(chan struct{}),
		returnDevice: &returnDeviceWrapper{},
	}
	endpoint.device.Store(wgDevice)
	endpoint.pauseCallback = pauseManager.RegisterCallback(endpoint.onPauseUpdated)
	t.Cleanup(func() { _ = endpoint.Close() })
	if err := wgDevice.Up(); err != nil {
		t.Fatal(err)
	}
	return endpoint, pauseManager, bind
}

type testEndpointDevice struct {
	wgTun.Device
	done   chan struct{}
	events chan wgTun.Event
	once   sync.Once
}

func (d *testEndpointDevice) MTU() (int, error) { return 1408, nil }

func (d *testEndpointDevice) BatchSize() int { return 1 }

func (d *testEndpointDevice) Events() <-chan wgTun.Event { return d.events }

func (d *testEndpointDevice) Read([][]byte, []int, int) (int, error) {
	<-d.done
	return 0, net.ErrClosed
}

func (d *testEndpointDevice) Close() error {
	d.once.Do(func() {
		close(d.done)
		close(d.events)
	})
	return nil
}

type testEndpointBind struct {
	conn.Bind
	opens    atomic.Int32
	closes   atomic.Int32
	failNext atomic.Bool
}

func (b *testEndpointBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.opens.Add(1)
	if b.failNext.Swap(false) {
		return nil, 0, errors.New("temporary bind failure")
	}
	return nil, 12345, nil
}

func (b *testEndpointBind) Close() error {
	b.closes.Add(1)
	return nil
}

func (b *testEndpointBind) BatchSize() int { return 1 }

var errRecoveryDeviceReached = errors.New("recovery device reached")

type recoveryTestDevice struct {
	Device
}

func (*recoveryTestDevice) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errRecoveryDeviceReached
}

func (*recoveryTestDevice) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errRecoveryDeviceReached
}

func triggerEndpointTraffic(t *testing.T, endpoint *Endpoint, path string) error {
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
	if errors.Is(err, errRecoveryDeviceReached) {
		return nil
	}
	return err
}

func TestEndpointBindUpdateFailureRecoversOnTraffic(t *testing.T) {
	for _, path := range []string{"tcp", "udp", "l3"} {
		t.Run(path, func(t *testing.T) {
			endpoint, _, bind := newTestEndpoint(t)
			endpoint.tunDevice = &recoveryTestDevice{}
			bind.failNext.Store(true)
			require.Error(t, endpoint.BindUpdate())
			require.EqualValues(t, 2, bind.opens.Load())
			require.True(t, endpoint.NeedsWake())

			require.NoError(t, triggerEndpointTraffic(t, endpoint, path))
			require.EqualValues(t, 3, bind.opens.Load())
			require.False(t, endpoint.NeedsWake())
		})
	}
}

func TestEndpointBindUpdateFailureRecoversOnNextBindUpdate(t *testing.T) {
	endpoint, _, bind := newTestEndpoint(t)
	bind.failNext.Store(true)
	require.Error(t, endpoint.BindUpdate())
	require.EqualValues(t, 2, bind.opens.Load())
	require.True(t, endpoint.NeedsWake())

	require.NoError(t, endpoint.BindUpdate())
	require.EqualValues(t, 3, bind.opens.Load())
	require.False(t, endpoint.NeedsWake())

	require.NoError(t, endpoint.BindUpdate())
	require.EqualValues(t, 4, bind.opens.Load())
}

func TestEndpointStalePauseEventIgnored(t *testing.T) {
	endpoint, _, bind := newTestEndpoint(t)
	closesBefore := bind.closes.Load()
	// Network is active (not paused), so a stale paused=true event must be ignored.
	endpoint.updateNetworkPause(true)
	require.Equal(t, closesBefore, bind.closes.Load())
	require.EqualValues(t, 1, bind.opens.Load())
}

type fakeSystemTUN struct {
	tun.Tun
	payload []byte
}

func (f *fakeSystemTUN) Read(p []byte) (int, error) {
	return copy(p, f.payload), nil
}
func (*fakeSystemTUN) Write(p []byte) (int, error) { return len(p), nil }
func (*fakeSystemTUN) Close() error                { return nil }

type fakeBatchSystemTUN struct {
	tun.LinuxTUN
	payload []byte
}

func (f *fakeBatchSystemTUN) BatchRead(buffers [][]byte, offset int, readN []int) (int, error) {
	n := copy(buffers[0][offset:], f.payload)
	readN[0] = n
	return 1, nil
}
func (*fakeBatchSystemTUN) BatchSize() int { return 4 }

func TestSystemDeviceReadRecoversAfterBindUpdateFailure(t *testing.T) {
	newBufs := func() ([][]byte, []int) {
		return [][]byte{make([]byte, 2048)}, make([]int, 1)
	}
	readOffset := tun.PacketOffset + 16

	t.Run("single_read_async_wake", func(t *testing.T) {
		endpoint, pauseManager, bind := newTestEndpoint(t)
		sysDev := &systemDevice{
			options: DeviceOptions{
				MTU: 1500,
				OnSystemPacket: func() {
					if endpoint.NeedsWake() {
						endpoint.WakeForPacketAsync()
					}
				},
			},
			device: &fakeSystemTUN{payload: make([]byte, tun.PacketOffset+24)},
		}

		bind.failNext.Store(true)
		require.Error(t, endpoint.BindUpdate())
		require.True(t, endpoint.NeedsWake())
		opensAfterFail := bind.opens.Load()

		// During network pause, system TUN reads must not wake or open the bind.
		waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
		bufs, sizes := newBufs()
		n, err := sysDev.Read(bufs, sizes, readOffset)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		time.Sleep(20 * time.Millisecond)
		require.EqualValues(t, opensAfterFail, bind.opens.Load())

		// Re-inject BindUpdate failure after network wake.
		waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
		bind.failNext.Store(true)
		require.Error(t, endpoint.BindUpdate())
		require.True(t, endpoint.NeedsWake())

		// First system TUN read triggers failed Up() retry -> NeedsWake remains true.
		bind.failNext.Store(true)
		n, err = sysDev.Read(bufs, sizes, readOffset)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Eventually(t, func() bool {
			return !endpoint.wakeInFlight.Load()
		}, time.Second, 5*time.Millisecond)
		require.True(t, endpoint.NeedsWake())

		// Next system TUN read recovers cleanly.
		n, err = sysDev.Read(bufs, sizes, readOffset)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Eventually(t, func() bool {
			return !endpoint.NeedsWake()
		}, time.Second, 5*time.Millisecond)
	})

	t.Run("batch_read_async_wake", func(t *testing.T) {
		endpoint, _, bind := newTestEndpoint(t)
		sysDev := &systemDevice{
			options: DeviceOptions{
				MTU: 1500,
				OnSystemPacket: func() {
					if endpoint.NeedsWake() {
						endpoint.WakeForPacketAsync()
					}
				},
			},
			batchDevice: &fakeBatchSystemTUN{payload: make([]byte, 24)},
		}
		bind.failNext.Store(true)
		require.Error(t, endpoint.BindUpdate())
		require.True(t, endpoint.NeedsWake())

		bufs, sizes := newBufs()
		n, err := sysDev.Read(bufs, sizes, readOffset)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Eventually(t, func() bool {
			return !endpoint.NeedsWake()
		}, time.Second, 5*time.Millisecond)
	})

	t.Run("failed_network_wake_recovers_via_system_tun", func(t *testing.T) {
		endpoint, pauseManager, bind := newTestEndpoint(t)
		sysDev := &systemDevice{
			options: DeviceOptions{
				MTU: 1500,
				OnSystemPacket: func() {
					if endpoint.NeedsWake() {
						endpoint.WakeForPacketAsync()
					}
				},
			},
			device: &fakeSystemTUN{payload: make([]byte, tun.PacketOffset+24)},
		}

		waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkPause)
		require.False(t, endpoint.NeedsWake())

		bind.failNext.Store(true)
		waitNetworkPauseUpdate(t, endpoint, pauseManager.NetworkWake)
		require.True(t, endpoint.NeedsWake())

		bufs, sizes := newBufs()
		n, err := sysDev.Read(bufs, sizes, readOffset)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Eventually(t, func() bool {
			return !endpoint.NeedsWake()
		}, time.Second, 5*time.Millisecond)
	})
}

func TestEndpointStartStage(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		system        bool
		peer          M.Socksaddr
		wantPostStart bool
	}{
		{
			name:          "non_system_ip_peer",
			system:        false,
			peer:          M.ParseSocksaddrHostPort("198.51.100.1", 51820),
			wantPostStart: true,
		},
		{
			name:          "non_system_domain_peer",
			system:        false,
			peer:          M.ParseSocksaddrHostPort("peer.example.com", 51820),
			wantPostStart: true,
		},
		{
			name:          "system_ip_peer",
			system:        true,
			peer:          M.ParseSocksaddrHostPort("198.51.100.1", 51820),
			wantPostStart: false,
		},
		{
			name:          "system_domain_peer",
			system:        true,
			peer:          M.ParseSocksaddrHostPort("peer.example.com", 51820),
			wantPostStart: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			done := make(chan struct{})
			close(done)
			endpoint := &Endpoint{
				options: EndpointOptions{System: tc.system},
				peers:   []peerConfig{{destination: tc.peer}},
				done:    done,
			}
			if tc.wantPostStart {
				require.NoError(t, endpoint.Start(false))
				require.ErrorIs(t, endpoint.Start(true), net.ErrClosed)
			} else {
				require.ErrorIs(t, endpoint.Start(false), net.ErrClosed)
				require.NoError(t, endpoint.Start(true))
			}
		})
	}
}
