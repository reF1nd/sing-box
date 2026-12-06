package wireguard

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"

	"github.com/stretchr/testify/require"
)

type testSecretLeakDevice struct {
	Device
	inner *testEndpointDevice
}

func (d *testSecretLeakDevice) Start() error { return nil }

func (d *testSecretLeakDevice) SetDevice(*device.Device) {}

func (d *testSecretLeakDevice) MTU() (int, error) { return d.inner.MTU() }

func (d *testSecretLeakDevice) BatchSize() int { return d.inner.BatchSize() }

func (d *testSecretLeakDevice) Events() <-chan wgTun.Event { return d.inner.Events() }

func (d *testSecretLeakDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.inner.Read(bufs, sizes, offset)
}

func (d *testSecretLeakDevice) Close() error { return d.inner.Close() }

func TestEndpointStartIpcSetFailureDoesNotLeakSecrets(t *testing.T) {
	privateBytes := make([]byte, 32)
	publicBytes := make([]byte, 32)
	pskBytes := make([]byte, 32)
	for i := range 32 {
		privateBytes[i] = byte(0x11 + i)
		publicBytes[i] = byte(0x41 + i)
		pskBytes[i] = byte(0x71 + i)
	}
	privateB64 := base64.StdEncoding.EncodeToString(privateBytes)
	publicB64 := base64.StdEncoding.EncodeToString(publicBytes)
	pskB64 := base64.StdEncoding.EncodeToString(pskBytes)
	privateHex := hex.EncodeToString(privateBytes)
	publicHex := hex.EncodeToString(publicBytes)
	pskHex := hex.EncodeToString(pskBytes)

	wgDev := &testEndpointDevice{
		done:   make(chan struct{}),
		events: make(chan wgTun.Event),
	}
	tunDev := &testSecretLeakDevice{inner: wgDev}
	endpoint := &Endpoint{
		options: EndpointOptions{
			Context: t.Context(),
			Logger:  logger.NOP(),
			Dialer:  N.SystemDialer,
			Workers: 1,
		},
		ipcConf: "private_key=" + privateHex + "\ninvalid_ipc_directive=1\n",
		peers: []peerConfig{
			{
				endpoint:        netip.MustParseAddrPort("198.51.100.1:51820"),
				publicKeyHex:    publicHex,
				preSharedKeyHex: pskHex,
				allowedIPs:      []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			},
		},
		tunDevice:    tunDev,
		returnDevice: &returnDeviceWrapper{Device: tunDev},
		resolveCtx:   t.Context(),
		pauseUpdated: make(chan struct{}),
		done:         make(chan struct{}),
	}
	defer endpoint.Close()

	err := endpoint.StartDevice()
	require.Error(t, err)
	errText := err.Error()
	require.NotContains(t, errText, privateHex)
	require.NotContains(t, errText, privateB64)
	require.NotContains(t, errText, pskHex)
	require.NotContains(t, errText, pskB64)
	require.NotContains(t, errText, publicHex)
	require.NotContains(t, errText, publicB64)
	require.NotContains(t, errText, "private_key=")
	require.NotContains(t, errText, "preshared_key=")
}

type trackingInterfaceFinder struct {
	control.InterfaceFinder
	activeCallbacks atomic.Int32
}

func (f *trackingInterfaceFinder) Interfaces() []control.Interface {
	return nil
}

func (f *trackingInterfaceFinder) RegisterInterfaceUpdateCallback(callback control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	f.activeCallbacks.Add(1)
	return f.InterfaceFinder.RegisterInterfaceUpdateCallback(callback)
}

func (f *trackingInterfaceFinder) UnregisterInterfaceUpdateCallback(element *list.Element[control.InterfaceUpdateCallback]) {
	f.activeCallbacks.Add(-1)
	f.InterfaceFinder.UnregisterInterfaceUpdateCallback(element)
}

type noopInterfaceMonitor struct {
	tun.DefaultInterfaceMonitor
}

func (m *noopInterfaceMonitor) DefaultInterface() *control.Interface {
	return nil
}

type blockingOpenEgressBind struct {
	*testEndpointBind
	pool       *tun.UDPEgressPool
	openEnter  chan struct{}
	openResume chan struct{}
	once       atomic.Bool
}

func (b *blockingOpenEgressBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.once.CompareAndSwap(false, true) {
		close(b.openEnter)
		<-b.openResume
	}
	b.pool.SetEgressPort(51820)
	return b.testEndpointBind.Open(port)
}

func (b *blockingOpenEgressBind) Close() error {
	b.pool.SetEgressPort(0)
	return b.testEndpointBind.Close()
}

func TestEndpointCloseDrainsEgressPoolCallbacksDuringConcurrentUp(t *testing.T) {
	finder := &trackingInterfaceFinder{InterfaceFinder: control.NewDefaultInterfaceFinder()}
	pool := tun.NewUDPEgressPool(tun.UDPEgressPoolOptions{
		Logger:           logger.NOP(),
		Network:          "udp",
		InterfaceFinder:  finder,
		InterfaceMonitor: &noopInterfaceMonitor{},
		IsExempt:         func() bool { return false },
	})

	ctx := pause.WithDefaultManager(t.Context())
	pauseManager := service.FromContext[pause.Manager](ctx)
	bind := &blockingOpenEgressBind{
		testEndpointBind: &testEndpointBind{},
		pool:             pool,
		openEnter:        make(chan struct{}),
		openResume:       make(chan struct{}),
	}
	tunDev := &testEndpointDevice{
		done:   make(chan struct{}),
		events: make(chan wgTun.Event),
	}
	wgDevice := device.NewDevice(ctx, tunDev, bind, &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(string, ...any) {},
	}, 1)

	endpoint := &Endpoint{
		options:      EndpointOptions{Context: ctx, Logger: logger.NOP()},
		done:         make(chan struct{}),
		pauseUpdated: make(chan struct{}),
		pause:        pauseManager,
		egressPool:   pool,
		returnDevice: &returnDeviceWrapper{},
	}
	endpoint.device.Store(wgDevice)
	endpoint.pauseCallback = pauseManager.RegisterCallback(endpoint.onPauseUpdated)

	// Start paused so wake triggers updateNetworkPause(false) -> wgDevice.Up() -> blockingOpenEgressBind.Open().
	pauseManager.NetworkPause()
	require.NoError(t, wgDevice.Down())

	// Trigger network wake; recovery goroutine holds stateAccess and blocks inside Open().
	pauseManager.NetworkWake()
	select {
	case <-bind.openEnter:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for recovery Up() to enter bind.Open")
	}

	// Concurrently invoke Close() while recovery Up() is mid-Open().
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- endpoint.Close()
	}()
	// Wait until Close() has closed e.done and is waiting on stateAccess.
	select {
	case <-endpoint.done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Close() to signal done")
	}

	// Let bind.Open() finish registering the InterfaceFinder callback via SetEgressPort(51820).
	close(bind.openResume)

	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Close() to finish")
	}
	require.Zero(t, finder.activeCallbacks.Load(), "egress pool must not leak InterfaceFinder callbacks after concurrent Up/Close")
}
