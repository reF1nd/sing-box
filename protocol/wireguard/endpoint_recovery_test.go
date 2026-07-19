package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type recoveryTestNetworkManager struct {
	adapter.NetworkManager
}

func (recoveryTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func (recoveryTestNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (recoveryTestNetworkManager) AutoDetectInterface() bool {
	return false
}

func (recoveryTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

type failingBindListener struct {
	fail atomic.Bool
}

func (l *failingBindListener) UDPListenerControl() control.Func {
	return func(string, string, syscall.RawConn) error {
		if l.fail.Load() {
			return errors.New("injected bind error")
		}
		return nil
	}
}

func (l *failingBindListener) WatchUDPEgress(string, logger.Logger, func(netip.Prefix, control.Func) (func(), error)) func() {
	return nil
}

func newTestWireGuardEndpoint(t *testing.T, listener udp.Listener) (*Endpoint, pause.Manager) {
	t.Helper()
	var privKey, pubKey [32]byte
	_, err := rand.Read(privKey[:])
	require.NoError(t, err)
	_, err = rand.Read(pubKey[:])
	require.NoError(t, err)

	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	pauseMgr := service.FromContext[pause.Manager](ctx)

	epRaw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-test", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: base64.StdEncoding.EncodeToString(privKey[:]),
		Peers: []option.WireGuardPeer{{
			Address:   "127.0.0.1",
			Port:      51820,
			PublicKey: base64.StdEncoding.EncodeToString(pubKey[:]),
		}},
	})
	require.NoError(t, err)
	ep := epRaw.(*Endpoint)

	wgDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: ep.privateKey,
		MTU:        int(ep.deviceOptions.MTU),
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	ep.wgDevice = wgDev
	ep.link = udp.NewLink(ep.ctx, wgDev, udp.Options{
		Logger:   ep.logger,
		Listener: listener,
	}, 0)
	ep.pause = pauseMgr
	ep.pauseCallback = pauseMgr.RegisterCallback(ep.onPauseUpdated)
	require.NoError(t, ep.link.Start())
	ep.active = true
	ep.started.Store(true)
	t.Cleanup(func() {
		_ = ep.close()
	})
	return ep, pauseMgr
}

func TestWireGuardRecoveryRebindFailureAndTrafficRetry(t *testing.T) {
	listener := &failingBindListener{}
	ep, _ := newTestWireGuardEndpoint(t, listener)
	require.True(t, ep.link.Running())

	// Runtime network change fails to rebind: Link resets running=false.
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())

	// Subsequent traffic while still failing returns error and keeps not-running state.
	require.Error(t, ep.ensureLinkStarted(t.Context()))
	require.False(t, ep.link.Running())

	// Once binding can succeed again, traffic recovers cleanly.
	listener.fail.Store(false)
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	require.True(t, ep.link.Running())

	// Raw TUN writePacketBuffers also triggers non-blocking recovery.
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())
	listener.fail.Store(false)
	require.NoError(t, ep.writePacketBuffers(nil))
	require.True(t, ep.link.Running())
}

func TestWireGuardRecoveryNetworkPauseWaitAndWake(t *testing.T) {
	listener := &failingBindListener{}
	ep, pauseMgr := newTestWireGuardEndpoint(t, listener)

	// Network pause suspends link.
	pauseMgr.NetworkPause()
	require.Eventually(t, func() bool {
		return !ep.link.Running()
	}, 2*time.Second, 10*time.Millisecond)

	// Device sleep alone must NOT block ensureLinkStarted when network is active.
	// First verify caller ctx cancellation while network is paused.
	cancelCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := ep.ensureLinkStarted(cancelCtx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	// Concurrent ensureLinkStarted wakes promptly when NetworkWake fires.
	done := make(chan error, 1)
	go func() {
		done <- ep.ensureLinkStarted(t.Context())
	}()
	time.Sleep(30 * time.Millisecond)
	pauseMgr.NetworkWake()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("ensureLinkStarted did not wake on NetworkWake")
	}
	require.True(t, ep.link.Running())

	// Preserve active idle suspension across NetworkPause -> NetworkWake.
	ep.SetKeepIdleConnections(false)
	require.True(t, ep.idle.Load())
	require.False(t, ep.link.Running())
	pauseMgr.NetworkPause()
	pauseMgr.NetworkWake()
	time.Sleep(50 * time.Millisecond)
	require.True(t, ep.idle.Load())
	require.False(t, ep.link.Running())

	// Failed wakeup on traffic keeps idle=true so a later traffic attempt still retries.
	listener.fail.Store(true)
	require.Error(t, ep.ensureLinkStarted(t.Context()))
	require.True(t, ep.idle.Load())
	require.False(t, ep.link.Running())

	listener.fail.Store(false)
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	require.False(t, ep.idle.Load())
	require.True(t, ep.link.Running())

	// Device pause alone must not fail ensureLinkStarted.
	pauseMgr.DevicePause()
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	pauseMgr.DeviceWake()
}

func TestWireGuardIdempotentCloseAndKeyErrorRedaction(t *testing.T) {
	listener := &failingBindListener{}
	ep, _ := newTestWireGuardEndpoint(t, listener)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			require.NoError(t, ep.close())
		})
	}
	wg.Wait()
	require.ErrorIs(t, ep.ensureLinkStarted(t.Context()), net.ErrClosed)

	// Verify invalid private key error does not leak the raw secret.
	secret := "SUPER_SECRET_KEY_VALUE_NOT_BASE64!"
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), recoveryTestNetworkManager{})
	_, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-bad", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: secret,
	})
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
}
