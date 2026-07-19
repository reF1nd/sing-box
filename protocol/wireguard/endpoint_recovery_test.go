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
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/curve25519"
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

type failingOpenUDPListener struct {
	fail      atomic.Bool
	block     atomic.Bool
	entered   chan struct{}
	release   chan struct{}
	releaseMu sync.Once
	openCalls atomic.Int32
}

func newFailingOpenUDPListener() *failingOpenUDPListener {
	return &failingOpenUDPListener{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
}

func (l *failingOpenUDPListener) unblock() {
	l.releaseMu.Do(func() {
		close(l.release)
	})
}

func (l *failingOpenUDPListener) OpenUDP(ctx context.Context, network string, open func(bindAddress netip.Addr, control control.Func) error) (*control.Interface, error) {
	l.openCalls.Add(1)
	if l.block.Load() {
		select {
		case l.entered <- struct{}{}:
		default:
		}
		select {
		case <-l.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if l.fail.Load() {
		return nil, errors.New("injected OpenUDP error")
	}
	if err := open(netip.Addr{}, nil); err != nil {
		return nil, err
	}
	return nil, nil
}

func (l *failingOpenUDPListener) WatchUDPEgress(string, logger.Logger, func(int, netip.Prefix, control.Func) (func(), error)) func() {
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
		Logger:      ep.logger,
		UDPListener: listener,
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
	listener := newFailingOpenUDPListener()
	ep, _ := newTestWireGuardEndpoint(t, listener)
	require.True(t, ep.link.Running())

	// Runtime network change fails to rebind: Link enters pending state.
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())
	require.True(t, ep.link.Pending())

	// Subsequent traffic while still failing returns error and keeps pending state.
	require.Error(t, ep.ensureLinkStarted(t.Context()))
	require.False(t, ep.link.Running())
	require.True(t, ep.link.Pending())

	// Once binding can succeed again, traffic recovers cleanly.
	listener.fail.Store(false)
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	require.True(t, ep.link.Running())
	require.False(t, ep.link.Pending())

	// Raw TUN writePacketBuffers triggers non-blocking async recovery.
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())
	require.True(t, ep.link.Pending())
	listener.fail.Store(false)
	require.NoError(t, ep.writePacketBuffers(nil))
	require.Eventually(t, func() bool {
		return ep.link.Running() && !ep.link.Pending()
	}, 2*time.Second, 10*time.Millisecond)
}

func TestWireGuardPacketWriteDoesNotBlockOnPendingBind(t *testing.T) {
	listener := newFailingOpenUDPListener()
	ep, _ := newTestWireGuardEndpoint(t, listener)
	t.Cleanup(listener.unblock)

	// Start a blocking Rebind so Link transitions to pending while holding its mutex.
	listener.block.Store(true)
	rebindDone := make(chan struct{})
	go func() {
		ep.updateBind(t.Context())
		close(rebindDone)
	}()
	select {
	case <-listener.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Rebind did not enter OpenUDP")
	}
	require.True(t, ep.link.Pending())

	// Raw packet write must enqueue and return immediately without waiting for OpenUDP.
	pkt := buf.NewSize(ep.wgDevice.FrontHeadroom() + 20 + ep.wgDevice.RearHeadroom())
	pkt.Advance(ep.wgDevice.FrontHeadroom())
	pkt.Write(make([]byte, 20))

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- ep.writePacketBuffers([]*buf.Buffer{pkt})
	}()
	select {
	case err := <-writeDone:
		require.NoError(t, err)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("writePacketBuffers blocked on in-flight Link bind")
	}

	listener.unblock()
	select {
	case <-rebindDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Rebind did not finish after unblock")
	}
	require.Eventually(t, func() bool {
		return ep.link.Running() && !ep.pendingWakeActive.Load()
	}, 2*time.Second, 10*time.Millisecond)
}

func buildTestIPv4UDPWireGuardPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	pkt := make([]byte, totalLen)
	ipHdr := header.IPv4(pkt)
	ipHdr.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	udpHdr := header.UDP(ipHdr.Payload())
	udpHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(udpHdr.Payload(), payload)
	udpHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return pkt
}

func TestWireGuardDualPeerSinglePacketRecoveryAfterInternalRebindFailure(t *testing.T) {
	var privA, privB [32]byte
	_, err := rand.Read(privA[:])
	require.NoError(t, err)
	_, err = rand.Read(privB[:])
	require.NoError(t, err)
	pubABytes, err := curve25519.X25519(privA[:], curve25519.Basepoint)
	require.NoError(t, err)
	pubBBytes, err := curve25519.X25519(privB[:], curve25519.Basepoint)
	require.NoError(t, err)
	var pubA, pubB [32]byte
	copy(pubA[:], pubABytes)
	copy(pubB[:], pubBBytes)

	// Start peer B (receiver) on a real loopback UDP port.
	receivedCh := make(chan []byte, 4)
	devB, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     logger.NOP(),
		PrivateKey: privB,
		MTU:        1420,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			for _, p := range packets {
				receivedCh <- append([]byte(nil), p.Bytes()...)
			}
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	listenerB := newFailingOpenUDPListener()
	// Bind a real ephemeral UDP port for peer B by discovering an unused loopback port.
	probeConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	portB := uint16(probeConn.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, probeConn.Close())

	linkB := udp.NewLink(t.Context(), devB, udp.Options{
		Logger:      logger.NOP(),
		UDPListener: listenerB,
	}, portB)
	t.Cleanup(func() { _ = linkB.Close() })
	require.NoError(t, devB.SetPeers([]wireguard.PeerOptions{{
		PublicKey:  pubA,
		Endpoint:   linkB.Endpoint(M.Socksaddr{}, [3]byte{}),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.1/32")},
	}}, nil))
	require.NoError(t, linkB.Start())

	// Build Endpoint A using a controllable udp.Listener.
	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	epRaw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-a", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.10.0.1/32")},
		PrivateKey: base64.StdEncoding.EncodeToString(privA[:]),
		Peers: []option.WireGuardPeer{{
			Address:   "127.0.0.1",
			Port:      portB,
			PublicKey: base64.StdEncoding.EncodeToString(pubB[:]),
		}},
	})
	require.NoError(t, err)
	epA := epRaw.(*Endpoint)
	devA, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     epA.logger,
		PrivateKey: epA.privateKey,
		MTU:        1420,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	probeConnA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	portA := uint16(probeConnA.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, probeConnA.Close())

	listenerA := newFailingOpenUDPListener()
	epA.wgDevice = devA
	epA.link = udp.NewLink(epA.ctx, devA, udp.Options{
		Logger:      epA.logger,
		UDPListener: listenerA,
	}, portA)
	require.NoError(t, devA.SetPeers([]wireguard.PeerOptions{{
		PublicKey:  pubB,
		Endpoint:   epA.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", portB), [3]byte{}),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.2/32")},
	}}, nil))
	epA.pause = service.FromContext[pause.Manager](ctx)
	epA.pauseCallback = epA.pause.RegisterCallback(epA.onPauseUpdated)
	require.NoError(t, epA.link.Start())
	epA.active = true
	epA.started.Store(true)
	t.Cleanup(func() { _ = epA.close() })

	// Simulate an internal Link rebind failure (Endpoint.suspended stays false, only Link.Pending() is true).
	listenerA.fail.Store(true)
	require.Error(t, epA.link.Rebind())
	require.False(t, epA.suspended.Load())
	require.False(t, epA.link.Running())
	require.True(t, epA.link.Pending())

	// Restore listener and send a SINGLE IPv4 UDP packet through WritePackets.
	listenerA.fail.Store(false)
	wantPayload := []byte("single-packet-recovery-payload")
	rawPkt := buildTestIPv4UDPWireGuardPacket(
		netip.MustParseAddr("10.10.0.1"),
		netip.MustParseAddr("10.10.0.2"),
		45001, 5353, wantPayload,
	)
	require.NoError(t, epA.WritePackets([][]byte{rawPkt}))

	select {
	case got := <-receivedCh:
		require.Equal(t, rawPkt, got)
	case <-time.After(5 * time.Second):
		t.Fatal("single packet was not delivered to peer B after internal rebind failure recovery")
	}
	require.True(t, epA.link.Running())
	require.False(t, epA.link.Pending())
}

func TestWireGuardRecoveryNetworkPauseWaitAndWake(t *testing.T) {
	listener := newFailingOpenUDPListener()
	ep, pauseMgr := newTestWireGuardEndpoint(t, listener)

	// Network pause suspends link.
	pauseMgr.NetworkPause()
	require.Eventually(t, func() bool {
		return !ep.link.Running()
	}, 2*time.Second, 10*time.Millisecond)

	// Caller ctx cancellation while network is paused.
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

	// Preserve active suspended state across NetworkPause -> NetworkWake.
	ep.SetKeepIdleConnections(false)
	require.True(t, ep.suspended.Load())
	require.False(t, ep.link.Running())
	pauseMgr.NetworkPause()
	pauseMgr.NetworkWake()
	time.Sleep(50 * time.Millisecond)
	require.True(t, ep.suspended.Load())
	require.False(t, ep.link.Running())

	// Failed wakeup on traffic keeps suspended=true so a later traffic attempt still retries.
	listener.fail.Store(true)
	require.Error(t, ep.ensureLinkStarted(t.Context()))
	require.True(t, ep.suspended.Load())
	require.False(t, ep.link.Running())

	listener.fail.Store(false)
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	require.False(t, ep.suspended.Load())
	require.True(t, ep.link.Running())

	// Device pause alone must not fail ensureLinkStarted in #30.
	pauseMgr.DevicePause()
	require.NoError(t, ep.ensureLinkStarted(t.Context()))
	pauseMgr.DeviceWake()
}

func TestWireGuardIdempotentCloseAndKeyErrorRedaction(t *testing.T) {
	listener := newFailingOpenUDPListener()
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
