package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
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
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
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

func buildTestIPv4Packet(proto byte, src, dst [4]byte, payload []byte) []byte {
	totalLen := 20 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	copy(pkt[20:], payload)
	return pkt
}

func TestWireGuardRecoveryFirstPacketDeliveryAfterSuspendAndRebindFailure(t *testing.T) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	var clientPriv, clientPub, serverPriv, serverPub [32]byte
	copy(clientPriv[:], clientKey.Bytes())
	copy(clientPub[:], clientKey.PublicKey().Bytes())
	copy(serverPriv[:], serverKey.Bytes())
	copy(serverPub[:], serverKey.PublicKey().Bytes())

	received := make(chan []byte, 8)
	serverDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     log.NewNOPFactory().Logger(),
		PrivateKey: serverPriv,
		MTU:        1408,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			for _, pkt := range packets {
				cp := append([]byte(nil), pkt.Bytes()...)
				received <- cp
				pkt.Release()
			}
			return nil
		},
	})
	require.NoError(t, err)
	defer serverDev.Close()

	var serverLink *udp.Link[struct{}]
	var serverPort uint16
	for range 5 {
		probe, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		serverPort = uint16(probe.LocalAddr().(*net.UDPAddr).Port)
		require.NoError(t, probe.Close())
		serverLink = udp.NewLink(t.Context(), serverDev, udp.Options{Logger: log.NewNOPFactory().Logger()}, serverPort)
		require.NoError(t, serverDev.SetPeers([]wireguard.PeerOptions{{
			PublicKey:  clientPub,
			Endpoint:   serverLink.Endpoint(M.Socksaddr{}, [3]byte{}),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		}}, nil))
		if startErr := serverLink.Start(); startErr == nil {
			break
		}
		_ = serverLink.Close()
		serverLink = nil
	}
	require.NotNil(t, serverLink)
	defer serverLink.Close()

	listener := newFailingOpenUDPListener()
	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	pauseMgr := service.FromContext[pause.Manager](ctx)

	epRaw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-firstpkt", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: base64.StdEncoding.EncodeToString(clientPriv[:]),
		OnDemand:   true,
		Peers: []option.WireGuardPeer{{
			Address:   "127.0.0.1",
			Port:      serverPort,
			PublicKey: base64.StdEncoding.EncodeToString(serverPub[:]),
		}},
	})
	require.NoError(t, err)
	ep := epRaw.(*Endpoint)

	clientDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: ep.privateKey,
		MTU:        int(ep.deviceOptions.MTU),
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	defer clientDev.Close()
	clientProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	clientPort := uint16(clientProbe.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, clientProbe.Close())

	ep.wgDevice = clientDev
	ep.link = udp.NewLink(ep.ctx, clientDev, udp.Options{
		Logger:      ep.logger,
		UDPListener: listener,
	}, clientPort)
	require.NoError(t, clientDev.SetPeers([]wireguard.PeerOptions{{
		PublicKey:  serverPub,
		Endpoint:   ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", serverPort), [3]byte{}),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}}, nil))
	ep.pause = pauseMgr
	ep.pauseCallback = pauseMgr.RegisterCallback(ep.onPauseUpdated)
	require.NoError(t, ep.link.Start())
	ep.active = true
	ep.started.Store(true)
	t.Cleanup(func() {
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
	})

	// 1. Suspend via on-demand idle policy, then send a single UDP packet via WritePackets.
	// The triggering first packet must be queued until wake completes and delivered to peer.
	ep.SetKeepIdleConnections(false)
	require.Eventually(t, func() bool {
		return !ep.link.Running()
	}, 2*time.Second, 5*time.Millisecond)

	udpPayload := []byte{0x13, 0x88, 0x00, 0x35, 0x00, 0x0d, 0x00, 0x00, 'f', 'i', 'r', 's', 't'}
	udpPkt := buildTestIPv4Packet(17, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, udpPayload)
	require.NoError(t, ep.WritePackets([][]byte{udpPkt}))
	select {
	case got := <-received:
		require.Equal(t, udpPkt, got)
	case <-time.After(3 * time.Second):
		t.Fatal("first UDP packet triggering on-demand wake was dropped")
	}

	// 2. Inject a runtime Rebind failure, restore listener, then send a single ICMP packet via writePacketBuffers.
	ep.SetKeepIdleConnections(true)
	require.Eventually(t, func() bool { return ep.link.Running() }, 2*time.Second, 5*time.Millisecond)
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())
	listener.fail.Store(false)

	icmpPayload := []byte{8, 0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01, 'p', 'i', 'n', 'g'}
	icmpPkt := buildTestIPv4Packet(1, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, icmpPayload)
	pktBuf := clientDev.NewPacket(len(icmpPkt))
	common.Must1(pktBuf.Write(icmpPkt))
	require.NoError(t, ep.writePacketBuffers([]*buf.Buffer{pktBuf}))
	select {
	case got := <-received:
		require.Equal(t, icmpPkt, got)
	case <-time.After(3 * time.Second):
		t.Fatal("first ICMP packet triggering rebind-failure recovery was dropped")
	}

	// 3. NetworkPause -> NetworkWake window: updateNetworkPause(true) sets wakeNeeded=true,
	// so the very first packet sent after NetworkWake before async rebind finishes is queued and delivered.
	pauseMgr.NetworkPause()
	require.Eventually(t, func() bool { return !ep.link.Running() && ep.wakeNeeded.Load() }, 2*time.Second, 5*time.Millisecond)
	pauseMgr.NetworkWake()
	wakePayload := []byte{0x13, 0x89, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00, 'w', 'a', 'k', 'e'}
	wakePkt := buildTestIPv4Packet(17, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, wakePayload)
	require.NoError(t, ep.WritePackets([][]byte{wakePkt}))
	select {
	case got := <-received:
		require.Equal(t, wakePkt, got)
	case <-time.After(3 * time.Second):
		t.Fatal("first UDP packet sent during NetworkWake window was dropped")
	}
}

func TestWireGuardPendingWakeDerivedPeerAndCloseRelease(t *testing.T) {
	newKeyPair := func() ([32]byte, [32]byte) {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		require.NoError(t, err)
		var priv, pub [32]byte
		copy(priv[:], key.Bytes())
		copy(pub[:], key.PublicKey().Bytes())
		return priv, pub
	}
	clientPriv, clientPub := newKeyPair()
	peer1Priv, peer1Pub := newKeyPair()
	peer2Priv, peer2Pub := newKeyPair()

	startPeerServer := func(priv [32]byte) (uint16, chan []byte) {
		ch := make(chan []byte, 4)
		dev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
			Logger:     log.NewNOPFactory().Logger(),
			PrivateKey: priv,
			MTU:        1408,
			WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
				for _, pkt := range packets {
					ch <- append([]byte(nil), pkt.Bytes()...)
					pkt.Release()
				}
				return nil
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = dev.Close() })
		var link *udp.Link[struct{}]
		var port uint16
		for range 5 {
			probe, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, listenErr)
			port = uint16(probe.LocalAddr().(*net.UDPAddr).Port)
			require.NoError(t, probe.Close())
			link = udp.NewLink(t.Context(), dev, udp.Options{Logger: log.NewNOPFactory().Logger()}, port)
			require.NoError(t, dev.SetPeers([]wireguard.PeerOptions{{
				PublicKey:  clientPub,
				Endpoint:   link.Endpoint(M.Socksaddr{}, [3]byte{}),
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
			}}, nil))
			if link.Start() == nil {
				break
			}
			_ = link.Close()
			link = nil
		}
		require.NotNil(t, link)
		t.Cleanup(func() { _ = link.Close() })
		return port, ch
	}

	port1, recv1 := startPeerServer(peer1Priv)
	port2, recv2 := startPeerServer(peer2Priv)

	listener := newFailingOpenUDPListener()
	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	pauseMgr := service.FromContext[pause.Manager](ctx)

	epRaw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-derived-wake", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: base64.StdEncoding.EncodeToString(clientPriv[:]),
		Peers: []option.WireGuardPeer{
			{Tag: "first", Address: "127.0.0.1", Port: port1, PublicKey: base64.StdEncoding.EncodeToString(peer1Pub[:])},
			{Tag: "second", Address: "127.0.0.1", Port: port2, PublicKey: base64.StdEncoding.EncodeToString(peer2Pub[:])},
		},
	})
	require.NoError(t, err)
	ep := epRaw.(*Endpoint)

	clientDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: ep.privateKey,
		MTU:        int(ep.deviceOptions.MTU),
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	defer clientDev.Close()

	clientProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	clientPort := uint16(clientProbe.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, clientProbe.Close())

	ep.wgDevice = clientDev
	ep.link = udp.NewLink(ep.ctx, clientDev, udp.Options{Logger: ep.logger, UDPListener: listener}, clientPort)
	var secondPeer *wireguard.Peer[struct{}]
	require.NoError(t, clientDev.SetPeers([]wireguard.PeerOptions{
		{
			PublicKey:  peer1Pub,
			Endpoint:   ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", port1), [3]byte{}),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		},
		{
			PublicKey: peer2Pub,
			Endpoint:  ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", port2), [3]byte{}),
		},
	}, func(index int, peer *wireguard.Peer[struct{}]) {
		ep.peers[index].peer = peer
		if index == 1 {
			secondPeer = peer
		}
	}))
	require.NotNil(t, secondPeer)
	ep.pause = pauseMgr
	ep.pauseCallback = pauseMgr.RegisterCallback(ep.onPauseUpdated)
	require.NoError(t, ep.link.Start())
	ep.active = true
	ep.started.Store(true)
	t.Cleanup(func() {
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
	})

	// Inject Rebind failure, restore listener, then queue a packet targeting the derived second peer.
	// Flush must deliver specifically to peer2 (NOT peer1).
	listener.fail.Store(true)
	ep.updateBind(t.Context())
	require.False(t, ep.link.Running())
	listener.fail.Store(false)

	derivedPayload := []byte{0x13, 0x8a, 0x00, 0x35, 0x00, 0x0e, 0x00, 0x00, 'p', 'e', 'e', 'r', '2', '!'}
	derivedPkt := buildTestIPv4Packet(17, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, derivedPayload)
	pktBuf := clientDev.NewPacket(len(derivedPkt))
	common.Must1(pktBuf.Write(derivedPkt))
	require.True(t, ep.enqueuePendingWakeBuffersForPeer(secondPeer, []*buf.Buffer{pktBuf}))

	select {
	case got := <-recv2:
		require.Equal(t, derivedPkt, got)
	case got := <-recv1:
		t.Fatalf("derived second-peer packet was misrouted to first peer: %x", got)
	case <-time.After(3 * time.Second):
		t.Fatal("derived second-peer packet triggering rebind recovery was dropped")
	}

	// After close(), enqueuePendingWakeBuffers must immediately drop buffers and never re-accumulate.
	ep.wakeNeeded.Store(true)
	require.NoError(t, ep.close())
	afterCloseBuf := clientDev.NewPacket(len(derivedPkt))
	common.Must1(afterCloseBuf.Write(derivedPkt))
	require.True(t, ep.enqueuePendingWakeBuffersForPeer(secondPeer, []*buf.Buffer{afterCloseBuf}))
	ep.pendingWakeAccess.Lock()
	require.Empty(t, ep.pendingWakeQueue)
	require.False(t, ep.pendingWakeActive.Load())
	ep.pendingWakeAccess.Unlock()
}

type noopTestDevice struct {
	device.Device
}

func (noopTestDevice) Start() error {
	return nil
}

func (noopTestDevice) Close() error {
	return nil
}

func TestWireGuardPendingWakeStartedWhileNetworkPaused(t *testing.T) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	var clientPriv, clientPub, serverPriv, serverPub [32]byte
	copy(clientPriv[:], clientKey.Bytes())
	copy(clientPub[:], clientKey.PublicKey().Bytes())
	copy(serverPriv[:], serverKey.Bytes())
	copy(serverPub[:], serverKey.PublicKey().Bytes())

	received := make(chan []byte, 4)
	serverDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     log.NewNOPFactory().Logger(),
		PrivateKey: serverPriv,
		MTU:        1408,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			for _, pkt := range packets {
				received <- bytes.Clone(pkt.Bytes())
				pkt.Release()
			}
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = serverDev.Close() })

	var serverLink *udp.Link[struct{}]
	var serverPort uint16
	for range 5 {
		probe, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, listenErr)
		serverPort = uint16(probe.LocalAddr().(*net.UDPAddr).Port)
		require.NoError(t, probe.Close())
		serverLink = udp.NewLink(t.Context(), serverDev, udp.Options{Logger: log.NewNOPFactory().Logger()}, serverPort)
		require.NoError(t, serverDev.SetPeers([]wireguard.PeerOptions{{
			PublicKey:  clientPub,
			Endpoint:   serverLink.Endpoint(M.Socksaddr{}, [3]byte{}),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		}}, nil))
		if serverLink.Start() == nil {
			break
		}
		_ = serverLink.Close()
		serverLink = nil
	}
	require.NotNil(t, serverLink)
	t.Cleanup(func() { _ = serverLink.Close() })

	ctx := pause.WithDefaultManager(t.Context())
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})
	pauseMgr := service.FromContext[pause.Manager](ctx)

	// Network is already paused before the WireGuard endpoint starts (e.g., offline startup).
	pauseMgr.NetworkPause()

	epRaw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-paused-start", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		PrivateKey: base64.StdEncoding.EncodeToString(clientPriv[:]),
		Peers: []option.WireGuardPeer{{
			Address:   "127.0.0.1",
			Port:      serverPort,
			PublicKey: base64.StdEncoding.EncodeToString(serverPub[:]),
		}},
	})
	require.NoError(t, err)
	ep := epRaw.(*Endpoint)

	clientDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: ep.privateKey,
		MTU:        int(ep.deviceOptions.MTU),
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientDev.Close() })

	clientProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	clientPort := uint16(clientProbe.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, clientProbe.Close())

	listener := newFailingOpenUDPListener()
	listener.block.Store(true)

	ep.device = noopTestDevice{}
	ep.wgDevice = clientDev
	ep.link = udp.NewLink(ep.ctx, clientDev, udp.Options{Logger: ep.logger, UDPListener: listener}, clientPort)
	require.NoError(t, clientDev.SetPeers([]wireguard.PeerOptions{{
		PublicKey:  serverPub,
		Endpoint:   ep.link.Endpoint(M.ParseSocksaddrHostPort("127.0.0.1", serverPort), [3]byte{}),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
	}}, nil))
	scope := adapter.NewScope(ep.ctx, ep.logger)
	t.Cleanup(func() {
		listener.unblock()
		_ = scope.Close()
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
	})

	// Starting while network is paused skips link.Start() and must arm wakeNeeded=true.
	require.NoError(t, ep.start(scope))
	ep.started.Store(true)
	require.False(t, ep.link.Running())
	require.True(t, ep.wakeNeeded.Load())

	// Wake network and hold the async bind open while the first L3 packet arrives.
	pauseMgr.NetworkWake()
	select {
	case <-listener.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("NetworkWake did not trigger async WireGuard bind")
	}

	firstPayload := []byte{0x13, 0x8b, 0x00, 0x35, 0x00, 0x0e, 0x00, 0x00, 'p', 'a', 'u', 's', 'e', 'd'}
	firstPkt := buildTestIPv4Packet(17, [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, firstPayload)
	require.NoError(t, ep.WritePackets([][]byte{firstPkt}))
	require.True(t, ep.pendingWakeActive.Load())

	listener.unblock()
	select {
	case got := <-received:
		require.Equal(t, firstPkt, got)
	case <-time.After(3 * time.Second):
		t.Fatal("first packet sent during initial NetworkWake after paused startup was dropped")
	}
}

type immediateWriteOnStartDevice struct {
	device.Device
	writer  func([]*buf.Buffer) error
	stopped chan struct{}
	done    chan struct{}
}

func (d *immediateWriteOnStartDevice) Start() error {
	d.stopped = make(chan struct{})
	d.done = make(chan struct{})
	go func() {
		defer close(d.done)
		for range 32 {
			select {
			case <-d.stopped:
				return
			default:
			}
			pkt := buf.NewSize(40)
			_ = d.writer([]*buf.Buffer{pkt})
		}
	}()
	return nil
}

func (d *immediateWriteOnStartDevice) Close() error {
	if d.stopped != nil {
		select {
		case <-d.stopped:
		default:
			close(d.stopped)
		}
		<-d.done
	}
	return nil
}

func TestWireGuardStartConcurrentOutboundPacketNoPauseRace(t *testing.T) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	var priv, peerPub [32]byte
	copy(priv[:], clientKey.Bytes())
	copy(peerPub[:], peerKey.PublicKey().Bytes())

	ctx := pause.WithDefaultManager(t.Context())
	pauseMgr := service.FromContext[pause.Manager](ctx)
	pauseMgr.DevicePause()
	ctx = service.ContextWith[adapter.NetworkManager](ctx, recoveryTestNetworkManager{})

	raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-start-race", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.78.0.1/24")},
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		OnDemand:   true,
		Peers: []option.WireGuardPeer{
			{Address: "127.0.0.1", Port: 51820, PublicKey: base64.StdEncoding.EncodeToString(peerPub[:]), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		},
	})
	require.NoError(t, err)
	ep := raw.(*Endpoint)

	wgDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: priv,
		MTU:        1408,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = wgDev.Close() })
	ep.wgDevice = wgDev
	ep.link = udp.NewLink(ep.ctx, wgDev, udp.Options{Logger: ep.logger, UDPListener: &failingOpenUDPListener{}}, 0)

	dev := &immediateWriteOnStartDevice{writer: ep.writePacketBuffers}
	ep.device = dev
	scope := adapter.NewScope(ctx, ep.logger)
	t.Cleanup(func() {
		_ = dev.Close()
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
		_ = scope.Close()
	})

	require.NoError(t, ep.start(scope))
	<-dev.done
	require.True(t, ep.suspended.Load(), "device-paused outbound packets during Start must not wake on-demand WireGuard")
}

type nopTestEndpoint struct{}

func (nopTestEndpoint) Send(packets []*buf.Buffer) error        { buf.ReleaseMulti(packets); return nil }
func (nopTestEndpoint) SendInitiation(packet *buf.Buffer) error { packet.Release(); return nil }
func (nopTestEndpoint) Authenticated(wireguard.Source)          {}

func TestWireGuardPendingWakeInterleavedPeers(t *testing.T) {
	privB64, _, priv, _ := mustGenWGKeyPair(t)
	_, pubA, _, pubABytes := mustGenWGKeyPair(t)
	_, pubB, _, pubBBytes := mustGenWGKeyPair(t)

	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), recoveryTestNetworkManager{})
	raw, err := NewEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "wg-wake-mix", option.WireGuardEndpointOptions{
		Address:    []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
		PrivateKey: privB64,
		Peers: []option.WireGuardPeer{
			{Tag: "a", Address: "127.0.0.1", Port: 51820, PublicKey: pubA, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}},
			{Tag: "b", Address: "127.0.0.1", Port: 51821, PublicKey: pubB, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}},
		},
	})
	require.NoError(t, err)
	ep := raw.(*Endpoint)

	dev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
		Logger:     ep.logger,
		PrivateKey: priv,
		MTU:        1408,
		WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
			buf.ReleaseMulti(packets)
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	ep.wgDevice = dev
	ep.device = noopTestDevice{}
	require.NoError(t, dev.SetPeers([]wireguard.PeerOptions{
		{PublicKey: pubABytes, Endpoint: nopTestEndpoint{}, AllowedIPs: ep.peers[0].options.AllowedIPs},
		{PublicKey: pubBBytes, Endpoint: nopTestEndpoint{}, AllowedIPs: ep.peers[1].options.AllowedIPs},
	}, func(i int, p *wireguard.Peer[struct{}]) {
		ep.peers[i].peer = p
	}))

	t.Cleanup(func() {
		_ = ep.onDemandCtrl.Close()
		_ = ep.close()
	})
	wrapBuf := func(raw []byte) *buf.Buffer {
		b := buf.NewSize(len(raw))
		_, _ = b.Write(raw)
		return b
	}
	udpPayload := func(srcPort, dstPort uint16, data []byte) []byte {
		u := make([]byte, 8+len(data))
		binary.BigEndian.PutUint16(u[0:2], srcPort)
		binary.BigEndian.PutUint16(u[2:4], dstPort)
		binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
		copy(u[8:], data)
		return u
	}

	// Hold wakeInFlight to keep queued packets deterministically staged until markLinkRunningLocked.
	ep.wakeInFlight.Store(true)
	ep.wakeNeeded.Store(true)
	pMain := wrapBuf(buildTestIPv4Packet(17, [4]byte{10, 77, 0, 1}, [4]byte{10, 77, 0, 2}, udpPayload(1000, 53, []byte("m"))))
	pPeerA := wrapBuf(buildTestIPv4Packet(17, [4]byte{10, 77, 0, 1}, [4]byte{1, 1, 1, 1}, udpPayload(1001, 53, []byte("a"))))
	pMain2 := wrapBuf(buildTestIPv4Packet(17, [4]byte{10, 77, 0, 1}, [4]byte{10, 77, 0, 3}, udpPayload(1002, 53, []byte("m2"))))
	pPeerB := wrapBuf(buildTestIPv4Packet(17, [4]byte{10, 77, 0, 1}, [4]byte{8, 8, 8, 8}, udpPayload(1003, 53, []byte("b"))))

	require.True(t, ep.enqueuePendingWakeBuffers([]*buf.Buffer{pMain}))
	require.True(t, ep.enqueuePendingWakeBuffersForPeer(ep.peers[0].peer, []*buf.Buffer{pPeerA}))
	require.True(t, ep.enqueuePendingWakeBuffers([]*buf.Buffer{pMain2}))
	require.True(t, ep.enqueuePendingWakeBuffersForPeer(ep.peers[1].peer, []*buf.Buffer{pPeerB}))

	pending := ep.markLinkRunningLocked()
	require.Len(t, pending, 4)
	require.Nil(t, pending[0].peer)
	require.Same(t, ep.peers[0].peer, pending[1].peer)
	require.Nil(t, pending[2].peer)
	require.Same(t, ep.peers[1].peer, pending[3].peer)
	ep.flushPendingWake(pending)
}
