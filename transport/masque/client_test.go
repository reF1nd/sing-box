package masque

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testClientHandler struct {
	updateFn  func(Configuration) error
	inboundCh chan []byte
}

func (h *testClientHandler) UpdateConfiguration(configuration Configuration) error {
	if h.updateFn != nil {
		return h.updateFn(configuration)
	}
	return nil
}

func (h *testClientHandler) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	for _, b := range packetBuffers {
		if h.inboundCh != nil {
			h.inboundCh <- bytes.Clone(b.Bytes())
		}
		b.Release()
	}
	return nil
}

func (h *testClientHandler) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	return h.WriteInboundBuffers(packetBuffers)
}

func (h *testClientHandler) FrontHeadroom() int {
	return 0
}

type fakeUpgradeServer struct {
	listener  net.Listener
	onSession func(conn net.Conn, reader *std_bufio.Reader)
	wg        sync.WaitGroup
}

func startFakeUpgradeServer(t *testing.T, onSession func(conn net.Conn, reader *std_bufio.Reader)) (*fakeUpgradeServer, M.Socksaddr) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	server := &fakeUpgradeServer{
		listener:  listener,
		onSession: onSession,
	}
	server.wg.Go(func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			server.wg.Go(func() {
				defer conn.Close()
				reader := std_bufio.NewReader(conn)
				req, readErr := http.ReadRequest(reader)
				if readErr != nil {
					return
				}
				if req.Header.Get("Upgrade") != "connect-ip" {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
					return
				}
				_, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
				if err != nil {
					return
				}
				onSession(conn, reader)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		server.wg.Wait()
	})
	return server, M.SocksaddrFromNet(listener.Addr())
}

func buildMinimalIPv4Packet(src, dst netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[3] = 20
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	return pkt
}

func TestStaticAddressClientLifecycleAndCapsuleHandling(t *testing.T) {
	staticV4 := netip.MustParsePrefix("10.0.0.7/24")
	staticV6 := netip.MustParsePrefix("2606:4700:110::2/128")
	serverPacket := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4.Addr())
	clientPacket := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.8.8"))

	receivedClientCapsules := make(chan uint64, 4)
	receivedClientPackets := make(chan []byte, 4)
	serverDone := make(chan struct{})

	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		defer close(serverDone)
		// Send unexpected ADDRESS_ASSIGN and ADDRESS_REQUEST (with arbitrary bytes),
		// followed by a valid ROUTE_ADVERTISEMENT and a DATAGRAM capsule.
		assignCap := newCapsule(capsuleTypeAddressAssign, []byte{0xff, 0xee, 0xdd})
		_, _ = conn.Write(assignCap.Bytes())
		assignCap.Release()

		reqCap := newCapsule(capsuleTypeAddressRequest, []byte{0xaa, 0xbb})
		_, _ = conn.Write(reqCap.Bytes())
		reqCap.Release()

		routeCap := newRouteCapsule([]AddressRange{{
			Start: netip.MustParseAddr("8.8.8.0"),
			End:   netip.MustParseAddr("8.8.8.255"),
		}})
		_, _ = conn.Write(routeCap.Bytes())
		routeCap.Release()

		pktBuf := buf.NewSize(transportHTTP.CapsuleHeadroom + len(serverPacket))
		pktBuf.Resize(transportHTTP.CapsuleHeadroom, 0)
		pktBuf.Write(serverPacket)
		_ = transportHTTP.WriteDatagramCapsule(conn, transportHTTP.PrependContextID(pktBuf))

		for {
			capsuleType, _, err := transportHTTP.ReadVarint(reader)
			if err != nil {
				return
			}
			length, _, err := transportHTTP.ReadVarint(reader)
			if err != nil {
				return
			}
			payload := make([]byte, int(length))
			if _, err := io.ReadFull(reader, payload); err != nil {
				return
			}
			receivedClientCapsules <- capsuleType
			if capsuleType == transportHTTP.CapsuleTypeDatagram && len(payload) > 1 && payload[0] == 0 {
				receivedClientPackets <- bytes.Clone(payload[1:])
			}
		}
	})

	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	var (
		configsMu sync.Mutex
		configs   []Configuration
	)
	routeReceived := make(chan struct{}, 1)
	inboundCh := make(chan []byte, 4)
	handler := &testClientHandler{
		inboundCh: inboundCh,
		updateFn: func(cfg Configuration) error {
			configsMu.Lock()
			configs = append(configs, Configuration{
				Address:          append([]netip.Prefix(nil), cfg.Address...),
				Routes:           append([]AddressRange(nil), cfg.Routes...),
				RoutesAdvertised: cfg.RoutesAdvertised,
			})
			configsMu.Unlock()
			if cfg.RoutesAdvertised {
				select {
				case routeReceived <- struct{}{}:
				default:
				}
			}
			return nil
		},
	}

	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		StaticAddresses: []netip.Prefix{staticV4, staticV6},
		Handler:         handler,
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.True(t, client.Ready())

	select {
	case <-routeReceived:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for route advertisement")
	}

	configsMu.Lock()
	require.GreaterOrEqual(t, len(configs), 2)
	require.Equal(t, []netip.Prefix{staticV4, staticV6}, configs[0].Address)
	require.False(t, configs[0].RoutesAdvertised)
	require.Equal(t, []netip.Prefix{staticV4, staticV6}, configs[len(configs)-1].Address)
	require.True(t, configs[len(configs)-1].RoutesAdvertised)
	configsMu.Unlock()

	select {
	case got := <-inboundCh:
		require.Equal(t, serverPacket, got)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for inbound packet")
	}

	outBuf := buf.NewSize(PacketHeadroom + len(clientPacket))
	outBuf.Resize(PacketHeadroom, 0)
	outBuf.Write(clientPacket)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf}, false))

	select {
	case capsuleType := <-receivedClientCapsules:
		// First capsule sent by client must be DATAGRAM, never ADDRESS_REQUEST or ADDRESS_ASSIGN.
		require.Equal(t, uint64(transportHTTP.CapsuleTypeDatagram), capsuleType)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for outbound datagram capsule")
	}

	select {
	case got := <-receivedClientPackets:
		require.Equal(t, clientPacket, got)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for outbound IP payload")
	}

	require.NoError(t, client.Close())
	<-serverDone
}

func TestStaticAddressUpdateFailureDoesNotBecomeReady(t *testing.T) {
	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		_, _ = io.Copy(io.Discard, reader)
	})
	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	boom := errors.New("device configure failed")
	handler := &testClientHandler{
		updateFn: func(Configuration) error {
			return boom
		},
	}
	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		StaticAddresses: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Handler:         handler,
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = client.WaitReady(waitCtx)
	require.ErrorIs(t, err, boom)
	require.False(t, client.Ready())
}

func TestStaticAddressSuspendDuringUpdateConfiguration(t *testing.T) {
	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		_, _ = io.Copy(io.Discard, reader)
	})
	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	firstUpdateStarted := make(chan struct{})
	releaseFirstUpdate := make(chan struct{})
	var updateCalls atomic.Int32
	handler := &testClientHandler{
		updateFn: func(Configuration) error {
			if updateCalls.Add(1) == 1 {
				close(firstUpdateStarted)
				<-releaseFirstUpdate
			}
			return nil
		},
	}

	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		StaticAddresses: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Handler:         handler,
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	select {
	case <-firstUpdateStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first UpdateConfiguration")
	}

	client.Suspend()
	close(releaseFirstUpdate)
	require.False(t, client.Ready())

	client.Resume()
	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.True(t, client.Ready())
	require.GreaterOrEqual(t, updateCalls.Load(), int32(2))
}

type suspendResumeOnFirstReadDialer struct {
	dialCount atomic.Int32
	onFirst   func()
}

func (d *suspendResumeOnFirstReadDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if d.dialCount.Add(1) == 1 {
		return &hookFirstReadConn{Conn: conn, onFirst: d.onFirst}, nil
	}
	return conn, nil
}

func (d *suspendResumeOnFirstReadDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

type hookFirstReadConn struct {
	net.Conn
	once    sync.Once
	onFirst func()
}

func (c *hookFirstReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && err == nil && c.onFirst != nil {
		c.once.Do(c.onFirst)
	}
	return n, err
}

func TestStaticAddressRapidSuspendResumeDuringDial(t *testing.T) {
	firstClosed := make(chan struct{})
	var serverAccepted atomic.Int32
	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		n := serverAccepted.Add(1)
		_, _ = io.Copy(io.Discard, reader)
		if n == 1 {
			close(firstClosed)
		}
	})

	var client *Client
	dialer := &suspendResumeOnFirstReadDialer{
		onFirst: func() {
			client.Suspend()
			client.Resume()
		},
	}
	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Dialer:                 dialer,
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	var updateCalls atomic.Int32
	handler := &testClientHandler{
		updateFn: func(Configuration) error {
			updateCalls.Add(1)
			return nil
		},
	}
	client, err = NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		StaticAddresses: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Handler:         handler,
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.True(t, client.Ready())

	select {
	case <-firstClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled stream dialed before Suspend/Resume was not closed")
	}
	require.GreaterOrEqual(t, dialer.dialCount.Load(), int32(2), "client must redial after Suspend/Resume during dial")
	require.Equal(t, int32(1), updateCalls.Load(), "canceled first dial must not publish session configuration")
}

func TestStaticAddressRapidSuspendResumeBeforeSessionRegistration(t *testing.T) {
	firstClosed := make(chan struct{})
	var serverAccepted atomic.Int32
	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		n := serverAccepted.Add(1)
		_, _ = io.Copy(io.Discard, reader)
		if n == 1 {
			close(firstClosed)
		}
	})

	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	var updateCalls atomic.Int32
	handler := &testClientHandler{
		updateFn: func(Configuration) error {
			updateCalls.Add(1)
			return nil
		},
	}
	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		StaticAddresses: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Handler:         handler,
	})
	require.NoError(t, err)

	var hookCalls atomic.Int32
	client.beforeRegisterSession = func() {
		// OpenTunnel has already returned (stream, nil) with c.dialCancel still set,
		// right before connect() re-acquires c.access to register c.current.
		if hookCalls.Add(1) == 1 {
			client.Suspend()
			client.Resume()
		}
	}

	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.True(t, client.Ready())

	select {
	case <-firstClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("stale stream obtained before Suspend/Resume was not closed")
	}
	require.Equal(t, int32(2), hookCalls.Load(), "client must close interrupted first stream and open a second stream")
	require.GreaterOrEqual(t, serverAccepted.Load(), int32(2), "server must see second dial")
	require.Equal(t, int32(1), updateCalls.Load(), "interrupted first stream must not publish session configuration or ready")
}
