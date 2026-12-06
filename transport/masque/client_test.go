package masque

import (
	std_bufio "bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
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

func confirmAllAddressRequests(conn net.Conn, reader *std_bufio.Reader) {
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
		if capsuleType == capsuleTypeAddressRequest {
			reqs, parseErr := parseAddresses(payload)
			if parseErr != nil {
				return
			}
			assignCap := newAddressCapsule(capsuleTypeAddressAssign, reqs)
			_, writeErr := conn.Write(assignCap.Bytes())
			assignCap.Release()
			if writeErr != nil {
				return
			}
		}
	}
}

func TestStaticAddressClientLifecycleAndCapsuleHandling(t *testing.T) {
	staticV4 := netip.MustParsePrefix("10.0.0.7/24")
	staticV6 := netip.MustParsePrefix("2606:4700:110::2/128")
	serverPacket := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4.Addr())
	clientPacket := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.8.8"))

	receivedClientRequests := make(chan []AssignedAddress, 4)
	receivedClientPackets := make(chan []byte, 4)
	releaseConfirm := make(chan struct{})
	closeReleaseConfirm := sync.OnceFunc(func() { close(releaseConfirm) })
	serverDone := make(chan struct{})

	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		defer close(serverDone)
		// Send proactive ID=0 ADDRESS_ASSIGN (even with matching IPs) and ROUTE_ADVERTISEMENT first.
		proactiveCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
			{RequestID: 0, Prefix: netip.PrefixFrom(staticV4.Addr(), 32)},
			{RequestID: 0, Prefix: netip.PrefixFrom(staticV6.Addr(), 128)},
		})
		_, _ = conn.Write(proactiveCap.Bytes())
		proactiveCap.Release()

		routeCap := newRouteCapsule([]AddressRange{{
			Start: netip.MustParseAddr("8.8.8.0"),
			End:   netip.MustParseAddr("8.8.8.255"),
		}})
		_, _ = conn.Write(routeCap.Bytes())
		routeCap.Release()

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
			if capsuleType == capsuleTypeAddressRequest {
				reqs, parseErr := parseAddresses(payload)
				if parseErr != nil {
					return
				}
				receivedClientRequests <- reqs
				<-releaseConfirm
				assignCap := newAddressCapsule(capsuleTypeAddressAssign, reqs)
				_, _ = conn.Write(assignCap.Bytes())
				assignCap.Release()

				pktBuf := buf.NewSize(transportHTTP.CapsuleHeadroom + len(serverPacket))
				pktBuf.Resize(transportHTTP.CapsuleHeadroom, 0)
				pktBuf.Write(serverPacket)
				_ = transportHTTP.WriteDatagramCapsule(conn, transportHTTP.PrependContextID(pktBuf))
			} else if capsuleType == transportHTTP.CapsuleTypeDatagram && len(payload) > 1 && payload[0] == 0 {
				receivedClientPackets <- bytes.Clone(payload[1:])
			}
		}
	})
	t.Cleanup(closeReleaseConfirm)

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
			return nil
		},
	}

	client, err := NewClient(ClientOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{staticV4, staticV6},
		AddressMode: AddressModeRequest,
		Handler:     handler,
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	// Client must send explicit host-prefix ADDRESS_REQUEST for both families.
	select {
	case reqs := <-receivedClientRequests:
		require.Equal(t, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.0.0.7/32")},
			{RequestID: 2, Prefix: netip.MustParsePrefix("2606:4700:110::2/128")},
		}, reqs)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ADDRESS_REQUEST")
	}

	// Proactive ID=0 push and early ROUTE_ADVERTISEMENT must NOT make client ready.
	time.Sleep(50 * time.Millisecond)
	require.False(t, client.Ready())
	configsMu.Lock()
	require.Empty(t, configs)
	configsMu.Unlock()

	closeReleaseConfirm()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.True(t, client.Ready())

	configsMu.Lock()
	require.Len(t, configs, 1)
	require.Equal(t, []netip.Prefix{staticV4, staticV6}, configs[0].Address)
	require.True(t, configs[0].RoutesAdvertised)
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
		confirmAllAddressRequests(conn, reader)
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
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AddressMode: AddressModeRequest,
		Handler:     handler,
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
		confirmAllAddressRequests(conn, reader)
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
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AddressMode: AddressModeRequest,
		Handler:     handler,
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
		confirmAllAddressRequests(conn, reader)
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
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AddressMode: AddressModeRequest,
		Handler:     handler,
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
		confirmAllAddressRequests(conn, reader)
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
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AddressMode: AddressModeRequest,
		Handler:     handler,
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

type negotiationTestLogger struct {
	mu    sync.Mutex
	warns []string
}

func (l *negotiationTestLogger) Trace(...any)               {}
func (l *negotiationTestLogger) Debug(...any)               {}
func (l *negotiationTestLogger) Info(...any)                {}
func (l *negotiationTestLogger) Error(...any)               {}
func (l *negotiationTestLogger) Fatal(...any)               {}
func (l *negotiationTestLogger) Panic(...any)               {}
func (l *negotiationTestLogger) TraceContext(context.Context, ...any) {}
func (l *negotiationTestLogger) DebugContext(context.Context, ...any) {}
func (l *negotiationTestLogger) InfoContext(context.Context, ...any)  {}
func (l *negotiationTestLogger) WarnContext(_ context.Context, args ...any) {
	l.Warn(args...)
}
func (l *negotiationTestLogger) ErrorContext(context.Context, ...any) {}
func (l *negotiationTestLogger) FatalContext(context.Context, ...any) {}
func (l *negotiationTestLogger) PanicContext(context.Context, ...any) {}

func (l *negotiationTestLogger) Warn(args ...any) {
	l.mu.Lock()
	l.warns = append(l.warns, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *negotiationTestLogger) allWarns() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.warns, "\n")
}

func TestRequestedStaticAddressRejectionsMismatchAndWithdrawal(t *testing.T) {
	t.Run("fallback_modes_succeed_with_server_prefix_and_warn", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			static      []netip.Prefix
			reply       []AssignedAddress
			wantAddress []netip.Prefix
			wantWarn    string
		}{
			{
				name:   "explicit_rejection_with_id0_fallback",
				static: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				reply: []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				},
				wantAddress: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
				wantWarn:    "falling back to server-assigned 10.80.1.2/32",
			},
			{
				name:   "explicit_rejection_before_id0_fallback",
				static: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				reply: []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
				},
				wantAddress: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
				wantWarn:    "falling back to server-assigned 10.80.1.2/32",
			},
			{
				name:   "official_server_different_ip_with_same_id",
				static: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				reply: []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
				},
				wantAddress: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
				wantWarn:    "assigned 10.80.1.2/32 instead of requested 10.80.1.8",
			},
			{
				name:   "non_host_prefix_reply_uses_server_prefix_and_next_host",
				static: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				reply: []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.9.0/28")},
				},
				wantAddress: []netip.Prefix{netip.MustParsePrefix("10.80.9.1/28")},
				wantWarn:    "assigned 10.80.9.0/28 instead of requested 10.80.1.8",
			},
			{
				name: "dual_stack_ipv4_matched_ipv6_fallback",
				static: []netip.Prefix{
					netip.MustParsePrefix("10.80.1.8/24"),
					netip.MustParsePrefix("fd00::8/64"),
				},
				reply: []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
					{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::2/128")},
					{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
				},
				wantAddress: []netip.Prefix{
					netip.MustParsePrefix("10.80.1.8/24"),
					netip.MustParsePrefix("fd00::2/128"),
				},
				wantWarn: "falling back to server-assigned fd00::2/128",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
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
					if capsuleType == capsuleTypeAddressRequest {
						cap := newAddressCapsule(capsuleTypeAddressAssign, tc.reply)
						_, _ = conn.Write(cap.Bytes())
						cap.Release()
					}
					_, _ = io.Copy(io.Discard, reader)
				})
				httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
					Server:                 addr,
					Version:                1,
					DisableVersionFallback: true,
				})
				require.NoError(t, err)
				var (
					cfgMu   sync.Mutex
					lastCfg Configuration
					updates atomic.Int32
				)
				recLog := &negotiationTestLogger{}
				client, err := NewClient(ClientOptions{
					Context:     t.Context(),
					Logger:      recLog,
					HTTPClient:  httpClient,
					Address:     tc.static,
					AddressMode: AddressModeRequest,
					Handler: &testClientHandler{
						updateFn: func(cfg Configuration) error {
							cfgMu.Lock()
							lastCfg = Configuration{Address: slices.Clone(cfg.Address)}
							cfgMu.Unlock()
							updates.Add(1)
							return nil
						},
					},
				})
				require.NoError(t, err)
				client.Start()
				defer client.Close()

				waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				require.NoError(t, client.WaitReady(waitCtx))
				require.True(t, client.Ready())
				require.True(t, client.EverReady())
				require.Equal(t, int32(1), updates.Load())
				cfgMu.Lock()
				require.Equal(t, tc.wantAddress, lastCfg.Address)
				cfgMu.Unlock()
				require.Contains(t, recLog.allWarns(), tc.wantWarn)
			})
		}
	})

	t.Run("contradictory_duplicate_id_in_assign_fails", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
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
			if capsuleType == capsuleTypeAddressRequest {
				cap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = conn.Write(cap.Bytes())
				cap.Release()
			}
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var updates atomic.Int32
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      logger.NOP(),
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(Configuration) error {
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err = client.WaitReady(waitCtx)
		require.ErrorContains(t, err, "contradictory ADDRESS_ASSIGN")
		require.False(t, client.Ready())
		require.False(t, client.EverReady())
		require.Zero(t, updates.Load())
	})

	t.Run("silent_server_triggers_negotiation_timeout", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var updates atomic.Int32
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      logger.NOP(),
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(Configuration) error {
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.negotiationTimeout = 150 * time.Millisecond
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err = client.WaitReady(waitCtx)
		require.ErrorContains(t, err, "timed out waiting for server confirmation")
		require.ErrorContains(t, err, "10.80.1.8")
		require.False(t, client.Ready())
		require.Zero(t, updates.Load())
	})

	t.Run("single_stack_filters_extra_family_and_recovers_after_withdrawal_on_same_session", func(t *testing.T) {
		sendKeep := make(chan struct{})
		closeSendKeep := sync.OnceFunc(func() { close(sendKeep) })
		sendWithdraw := make(chan struct{})
		closeSendWithdraw := sync.OnceFunc(func() { close(sendWithdraw) })
		sendRecover := make(chan struct{})
		closeSendRecover := sync.OnceFunc(func() { close(sendRecover) })
		var connCount atomic.Int32

		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			n := connCount.Add(1)
			capsuleType, _, err := transportHTTP.ReadVarint(reader)
			if err != nil || capsuleType != capsuleTypeAddressRequest {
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
			assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::2/128")},
			})
			_, _ = conn.Write(assignCap.Bytes())
			assignCap.Release()

			routeCap := newRouteCapsule([]AddressRange{
				{Start: netip.MustParseAddr("10.80.1.0"), End: netip.MustParseAddr("10.80.1.255")},
				{Start: netip.MustParseAddr("fd00::"), End: netip.MustParseAddr("fd00::ffff")},
			})
			_, _ = conn.Write(routeCap.Bytes())
			routeCap.Release()

			if n == 1 {
				<-sendKeep
				keepCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
					{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::2/128")},
				})
				_, _ = conn.Write(keepCap.Bytes())
				keepCap.Release()

				<-sendWithdraw
				// Only unconfigured IPv6 remains -> IPv4 withdrawn, ready clears without disconnecting.
				withdrawCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("fd00::2/128")},
				})
				_, _ = conn.Write(withdrawCap.Bytes())
				withdrawCap.Release()

				<-sendRecover
				// Reassign IPv4 on the same session -> ready recovers with server prefix.
				recoverCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.12/32")},
				})
				_, _ = conn.Write(recoverCap.Bytes())
				recoverCap.Release()
			}
			_, _ = io.Copy(io.Discard, reader)
		})
		t.Cleanup(closeSendKeep)
		t.Cleanup(closeSendWithdraw)
		t.Cleanup(closeSendRecover)

		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)

		var (
			cfgMu   sync.Mutex
			lastCfg Configuration
			updates atomic.Int32
		)
		routeApplied := make(chan struct{}, 2)
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      logger.NOP(),
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					lastCfg = Configuration{
						Address:          slices.Clone(cfg.Address),
						Routes:           slices.Clone(cfg.Routes),
						RoutesAdvertised: cfg.RoutesAdvertised,
					}
					cfgMu.Unlock()
					updates.Add(1)
					if cfg.RoutesAdvertised {
						select {
						case routeApplied <- struct{}{}:
						default:
						}
					}
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		<-routeApplied

		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")}, lastCfg.Address)
		require.Len(t, lastCfg.Routes, 1, "IPv6 route must be filtered out for IPv4-only request client")
		require.True(t, lastCfg.Routes[0].Start.Is4())
		cfgMu.Unlock()
		beforeKeepUpdates := updates.Load()

		closeSendKeep()
		time.Sleep(50 * time.Millisecond)
		require.True(t, client.Ready())
		require.Equal(t, beforeKeepUpdates, updates.Load())

		closeSendWithdraw()
		require.Eventually(t, func() bool {
			return !client.Ready()
		}, 5*time.Second, 10*time.Millisecond, "full withdrawal must clear Ready")
		require.True(t, client.EverReady())
		require.Equal(t, int32(1), connCount.Load(), "withdrawal must keep session open without reconnecting")

		closeSendRecover()
		require.Eventually(t, client.Ready, 5*time.Second, 10*time.Millisecond)
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.12/32")}, lastCfg.Address)
		cfgMu.Unlock()
		require.Equal(t, int32(1), connCount.Load(), "recovery must happen on the same session")
	})
}

func TestRequestedStaticAddressDisabledFamilyDropsWithoutICMP(t *testing.T) {
	wirePackets := make(chan []byte, 8)
	serverReady := make(chan struct{})
	sendInbound := make(chan []byte, 4)

	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		capsuleType, _, err := transportHTTP.ReadVarint(reader)
		if err != nil || capsuleType != capsuleTypeAddressRequest {
			return
		}
		length, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return
		}
		payload := make([]byte, int(length))
		if _, err = io.ReadFull(reader, payload); err != nil {
			return
		}
		assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		})
		_, _ = conn.Write(assignCap.Bytes())
		assignCap.Release()
		routeCap := newRouteCapsule([]AddressRange{
			{Start: netip.MustParseAddr("10.80.1.0"), End: netip.MustParseAddr("10.80.1.255")},
			{Start: netip.MustParseAddr("fd00::"), End: netip.MustParseAddr("fd00::ffff")},
		})
		_, _ = conn.Write(routeCap.Bytes())
		routeCap.Release()
		close(serverReady)

		go func() {
			for pkt := range sendInbound {
				b := buf.NewSize(PacketHeadroom + len(pkt))
				b.Resize(PacketHeadroom, 0)
				_, _ = b.Write(pkt)
				b = transportHTTP.PrependContextID(b)
				_ = transportHTTP.WriteDatagramCapsules(conn, []*buf.Buffer{b})
			}
		}()

		for {
			ct, _, readErr := transportHTTP.ReadVarint(reader)
			if readErr != nil {
				return
			}
			l, _, readErr := transportHTTP.ReadVarint(reader)
			if readErr != nil {
				return
			}
			body := make([]byte, int(l))
			if _, readErr = io.ReadFull(reader, body); readErr != nil {
				return
			}
			if ct == transportHTTP.CapsuleTypeDatagram && len(body) > 1 {
				wirePackets <- body[1:]
			}
		}
	})

	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	inboundCh := make(chan []byte, 8)
	client, err := NewClient(ClientOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		AddressMode: AddressModeRequest,
		Handler:     &testClientHandler{inboundCh: inboundCh},
	})
	require.NoError(t, err)
	client.Start()
	defer func() {
		close(sendInbound)
		_ = client.Close()
	}()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	<-serverReady

	// Inbound IPv6 UDP on an IPv4-only client: must be silently dropped (no device delivery, no ICMPv6 on wire).
	sendInbound <- buildTestIPv6UDP(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::8"), 4000, 9000, []byte("v6-in"))
	// Follow with a valid IPv4 packet to synchronize ordering on the stream.
	sendInbound <- buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.8"), 4001, 9001, []byte("v4-in"))

	// Outbound IPv6 UDP on an IPv4-only client: must be silently dropped (no wire send, no ICMPv6 into device).
	v6Out := buildTestIPv6UDP(netip.MustParseAddr("fd00::8"), netip.MustParseAddr("fd00::1"), 4002, 9002, []byte("v6-out"))
	v6Buf := buf.NewSize(PacketHeadroom + len(v6Out))
	v6Buf.Resize(PacketHeadroom, 0)
	_, _ = v6Buf.Write(v6Out)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{v6Buf}, false))

	// Follow with a valid IPv4 outbound packet to synchronize wire output.
	v4Out := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.8"), netip.MustParseAddr("10.80.1.1"), 4003, 9003, []byte("v4-out"))
	v4Buf := buf.NewSize(PacketHeadroom + len(v4Out))
	v4Buf.Resize(PacketHeadroom, 0)
	_, _ = v4Buf.Write(v4Out)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{v4Buf}, false))

	// First packet at device must be the valid IPv4 inbound packet (no IPv6 packet, no outbound ICMPv6 error).
	select {
	case gotDev := <-inboundCh:
		src, dst, _, valid := packetAddresses(gotDev)
		require.True(t, valid)
		require.Equal(t, netip.MustParseAddr("10.80.1.1"), src)
		require.Equal(t, netip.MustParseAddr("10.80.1.8"), dst)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for valid IPv4 inbound packet")
	}

	// First packet on wire must be the valid IPv4 outbound packet (no ICMPv6 reply for disabled-family inbound).
	select {
	case gotWire := <-wirePackets:
		src, dst, _, valid := packetAddresses(gotWire)
		require.True(t, valid)
		require.Equal(t, netip.MustParseAddr("10.80.1.8"), src)
		require.Equal(t, netip.MustParseAddr("10.80.1.1"), dst)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for valid IPv4 outbound packet")
	}
}

func TestRequestedStaticAddressInboundDestinationMatching(t *testing.T) {
	runCase := func(t *testing.T, advertise []netip.Prefix, expectDot9Delivered bool) {
		t.Helper()
		wirePackets := make(chan []byte, 8)
		sendInbound := make(chan []byte, 4)

		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			capsuleType, _, err := transportHTTP.ReadVarint(reader)
			if err != nil || capsuleType != capsuleTypeAddressRequest {
				return
			}
			length, _, err := transportHTTP.ReadVarint(reader)
			if err != nil {
				return
			}
			payload := make([]byte, int(length))
			if _, err = io.ReadFull(reader, payload); err != nil {
				return
			}
			assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			})
			_, _ = conn.Write(assignCap.Bytes())
			assignCap.Release()

			go func() {
				for pkt := range sendInbound {
					b := buf.NewSize(PacketHeadroom + len(pkt))
					b.Resize(PacketHeadroom, 0)
					_, _ = b.Write(pkt)
					b = transportHTTP.PrependContextID(b)
					_ = transportHTTP.WriteDatagramCapsules(conn, []*buf.Buffer{b})
				}
			}()

			for {
				ct, _, readErr := transportHTTP.ReadVarint(reader)
				if readErr != nil {
					return
				}
				l, _, readErr := transportHTTP.ReadVarint(reader)
				if readErr != nil {
					return
				}
				body := make([]byte, int(l))
				if _, readErr = io.ReadFull(reader, body); readErr != nil {
					return
				}
				if ct == transportHTTP.CapsuleTypeDatagram && len(body) > 1 {
					wirePackets <- body[1:]
				}
			}
		})

		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)

		inboundCh := make(chan []byte, 8)
		var lastCfg Configuration
		var cfgMu sync.Mutex
		client, err := NewClient(ClientOptions{
			Context:         t.Context(),
			Logger:          logger.NOP(),
			HTTPClient:      httpClient,
			Address:         []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode:     AddressModeRequest,
			AdvertiseRoutes: advertise,
			Handler: &testClientHandler{
				inboundCh: inboundCh,
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					lastCfg = cfg
					cfgMu.Unlock()
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer func() {
			close(sendInbound)
			_ = client.Close()
		}()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))

		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")}, lastCfg.Address)
		cfgMu.Unlock()

		// Send packet to neighbor .9 first, then sentinel to confirmed .8.
		sendInbound <- buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.9"), 4000, 9000, []byte("to-dot9"))
		sendInbound <- buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.8"), 4001, 9001, []byte("to-dot8"))

		if expectDot9Delivered {
			got1 := <-inboundCh
			_, dst1, _, valid := packetAddresses(got1)
			require.True(t, valid)
			require.Equal(t, netip.MustParseAddr("10.80.1.9"), dst1)
			got2 := <-inboundCh
			_, dst2, _, valid := packetAddresses(got2)
			require.True(t, valid)
			require.Equal(t, netip.MustParseAddr("10.80.1.8"), dst2)
		} else {
			// .9 must be rejected with ICMPv4 NoRoute and only .8 delivered to device.
			gotDev := <-inboundCh
			_, dstDev, _, valid := packetAddresses(gotDev)
			require.True(t, valid)
			require.Equal(t, netip.MustParseAddr("10.80.1.8"), dstDev)
			select {
			case gotICMP := <-wirePackets:
				_, _, proto, ok := packetAddresses(gotICMP)
				require.True(t, ok)
				require.Equal(t, uint8(1), proto, "expected ICMPv4 error for unadvertised neighbor .9")
			case <-time.After(2 * time.Second):
				t.Fatal("expected ICMPv4 NoRoute reply for unadvertised neighbor .9")
			}
		}
	}

	t.Run("rejects_unadvertised_neighbor_in_slash24", func(t *testing.T) {
		runCase(t, nil, false)
	})
	t.Run("accepts_explicitly_advertised_neighbor", func(t *testing.T) {
		runCase(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.9/32")}, true)
	})
}

func TestDynamicReconnectAdvertisedRoutesAndStrictWithdrawalGate(t *testing.T) {
	t.Run("dynamic_session_delivers_advertised_route_before_address_assign", func(t *testing.T) {
		inboundCh := make(chan []byte, 4)
		routes, err := RangesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.90.0.0/24")}, 0)
		require.NoError(t, err)
		client := &Client{
			ctx:             t.Context(),
			logger:          logger.NOP(),
			advertiseRoutes: routes,
			handler:         &testClientHandler{inboundCh: inboundCh},
		}
		serverPipe, clientPipe := net.Pipe()
		defer serverPipe.Close()
		defer clientPipe.Close()

		sess := &clientSession{
			client: client,
			// dynamic session before ADDRESS_ASSIGN: ready == false, configuration.Address empty
		}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return PacketHeadroom })

		pkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.90.0.5"), 4000, 9000, []byte("dyn-adv"))
		b := buf.NewSize(PacketHeadroom + len(pkt))
		b.Resize(PacketHeadroom, 0)
		_, _ = b.Write(pkt)
		sess.handlePacket(b)

		select {
		case got := <-inboundCh:
			_, dst, _, valid := packetAddresses(got)
			require.True(t, valid)
			require.Equal(t, netip.MustParseAddr("10.90.0.5"), dst)
		case <-time.After(time.Second):
			t.Fatal("dynamic session must continue delivering advertised-route packets before ADDRESS_ASSIGN")
		}
	})

	t.Run("request_mode_full_withdrawal_immediately_gates_inbound_and_outbound", func(t *testing.T) {
		inboundCh := make(chan []byte, 4)
		client := &Client{
			ctx:             t.Context(),
			logger:          logger.NOP(),
			staticAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			handler:         &testClientHandler{inboundCh: inboundCh},
			stateUpdated:    make(chan struct{}),
		}
		serverPipe, clientPipe := net.Pipe()
		defer serverPipe.Close()
		defer clientPipe.Close()

		sess := &clientSession{
			client:      client,
			requestMode: true,
			allowIPv4:   true,
			phase:       negotiationLive,
			ready:       true,
			established: true,
			generation:  1,
			snapshot: &clientAddressSnapshot{
				configuration: Configuration{
					Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				},
				assigned:   []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")},
				activeIPv4: true,
				generation: 1,
			},
		}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return PacketHeadroom })
		client.current = sess

		// Simulate server withdrawing all configured-family addresses (empty ADDRESS_ASSIGN).
		require.NoError(t, sess.handleRequestedAddressAssign(nil))
		require.False(t, client.Ready())

		// Inbound datagram arriving while withdrawn must be dropped without reaching device.
		inPkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.8"), 4000, 9000, []byte("late-in"))
		inBuf := buf.NewSize(PacketHeadroom + len(inPkt))
		inBuf.Resize(PacketHeadroom, 0)
		_, _ = inBuf.Write(inPkt)
		sess.handlePacket(inBuf)

		// Outbound packet while withdrawn must be dropped without touching stream.
		outPkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.8"), netip.MustParseAddr("10.80.1.1"), 4001, 9001, []byte("late-out"))
		outBuf := buf.NewSize(PacketHeadroom + len(outPkt))
		outBuf.Resize(PacketHeadroom, 0)
		_, _ = outBuf.Write(outPkt)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf}, false))

		select {
		case got := <-inboundCh:
			t.Fatalf("unexpected inbound packet delivered after withdrawal: %x", got)
		default:
		}
	})
}

func TestRequestedStaticAddressConcurrentPacketAndRepeatedConfirmationRace(t *testing.T) {
	client := &Client{
		ctx:             t.Context(),
		logger:          logger.NOP(),
		staticAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		handler:         &testClientHandler{},
		stateUpdated:    make(chan struct{}),
	}
	serverPipe, clientPipe := net.Pipe()
	defer serverPipe.Close()
	defer clientPipe.Close()
	go func() { _, _ = io.Copy(io.Discard, serverPipe) }()

	sess := &clientSession{
		client:      client,
		requestMode: true,
		allowIPv4:   true,
		phase:       negotiationLive,
		ready:       true,
		established: true,
		generation:  1,
		snapshot: &clientAddressSnapshot{
			configuration: Configuration{
				Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			},
			assigned:   []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")},
			activeIPv4: true,
			generation: 1,
		},
	}
	sess.session = newSession(t.Context(), clientPipe, sess, func() int { return PacketHeadroom })
	client.current = sess

	pkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.8"), 4000, 9000, []byte("race-check"))
	outPkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.8"), netip.MustParseAddr("10.80.1.1"), 4001, 9001, []byte("race-out"))
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			b := buf.NewSize(PacketHeadroom + len(pkt))
			b.Resize(PacketHeadroom, 0)
			_, _ = b.Write(pkt)
			sess.handlePacket(b)
		}
	})
	wg.Go(func() {
		for range 200 {
			b := buf.NewSize(PacketHeadroom + len(outPkt))
			b.Resize(PacketHeadroom, 0)
			_, _ = b.Write(outPkt)
			_ = client.WritePacketBuffers([]*buf.Buffer{b}, false)
		}
	})
	wg.Go(func() {
		for i := range 200 {
			var entries []AssignedAddress
			switch i % 3 {
			case 0:
				entries = []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}
			case 1:
				entries = []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.9/32")}}
			case 2:
				entries = nil
			}
			require.NoError(t, sess.handleRequestedAddressAssign(entries))
		}
	})
	wg.Wait()
}

func TestRequestedStaticAddressWithdrawalResetsReconnectBackoff(t *testing.T) {
	var attempts atomic.Int32
	attempt4Arrived := make(chan time.Time, 1)
	withdrawReady := make(chan struct{})
	closeWithdrawReady := sync.OnceFunc(func() { close(withdrawReady) })
	closeSession3 := make(chan struct{})
	closeSession3Once := sync.OnceFunc(func() { close(closeSession3) })
	var closedAt time.Time
	var closedMu sync.Mutex

	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		n := attempts.Add(1)
		capsuleType, _, err := transportHTTP.ReadVarint(reader)
		if err != nil || capsuleType != capsuleTypeAddressRequest {
			return
		}
		length, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return
		}
		payload := make([]byte, int(length))
		if _, err = io.ReadFull(reader, payload); err != nil {
			return
		}
		if n <= 2 {
			// Reject both primary and wildcard retry so backoff escalates (1s -> 2s -> 4s).
			rej1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			})
			_, _ = conn.Write(rej1.Bytes())
			rej1.Release()
			ct2, _, err2 := transportHTTP.ReadVarint(reader)
			if err2 != nil || ct2 != capsuleTypeAddressRequest {
				return
			}
			l2, _, err2 := transportHTTP.ReadVarint(reader)
			if err2 != nil {
				return
			}
			p2 := make([]byte, int(l2))
			if _, err2 = io.ReadFull(reader, p2); err2 != nil {
				return
			}
			reqs2, _ := parseAddresses(p2)
			if len(reqs2) == 1 {
				rej2 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: reqs2[0].RequestID, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = conn.Write(rej2.Bytes())
				rej2.Release()
			}
			return
		}
		if n == 3 {
			// Confirm on attempt 3 so the session becomes established, withdraw all addresses (stays connected), then close stream.
			okCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
			})
			_, _ = conn.Write(okCap.Bytes())
			okCap.Release()
			<-withdrawReady
			withdrawCap := newAddressCapsule(capsuleTypeAddressAssign, nil)
			_, _ = conn.Write(withdrawCap.Bytes())
			withdrawCap.Release()
			<-closeSession3
			closedMu.Lock()
			closedAt = time.Now()
			closedMu.Unlock()
			return
		}
		if n == 4 {
			select {
			case attempt4Arrived <- time.Now():
			default:
			}
		}
		_, _ = io.Copy(io.Discard, reader)
	})
	t.Cleanup(closeWithdrawReady)
	t.Cleanup(closeSession3Once)

	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	readyOnce := make(chan struct{})
	client, err := NewClient(ClientOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		AddressMode: AddressModeRequest,
		Handler: &testClientHandler{
			updateFn: func(cfg Configuration) error {
				select {
				case <-readyOnce:
				default:
					close(readyOnce)
				}
				return nil
			},
		},
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	select {
	case <-readyOnce:
	case <-time.After(6 * time.Second):
		t.Fatal("timed out waiting for attempt 3 to become established")
	}
	require.Eventually(t, client.Ready, 2*time.Second, 10*time.Millisecond)
	closeWithdrawReady()
	require.Eventually(t, func() bool {
		return !client.Ready()
	}, 2*time.Second, 10*time.Millisecond)
	require.Equal(t, int32(3), attempts.Load(), "withdrawal must not trigger disconnect on its own")

	closeSession3Once()
	select {
	case t4 := <-attempt4Arrived:
		closedMu.Lock()
		elapsed := t4.Sub(closedAt)
		closedMu.Unlock()
		// Backoff would be 4s if not reset; established session must reset backoff to ~1s even after withdrawal.
		require.Less(t, elapsed, 2500*time.Millisecond, "expected backoff reset to ~1s after established session closes, got %v", elapsed)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for attempt 4 after session close")
	}
}

func TestRequestedAddressNegotiationWildcardRetrySingleStackAndTimeoutFallback(t *testing.T) {
	readReq := func(reader *std_bufio.Reader) ([]AssignedAddress, error) {
		ct, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return nil, err
		}
		l, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return nil, err
		}
		payload := make([]byte, int(l))
		if _, err = io.ReadFull(reader, payload); err != nil {
			return nil, err
		}
		if ct != capsuleTypeAddressRequest {
			return nil, fmt.Errorf("unexpected capsule type %d", ct)
		}
		return parseAddresses(payload)
	}

	t.Run("strict_third_party_wildcard_retry_and_stale_primary_id_ignored", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			reqs1, err := readReq(reader)
			if err != nil || len(reqs1) != 1 || reqs1[0].RequestID != 1 {
				return
			}
			// Reject with no fallback -> client must send wildcard retry with new ID (3).
			rej1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			})
			_, _ = conn.Write(rej1.Bytes())
			rej1.Release()

			reqs2, err := readReq(reader)
			if err != nil || len(reqs2) != 1 || reqs2[0].RequestID != 3 || !reqs2[0].Prefix.Addr().IsUnspecified() {
				return
			}
			// Send stale duplicate rejection on primary ID 1 first -> must be ignored without re-retrying.
			stale := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			})
			_, _ = conn.Write(stale.Bytes())
			stale.Release()

			// Answer wildcard retry ID 3 with dynamic IP 10.80.5.7/32.
			okCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 3, Prefix: netip.MustParsePrefix("10.80.5.7/32")},
			})
			_, _ = conn.Write(okCap.Bytes())
			okCap.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var cfgMu sync.Mutex
		var gotCfg Configuration
		var updates atomic.Int32
		recLog := &negotiationTestLogger{}
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      recLog,
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					gotCfg = Configuration{Address: slices.Clone(cfg.Address)}
					cfgMu.Unlock()
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		require.Equal(t, int32(1), updates.Load())
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.5.7/32")}, gotCfg.Address)
		cfgMu.Unlock()
		require.Contains(t, recLog.allWarns(), "retrying IPv4 with wildcard request")
	})

	t.Run("dual_stack_client_against_ipv4_only_server_degrades_with_warn", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			reqs1, err := readReq(reader)
			if err != nil || len(reqs1) != 2 {
				return
			}
			// Confirm IPv4, reject IPv6 with no fallback -> client retries IPv6 once.
			cap1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
			})
			_, _ = conn.Write(cap1.Bytes())
			cap1.Release()

			reqs2, err := readReq(reader)
			if err != nil || len(reqs2) != 1 || !reqs2[0].Prefix.Addr().Is6() || !reqs2[0].Prefix.Addr().IsUnspecified() {
				return
			}
			cap2 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: reqs2[0].RequestID, Prefix: netip.MustParsePrefix("::/128")},
			})
			_, _ = conn.Write(cap2.Bytes())
			cap2.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var cfgMu sync.Mutex
		var gotCfg Configuration
		var updates atomic.Int32
		recLog := &negotiationTestLogger{}
		client, err := NewClient(ClientOptions{
			Context:    t.Context(),
			Logger:     recLog,
			HTTPClient: httpClient,
			Address: []netip.Prefix{
				netip.MustParsePrefix("10.80.1.8/24"),
				netip.MustParsePrefix("fd00::8/64"),
			},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					gotCfg = Configuration{Address: slices.Clone(cfg.Address)}
					cfgMu.Unlock()
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		require.Equal(t, int32(1), updates.Load())
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")}, gotCfg.Address)
		cfgMu.Unlock()
		require.Contains(t, recLog.allWarns(), "no usable server-assigned address for IPv6")
	})

	t.Run("timeout_falls_back_to_initial_id0_assignment_without_flash_reconfigure", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			// Server pushes initial RequestID=0 assignment and completely ignores client's ADDRESS_REQUEST.
			initCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			})
			_, _ = conn.Write(initCap.Bytes())
			initCap.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var cfgMu sync.Mutex
		var gotCfg Configuration
		var updates atomic.Int32
		recLog := &negotiationTestLogger{}
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      recLog,
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					gotCfg = Configuration{Address: slices.Clone(cfg.Address)}
					cfgMu.Unlock()
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.negotiationTimeout = 150 * time.Millisecond
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		require.Equal(t, int32(1), updates.Load())
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")}, gotCfg.Address)
		cfgMu.Unlock()
		require.Contains(t, recLog.allWarns(), "falling back to server-assigned 10.80.1.2/32")
	})

	t.Run("ipv6_only_client_uses_request_id_2_and_filters_empty_routes_preserving_flag", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			reqs, err := readReq(reader)
			if err != nil || len(reqs) != 1 || reqs[0].RequestID != 2 || !reqs[0].Prefix.Addr().Is6() {
				return
			}
			// Send IPv4-only route advertisement -> filtered to empty, but RoutesAdvertised must stay true.
			routeCap := newRouteCapsule([]AddressRange{
				{Start: netip.MustParseAddr("10.80.0.0"), End: netip.MustParseAddr("10.80.0.255")},
			})
			_, _ = conn.Write(routeCap.Bytes())
			routeCap.Release()
			okCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 2, Prefix: netip.MustParsePrefix("fd00::8/128")},
			})
			_, _ = conn.Write(okCap.Bytes())
			okCap.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var cfgMu sync.Mutex
		var gotCfg Configuration
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      logger.NOP(),
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("fd00::8/64")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					gotCfg = Configuration{
						Address:          slices.Clone(cfg.Address),
						Routes:           slices.Clone(cfg.Routes),
						RoutesAdvertised: cfg.RoutesAdvertised,
					}
					cfgMu.Unlock()
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("fd00::8/64")}, gotCfg.Address)
		require.True(t, gotCfg.RoutesAdvertised, "filtering out unconfigured-family routes must preserve RoutesAdvertised=true")
		require.Empty(t, gotCfg.Routes)
		cfgMu.Unlock()
	})
}

func TestRequestedAddressFallbackReassignInboundAndOutboundSourceValidation(t *testing.T) {
	wirePackets := make(chan []byte, 8)
	sendInbound := make(chan []byte, 8)
	reassignCh := make(chan []AssignedAddress, 4)

	_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
		ct, _, err := transportHTTP.ReadVarint(reader)
		if err != nil || ct != capsuleTypeAddressRequest {
			return
		}
		l, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return
		}
		p := make([]byte, int(l))
		if _, err = io.ReadFull(reader, p); err != nil {
			return
		}
		// Reject 10.80.1.8 and fall back to 10.80.1.2/32.
		fb := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
			{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
		})
		_, _ = conn.Write(fb.Bytes())
		fb.Release()

		go func() {
			for {
				select {
				case pkt, ok := <-sendInbound:
					if !ok {
						return
					}
					b := buf.NewSize(PacketHeadroom + len(pkt))
					b.Resize(PacketHeadroom, 0)
					_, _ = b.Write(pkt)
					b = transportHTTP.PrependContextID(b)
					_ = transportHTTP.WriteDatagramCapsules(conn, []*buf.Buffer{b})
				case entries, ok := <-reassignCh:
					if !ok {
						return
					}
					c := newAddressCapsule(capsuleTypeAddressAssign, entries)
					_, _ = conn.Write(c.Bytes())
					c.Release()
				}
			}
		}()

		for {
			cType, _, rErr := transportHTTP.ReadVarint(reader)
			if rErr != nil {
				return
			}
			cLen, _, rErr := transportHTTP.ReadVarint(reader)
			if rErr != nil {
				return
			}
			body := make([]byte, int(cLen))
			if _, rErr = io.ReadFull(reader, body); rErr != nil {
				return
			}
			if cType == transportHTTP.CapsuleTypeDatagram && len(body) > 1 {
				wirePackets <- body[1:]
			}
		}
	})

	httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
		Server:                 addr,
		Version:                1,
		DisableVersionFallback: true,
	})
	require.NoError(t, err)

	inboundCh := make(chan []byte, 8)
	var cfgMu sync.Mutex
	var lastCfg Configuration
	client, err := NewClient(ClientOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		AddressMode: AddressModeRequest,
		Handler: &testClientHandler{
			inboundCh: inboundCh,
			updateFn: func(cfg Configuration) error {
				cfgMu.Lock()
				lastCfg = Configuration{Address: slices.Clone(cfg.Address)}
				cfgMu.Unlock()
				return nil
			},
		},
	})
	require.NoError(t, err)
	client.Start()
	defer func() {
		close(sendInbound)
		close(reassignCh)
		_ = client.Close()
	}()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))

	// Fallback assigned 10.80.1.2/32: inbound to old requested .8 must be rejected with ICMP, .2 accepted.
	sendInbound <- buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.8"), 4000, 9000, []byte("old-dst"))
	sendInbound <- buildTestIPv4UDP(netip.MustParseAddr("10.80.1.1"), netip.MustParseAddr("10.80.1.2"), 4001, 9001, []byte("new-dst"))

	gotDev := <-inboundCh
	_, dstDev, _, ok := packetAddresses(gotDev)
	require.True(t, ok)
	require.Equal(t, netip.MustParseAddr("10.80.1.2"), dstDev)

	gotICMP := <-wirePackets
	_, _, proto, ok := packetAddresses(gotICMP)
	require.True(t, ok)
	require.Equal(t, uint8(1), proto, "inbound to unconfirmed requested .8 after fallback to .2 must return ICMP NoRoute")

	// Outbound with stale source .8 must be dropped; outbound with actual source .2 must pass.
	sendOut := func(src string) {
		pkt := buildTestIPv4UDP(netip.MustParseAddr(src), netip.MustParseAddr("10.80.1.1"), 4002, 9002, []byte(src))
		b := buf.NewSize(PacketHeadroom + len(pkt))
		b.Resize(PacketHeadroom, 0)
		_, _ = b.Write(pkt)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{b}, false))
	}
	sendOut("10.80.1.8")
	sendOut("10.80.1.2")

	gotWire := <-wirePackets
	srcWire, _, _, ok := packetAddresses(gotWire)
	require.True(t, ok)
	require.Equal(t, netip.MustParseAddr("10.80.1.2"), srcWire, "stale source .8 must be dropped after fallback to .2")

	// Live reassignment back to requested 10.80.1.8/32 -> restores local /24 and flips allowed source/destination.
	reassignCh <- []AssignedAddress{{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.8/32")}}
	require.Eventually(t, func() bool {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		return slices.Equal(lastCfg.Address, []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")})
	}, 5*time.Second, 10*time.Millisecond)

	sendOut("10.80.1.2")
	sendOut("10.80.1.8")
	gotWire2 := <-wirePackets
	srcWire2, _, _, ok := packetAddresses(gotWire2)
	require.True(t, ok)
	require.Equal(t, netip.MustParseAddr("10.80.1.8"), srcWire2, "old source .2 must be dropped after live reassignment to .8")
}

func TestRequestedAddressReviewRegressions(t *testing.T) {
	readReq := func(reader *std_bufio.Reader) ([]AssignedAddress, error) {
		ct, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return nil, err
		}
		l, _, err := transportHTTP.ReadVarint(reader)
		if err != nil {
			return nil, err
		}
		payload := make([]byte, int(l))
		if _, err = io.ReadFull(reader, payload); err != nil {
			return nil, err
		}
		if ct != capsuleTypeAddressRequest {
			return nil, fmt.Errorf("unexpected capsule type %d", ct)
		}
		return parseAddresses(payload)
	}

	t.Run("initial_id0_withdrawn_before_timeout_does_not_publish_stale_address", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			initCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
			})
			_, _ = conn.Write(initCap.Bytes())
			initCap.Release()
			// Explicitly withdraw via empty unsolicited ADDRESS_ASSIGN, then go silent.
			withdrawCap := newAddressCapsule(capsuleTypeAddressAssign, nil)
			_, _ = conn.Write(withdrawCap.Bytes())
			withdrawCap.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var updates atomic.Int32
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      logger.NOP(),
			HTTPClient:  httpClient,
			Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(Configuration) error {
					updates.Add(1)
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.negotiationTimeout = 150 * time.Millisecond
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		err = client.WaitReady(waitCtx)
		require.ErrorContains(t, err, "timed out waiting for server confirmation")
		require.False(t, client.Ready())
		require.Zero(t, updates.Load(), "withdrawn initial ID 0 address must never be published on timeout")
	})

	t.Run("dual_stack_id0_reassignment_updates_already_confirmed_family_during_wildcard_retry", func(t *testing.T) {
		_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
			reqs1, err := readReq(reader)
			if err != nil || len(reqs1) != 2 {
				return
			}
			// Confirm IPv4 (.8), reject IPv6 with no fallback -> triggers IPv6 wildcard retry.
			cap1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
				{RequestID: 2, Prefix: netip.MustParsePrefix("::/128")},
			})
			_, _ = conn.Write(cap1.Bytes())
			cap1.Release()

			reqs2, err := readReq(reader)
			if err != nil || len(reqs2) != 1 || !reqs2[0].Prefix.Addr().Is6() {
				return
			}
			// Reassign IPv4 via RequestID=0 while IPv6 wildcard retry is still pending, then answer IPv6.
			cap2 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.99/32")},
				{RequestID: reqs2[0].RequestID, Prefix: netip.MustParsePrefix("fd00::99/128")},
			})
			_, _ = conn.Write(cap2.Bytes())
			cap2.Release()
			_, _ = io.Copy(io.Discard, reader)
		})
		httpClient, err := transportHTTP.NewClient(transportHTTP.ClientOptions{
			Server:                 addr,
			Version:                1,
			DisableVersionFallback: true,
		})
		require.NoError(t, err)
		var cfgMu sync.Mutex
		var gotCfg Configuration
		client, err := NewClient(ClientOptions{
			Context:    t.Context(),
			Logger:     logger.NOP(),
			HTTPClient: httpClient,
			Address: []netip.Prefix{
				netip.MustParsePrefix("fd00::8/64"),
				netip.MustParsePrefix("10.80.1.8/24"),
			},
			AddressMode: AddressModeRequest,
			Handler: &testClientHandler{
				updateFn: func(cfg Configuration) error {
					cfgMu.Lock()
					gotCfg = Configuration{Address: slices.Clone(cfg.Address)}
					cfgMu.Unlock()
					return nil
				},
			},
		})
		require.NoError(t, err)
		client.Start()
		defer client.Close()

		waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, client.WaitReady(waitCtx))
		cfgMu.Lock()
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.80.1.99/32"),
			netip.MustParsePrefix("fd00::99/128"),
		}, gotCfg.Address, "must adopt updated IPv4 from ID 0 in canonical IPv4-first order")
		cfgMu.Unlock()
	})

	t.Run("failed_route_advertisement_write_does_not_publish_ready", func(t *testing.T) {
		client := &Client{
			ctx:             t.Context(),
			logger:          logger.NOP(),
			staticAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			handler:         &testClientHandler{},
			stateUpdated:    make(chan struct{}),
		}
		routes, err := RangesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, 0)
		require.NoError(t, err)
		client.advertiseRoutes = routes

		serverPipe, clientPipe := net.Pipe()
		// Close peer immediately so writeCapsule(ROUTE_ADVERTISEMENT) fails with io.ErrClosedPipe.
		require.NoError(t, serverPipe.Close())
		defer clientPipe.Close()

		sess := &clientSession{
			client:        client,
			requestMode:   true,
			allowIPv4:     true,
			nextRequestID: 3,
			requested: []addressRequestState{{
				configured: netip.MustParsePrefix("10.80.1.8/24"),
				isIPv4:     true,
				primaryID:  1,
				pendingID:  1,
			}},
		}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return PacketHeadroom })
		client.current = sess

		err = sess.handleRequestedAddressAssign([]AssignedAddress{
			{RequestID: 1, Prefix: netip.MustParsePrefix("10.80.1.8/32")},
		})
		require.Error(t, err, "failed ROUTE_ADVERTISEMENT write must fail negotiation")
		require.False(t, client.Ready(), "ready must not be published when ROUTE_ADVERTISEMENT write fails")
		require.False(t, client.EverReady())
		require.Empty(t, sess.advertisedRoutes)
	})

	t.Run("ptb_only_outbound_preserves_recent_rejection_until_real_packet_sent", func(t *testing.T) {
		inboundCh := make(chan []byte, 4)
		client := &Client{
			ctx:             t.Context(),
			logger:          logger.NOP(),
			staticAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
			handler:         &testClientHandler{inboundCh: inboundCh},
			stateUpdated:    make(chan struct{}),
		}
		dgramStream := &ptbOrSendDatagramStream{
			ReadWriteCloser: struct {
				io.Reader
				io.Writer
				io.Closer
			}{bytes.NewReader(nil), io.Discard, io.NopCloser(nil)},
			tooLargeMax: 1281, // effective MTU = 1280 >= minimumLinkMTU -> triggers handlePacketTooBig, sent == 0
		}
		sess := &clientSession{
			client:          client,
			requestMode:     true,
			allowIPv4:       true,
			phase:           negotiationLive,
			ready:           true,
			established:     true,
			recentRejection: true,
			generation:      1,
			snapshot: &clientAddressSnapshot{
				configuration: Configuration{
					Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
				},
				assigned:   []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
				activeIPv4: true,
				generation: 1,
			},
		}
		sess.session = newSession(t.Context(), dgramStream, sess, func() int { return PacketHeadroom })
		client.current = sess

		pkt := buildTestIPv4UDP(netip.MustParseAddr("10.80.1.2"), netip.MustParseAddr("10.80.1.1"), 4000, 9000, []byte("ptb"))
		b1 := buf.NewSize(PacketHeadroom + len(pkt))
		b1.Resize(PacketHeadroom, 0)
		_, _ = b1.Write(pkt)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{b1}, false))

		// PTB generated locally, zero packets actually sent -> recentRejection must stay true so immediate EOF stays on H3.
		require.True(t, sess.shouldSuppressHTTP3Fallback(io.EOF), "PTB-only outbound batch must not clear recentRejection")
		select {
		case <-inboundCh:
		case <-time.After(time.Second):
			t.Fatal("expected local ICMP PTB reply")
		}

		// Once a real packet succeeds, recentRejection must be cleared.
		dgramStream.tooLargeMax = 0
		b2 := buf.NewSize(PacketHeadroom + len(pkt))
		b2.Resize(PacketHeadroom, 0)
		_, _ = b2.Write(pkt)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{b2}, false))
		require.False(t, sess.shouldSuppressHTTP3Fallback(io.EOF), "actually transmitted outbound packet must clear recentRejection")
	})
}

type ptbOrSendDatagramStream struct {
	io.ReadWriteCloser
	tooLargeMax int
}

func (s *ptbOrSendDatagramStream) SendDatagram([]byte) error {
	if s.tooLargeMax > 0 {
		return &transportHTTP.DatagramTooLargeError{MaxPayloadSize: s.tooLargeMax}
	}
	return nil
}

func (s *ptbOrSendDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestPureStaticAddressDefaultAndExplicitMode(t *testing.T) {
	for _, tc := range []struct {
		name        string
		addressMode string
	}{
		{"omitted_defaults_to_static", ""},
		{"explicit_static", AddressModeStatic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staticV4A := netip.MustParsePrefix("10.80.1.8/24")
			staticV4B := netip.MustParsePrefix("10.80.2.8/24")
			clientPacket := buildMinimalIPv4Packet(staticV4A.Addr(), netip.MustParseAddr("8.8.8.8"))
			serverPacket := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4B.Addr())

			firstCapsuleType := make(chan uint64, 4)
			receivedClientPackets := make(chan []byte, 4)
			_, addr := startFakeUpgradeServer(t, func(conn net.Conn, reader *std_bufio.Reader) {
				// Server sends a different ADDRESS_ASSIGN; pure-static must ignore it.
				assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("198.51.100.99/32")},
				})
				_, _ = conn.Write(assignCap.Bytes())
				assignCap.Release()

				pktBuf := buf.NewSize(transportHTTP.CapsuleHeadroom + len(serverPacket))
				pktBuf.Resize(transportHTTP.CapsuleHeadroom, 0)
				_, _ = pktBuf.Write(serverPacket)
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
					firstCapsuleType <- capsuleType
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

			inboundCh := make(chan []byte, 4)
			var cfgMu sync.Mutex
			var lastCfg Configuration
			client, err := NewClient(ClientOptions{
				Context:     t.Context(),
				Logger:      logger.NOP(),
				HTTPClient:  httpClient,
				Address:     []netip.Prefix{staticV4A, staticV4B},
				AddressMode: tc.addressMode,
				Handler: &testClientHandler{
					inboundCh: inboundCh,
					updateFn: func(cfg Configuration) error {
						cfgMu.Lock()
						lastCfg = Configuration{Address: append([]netip.Prefix(nil), cfg.Address...)}
						cfgMu.Unlock()
						return nil
					},
				},
			})
			require.NoError(t, err)
			client.Start()
			defer client.Close()

			waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, client.WaitReady(waitCtx))
			require.True(t, client.Ready())

			cfgMu.Lock()
			require.Equal(t, []netip.Prefix{staticV4A, staticV4B}, lastCfg.Address)
			cfgMu.Unlock()

			select {
			case got := <-inboundCh:
				require.Equal(t, serverPacket, got)
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for inbound packet on second static IPv4 prefix")
			}

			outBuf := buf.NewSize(PacketHeadroom + len(clientPacket))
			outBuf.Resize(PacketHeadroom, 0)
			_, _ = outBuf.Write(clientPacket)
			require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf}, false))

			select {
			case cType := <-firstCapsuleType:
				require.Equal(t, uint64(transportHTTP.CapsuleTypeDatagram), cType, "pure-static mode must not send ADDRESS_REQUEST")
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for outbound DATAGRAM capsule")
			}
			select {
			case got := <-receivedClientPackets:
				require.Equal(t, clientPacket, got)
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for outbound IP payload")
			}
		})
	}
}

type unsupportedDatagramStream struct {
	io.ReadWriteCloser
}

func (s *unsupportedDatagramStream) SendDatagram([]byte) error {
	return transportHTTP.ErrDatagramUnsupported
}

func (s *unsupportedDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestWritePacketsFilteredRawCapsuleFallback(t *testing.T) {
	allowedDst := netip.MustParseAddr("10.80.1.8")
	deniedDst := netip.MustParseAddr("10.80.1.9")
	allowedPkt := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), allowedDst)
	deniedPkt := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), deniedDst)

	for _, omitCtxID := range []bool{false, true} {
		name := "with_context_id"
		if omitCtxID {
			name = "omit_context_id"
		}
		t.Run(name, func(t *testing.T) {
			var wire bytes.Buffer
			stream := &unsupportedDatagramStream{
				ReadWriteCloser: struct {
					io.Reader
					io.Writer
					io.Closer
				}{bytes.NewReader(nil), &wire, io.NopCloser(nil)},
			}
			s := newSession(t.Context(), stream, &clientSession{}, func() int { return PacketHeadroom }, sessionOptions{
				omitCapsuleContextID: omitCtxID,
			})

			var lockChecks int
			allowCalls := 0
			allow := func(pkt []byte) bool {
				allowCalls++
				// Verify every allow check receives the full IPv4 header starting with 0x45 (never shifted by 1 byte).
				require.NotEmpty(t, pkt)
				require.Equal(t, byte(0x45), pkt[0], "allow callback must inspect raw IP packet, not shifted payload")
				_, dst, _, ok := packetAddresses(pkt)
				require.True(t, ok)
				// Allow both on pre-check (calls 1..2), then revoke deniedDst on post-loop locked check (calls 3..4).
				if allowCalls <= 2 {
					return true
				}
				require.False(t, s.writeAccess.TryLock(), "post-loop allow callback must run while s.writeAccess is held")
				lockChecks++
				return dst == allowedDst
			}

			b1 := buf.NewSize(PacketHeadroom + len(allowedPkt))
			b1.Resize(PacketHeadroom, 0)
			_, _ = b1.Write(allowedPkt)
			b2 := buf.NewSize(PacketHeadroom + len(deniedPkt))
			b2.Resize(PacketHeadroom, 0)
			_, _ = b2.Write(deniedPkt)

			require.NoError(t, s.writePacketsFiltered([]*buf.Buffer{b1, b2}, allow))
			require.Equal(t, 2, lockChecks, "post-loop locked allow check must run for both fallback capsules")

			// Parse emitted DATAGRAM capsule(s) from wire.
			r := std_bufio.NewReader(&wire)
			cType, _, err := transportHTTP.ReadVarint(r)
			require.NoError(t, err)
			require.Equal(t, uint64(transportHTTP.CapsuleTypeDatagram), cType)
			cLen, _, err := transportHTTP.ReadVarint(r)
			require.NoError(t, err)
			payload := make([]byte, int(cLen))
			_, err = io.ReadFull(r, payload)
			require.NoError(t, err)
			if omitCtxID {
				require.Equal(t, allowedPkt, payload, "omit_context_id fallback capsule must carry raw IP packet")
			} else {
				require.Equal(t, byte(0x00), payload[0])
				require.Equal(t, allowedPkt, payload[1:])
			}
			// No second capsule (deniedPkt must have been filtered out under lock).
			_, err = r.ReadByte()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
