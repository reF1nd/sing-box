//go:build with_quic

package http

import (
	std_bufio "bufio"
	"bytes"
	"context"
	stdTLS "crypto/tls"
	"errors"
	"io"
	"net"
	stdHTTP "net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type dualProtocolWARPFixture struct {
	addr M.Socksaddr

	udpAccepts atomic.Int32
	tcpAccepts atomic.Int32
	h2Requests atomic.Int32
	h1Requests atomic.Int32

	mu           sync.Mutex
	quicOffers   [][]string
	tcpOffers    [][]string
	h2Observed   []observedH2Request
	udpBlackhole atomic.Bool
	h3Mode       atomic.Int32 // 0: ok, 1: no datagrams, 2: protocol violation, 3: 403 status, 4: h2 alpn, 5: withhold SETTINGS on conn 1 only
	h2Mode       atomic.Int32 // 0: ok (empty server ALPN), 1: 403 status, 2: force http/1.1 ALPN
}

func startDualProtocolWARPFixture(t *testing.T, serverCert stdTLS.Certificate) *dualProtocolWARPFixture {
	t.Helper()
	// Bind TCP first, then bind UDP on the exact same numeric port.
	var (
		tcpLn   net.Listener
		udpConn *net.UDPConn
		err     error
	)
	for range 10 {
		tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			break
		}
		_ = tcpLn.Close()
	}
	require.NoError(t, err)

	f := &dualProtocolWARPFixture{
		addr: M.SocksaddrFromNet(tcpLn.Addr()),
	}

	// Wrap UDP PacketConn so we can dynamically toggle UDP blackholing without rebinding.
	blackholePC := &toggleBlackholePacketConn{
		conn:         udpConn,
		udpBlackhole: &f.udpBlackhole,
	}
	tr := &quic.Transport{Conn: blackholePC}
	tr.SetSingleUse(true)

	h3TLS := &stdTLS.Config{
		Certificates: []stdTLS.Certificate{serverCert},
		ClientAuth:   stdTLS.RequireAnyClientCert,
		GetConfigForClient: func(chi *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
			f.mu.Lock()
			f.quicOffers = append(f.quicOffers, slices.Clone(chi.SupportedProtos))
			f.mu.Unlock()
			nextProtos := []string{"h3"}
			if f.h3Mode.Load() == 4 {
				nextProtos = []string{"h2"}
			}
			return &stdTLS.Config{
				Certificates: []stdTLS.Certificate{serverCert},
				ClientAuth:   stdTLS.RequireAnyClientCert,
				NextProtos:   nextProtos,
			}, nil
		},
	}
	h3Ln, err := tr.ListenEarly(h3TLS, &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 5 * time.Second,
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	// QUIC / WARP H3 accept loop
	wg.Go(func() {
		for {
			conn, acceptErr := h3Ln.Accept(context.Background())
			if acceptErr != nil {
				return
			}
			acceptNum := f.udpAccepts.Add(1)
			wg.Go(func() {
				defer conn.CloseWithError(0, "")
				mode := f.h3Mode.Load()
				if mode == 4 {
					// Incompatible ALPN negotiated; wait until client closes.
					<-conn.Context().Done()
					return
				}
				if mode == 5 && acceptNum == 1 {
					// Withhold HTTP/3 SETTINGS on connection 1 while keeping QUIC alive.
					<-conn.Context().Done()
					return
				}
				ctrl, openErr := conn.OpenUniStream()
				if openErr != nil {
					return
				}
				settings := map[uint64]uint64{}
				if mode != 1 {
					settings[0x33] = 1 // SETTINGS_H3_DATAGRAM
				}
				var ctrlWire []byte
				ctrlWire = appendQUICVarint(ctrlWire, 0x00)
				ctrlWire = append(ctrlWire, encodeH3SettingsFrame(settings)...)
				_, _ = ctrl.Write(ctrlWire)

				reqStream, streamErr := conn.AcceptStream(conn.Context())
				if streamErr != nil {
					return
				}
				r := std_bufio.NewReader(reqStream)
				fType, _, rErr := ReadVarint(r)
				if rErr != nil || fType != 0x01 {
					return
				}
				fLen, _, rErr := ReadVarint(r)
				if rErr != nil {
					return
				}
				_, _ = r.Discard(int(fLen))

				if mode == 2 {
					_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "")
					return
				}
				var respBlock []byte
				if mode == 3 {
					// :status 403 (literal with static name index 24)
					respBlock = []byte{0x00, 0x00, 0x5f, 0x09, 0x03, '4', '0', '3'}
				} else {
					// :status 200 (static index 25)
					respBlock = []byte{0x00, 0x00, 0xc0 | 25}
				}
				var respFrame []byte
				respFrame = appendQUICVarint(respFrame, 0x01)
				respFrame = appendQUICVarint(respFrame, uint64(len(respBlock)))
				respFrame = append(respFrame, respBlock...)
				_, _ = reqStream.Write(respFrame)
				if mode == 3 {
					_ = reqStream.Close()
				}
				<-conn.Context().Done()
			})
		}
	})

	// TCP / WARP H2 accept loop on the exact same IP + port
	wg.Go(func() {
		for {
			rawConn, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			f.tcpAccepts.Add(1)
			wg.Go(func() {
				defer rawConn.Close()
				tlsCfg := &stdTLS.Config{
					Certificates: []stdTLS.Certificate{serverCert},
					ClientAuth:   stdTLS.RequireAnyClientCert,
					GetConfigForClient: func(chi *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
						f.mu.Lock()
						f.tcpOffers = append(f.tcpOffers, slices.Clone(chi.SupportedProtos))
						f.mu.Unlock()
						cfg := &stdTLS.Config{
							Certificates: []stdTLS.Certificate{serverCert},
							ClientAuth:   stdTLS.RequireAnyClientCert,
						}
						if f.h2Mode.Load() == 2 {
							cfg.NextProtos = []string{"http/1.1"}
						}
						return cfg, nil
					},
				}
				tlsConn := stdTLS.Server(rawConn, tlsCfg)
				if hsErr := tlsConn.Handshake(); hsErr != nil {
					return
				}
				state := tlsConn.ConnectionState()
				br := std_bufio.NewReader(tlsConn)
				peek, peekErr := br.Peek(len(http2.ClientPreface))
				if peekErr != nil {
					return
				}
				if string(peek) != http2.ClientPreface {
					f.h1Requests.Add(1)
					return
				}
				_, _ = br.Discard(len(http2.ClientPreface))
				framer := http2.NewFramer(tlsConn, br)
				if err := framer.WriteSettings(); err != nil {
					return
				}
				decoder := hpack.NewDecoder(4096, nil)
				for {
					frame, fErr := framer.ReadFrame()
					if fErr != nil {
						return
					}
					switch fr := frame.(type) {
					case *http2.SettingsFrame:
						if !fr.IsAck() {
							_ = framer.WriteSettingsAck()
						}
					case *http2.HeadersFrame:
						fields, decErr := decoder.DecodeFull(fr.HeaderBlockFragment())
						if decErr != nil {
							return
						}
						f.h2Requests.Add(1)
						f.mu.Lock()
						f.h2Observed = append(f.h2Observed, observedH2Request{
							headers: fields,
							alpn:    state.NegotiatedProtocol,
							sni:     state.ServerName,
							hasCert: len(state.PeerCertificates) > 0,
						})
						f.mu.Unlock()
						status := "200"
						if f.h2Mode.Load() == 1 {
							status = "403"
						}
						var hdrBuf bytes.Buffer
						enc := hpack.NewEncoder(&hdrBuf)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
						_ = framer.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      fr.StreamID,
							BlockFragment: hdrBuf.Bytes(),
							EndHeaders:    true,
							EndStream:     status != "200",
						})
						if status != "200" {
							return
						}
					}
				}
			})
		}
	})

	t.Cleanup(func() {
		_ = h3Ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		_ = tcpLn.Close()
		wg.Wait()
	})
	return f
}

type toggleBlackholePacketConn struct {
	conn         net.PacketConn
	udpBlackhole *atomic.Bool
}

func (c *toggleBlackholePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.conn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.udpBlackhole.Load() {
			continue
		}
		return n, addr, nil
	}
}

func (c *toggleBlackholePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.conn.WriteTo(p, addr)
}

func (c *toggleBlackholePacketConn) Close() error {
	return c.conn.Close()
}

func (c *toggleBlackholePacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *toggleBlackholePacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *toggleBlackholePacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *toggleBlackholePacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func newTestWARPClient(t *testing.T, addr M.Socksaddr, serverPubHash []byte, clientCert stdTLS.Certificate, tlsOpts option.OutboundTLSOptions, disableFallback bool) *Client {
	t.Helper()
	if !tlsOpts.Enabled {
		tlsOpts.Enabled = true
	}
	if tlsOpts.ServerName == "" {
		tlsOpts.ServerName = "consumer-masque.cloudflareclient.com"
	}
	if len(tlsOpts.CertificatePublicKeySHA256) == 0 && len(serverPubHash) > 0 {
		tlsOpts.CertificatePublicKeySHA256 = [][]byte{serverPubHash}
	}
	client, err := NewClientWithTLS(
		t.Context(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port},
		tlsOpts,
		nil,
		ClientOptions{
			ClientCertificate: func() (*stdTLS.Certificate, error) {
				return &clientCert, nil
			},
			Authority:              "cloudflareaccess.com",
			Version:                3,
			DisableVersionFallback: disableFallback,
			TunnelMode:             TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func assertWARPH2ConnectHeaders(t *testing.T, obs observedH2Request) {
	t.Helper()
	hdrs := make(map[string]string, len(obs.headers))
	for _, hf := range obs.headers {
		hdrs[hf.Name] = hf.Value
	}
	require.Equal(t, stdHTTP.MethodConnect, hdrs[":method"])
	require.Equal(t, "cloudflareaccess.com:443", hdrs[":authority"])
	require.Equal(t, "cf-connect-ip", hdrs["cf-connect-proto"])
	require.Equal(t, "false", hdrs["pq-enabled"])
	require.NotContains(t, hdrs, ":protocol")
	require.NotContains(t, hdrs, ":path")
	require.NotContains(t, hdrs, "capsule-protocol")
	require.True(t, obs.hasCert)
}

func mustWARPTunnelRequest(t *testing.T) *ClientTunnelRequest {
	t.Helper()
	request, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	return request
}

func TestWARPSameEndpointHTTP3ToHTTP2Fallback(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	t.Run("udp_blackhole_falls_back_with_clean_alpn_and_backoff", func(t *testing.T) {
		fix := startDualProtocolWARPFixture(t, serverCert)
		fix.udpBlackhole.Store(true)

		client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		// Bound caller deadline to 1200ms so http3AttemptContext uses half (600ms) for the blackholed UDP attempt.
		ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
		defer cancel()

		stream, err := client.OpenTunnel(ctx, mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 := stream.(DatagramStream)
		require.False(t, isH3, "expected WARP HTTP/2 fallback stream")
		require.NoError(t, stream.Close())

		require.Equal(t, int32(1), fix.h2Requests.Load())
		require.Zero(t, fix.h1Requests.Load())
		fix.mu.Lock()
		require.Len(t, fix.tcpOffers, 1)
		require.Equal(t, []string{"h2"}, fix.tcpOffers[0], "WARP TCP fallback ClientHello must offer only h2")
		require.Len(t, fix.h2Observed, 1)
		assertWARPH2ConnectHeaders(t, fix.h2Observed[0])
		fix.mu.Unlock()

		// During http3Broken backoff, next OpenTunnel skips UDP completely and succeeds immediately on H2.
		fix.udpBlackhole.Store(false)
		udpBefore := fix.udpAccepts.Load()
		stream2, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 = stream2.(DatagramStream)
		require.False(t, isH3)
		require.NoError(t, stream2.Close())
		require.Equal(t, udpBefore, fix.udpAccepts.Load(), "must not attempt UDP while in http3Broken backoff")

		// Expiring backoff probes H3 again and clears http3Broken upon success.
		client.http3Broken.Store(time.Now().Add(-time.Second).UnixNano())
		stream3, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 = stream3.(DatagramStream)
		require.True(t, isH3, "expected H3 recovery after backoff expiry")
		require.NoError(t, stream3.Close())
		require.Zero(t, client.http3Broken.Load())
		require.Zero(t, client.http3Backoff.Load())
	})

	t.Run("explicit_alpn_policies", func(t *testing.T) {
		t.Run("dual_h3_h2_splits_singleton_per_leg", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.h3Mode.Store(1) // force H3 missing datagrams -> fallback to H2 after observing QUIC offer

			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{
				ALPN: []string{"h3", "h2"},
			}, false)
			stream, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
			require.NoError(t, err)
			_, isH3 := stream.(DatagramStream)
			require.False(t, isH3)
			require.NoError(t, stream.Close())

			fix.mu.Lock()
			require.NotEmpty(t, fix.quicOffers)
			require.Equal(t, []string{"h3"}, fix.quicOffers[0])
			require.NotEmpty(t, fix.tcpOffers)
			require.Equal(t, []string{"h2"}, fix.tcpOffers[0])
			fix.mu.Unlock()
		})

		t.Run("narrow_h2_rejects_incompatible_quic_alpn_and_falls_back_to_h2", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.h3Mode.Store(4) // QUIC server accepts "h2"

			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{
				ALPN: []string{"h2"},
			}, false)
			stream, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
			require.NoError(t, err)
			_, isH3 := stream.(DatagramStream)
			require.False(t, isH3)
			require.NoError(t, stream.Close())

			fix.mu.Lock()
			require.NotEmpty(t, fix.quicOffers)
			require.Equal(t, []string{"h2"}, fix.quicOffers[0])
			require.NotEmpty(t, fix.tcpOffers)
			require.Equal(t, []string{"h2"}, fix.tcpOffers[0])
			fix.mu.Unlock()
		})

		t.Run("narrow_h3_preserved_without_silently_adding_h2", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.h3Mode.Store(1) // H3 fails settings -> tries TCP with user's narrow ["h3"]

			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{
				ALPN: []string{"h3"},
			}, false)
			stream, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
			require.NoError(t, err)
			require.NoError(t, stream.Close())

			fix.mu.Lock()
			require.NotEmpty(t, fix.tcpOffers)
			require.Equal(t, []string{"h3"}, fix.tcpOffers[0], "must not silently inject h2 into narrow explicit ALPN")
			fix.mu.Unlock()
		})
	})

	t.Run("missing_h3_datagram_setting_falls_back_without_sticky_disable", func(t *testing.T) {
		fix := startDualProtocolWARPFixture(t, serverCert)
		fix.h3Mode.Store(1) // omit SETTINGS_H3_DATAGRAM

		client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		stream, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 := stream.(DatagramStream)
		require.False(t, isH3)
		require.NoError(t, stream.Close())
		require.False(t, client.http3ExtendedConnectUnsupported.Load(), "WARP missing datagram setting must not set sticky extended-connect bit")

		// Once H3 server enables datagrams and ResetConnections clears backoff, H3 recovers.
		fix.h3Mode.Store(0)
		client.ResetConnections()
		stream2, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 = stream2.(DatagramStream)
		require.True(t, isH3)
		require.NoError(t, stream2.Close())
	})

	t.Run("non_fallback_errors_make_zero_tcp_attempts", func(t *testing.T) {
		t.Run("strict_disable_version_fallback", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.udpBlackhole.Store(true)
			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, true)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			_, err := client.OpenTunnel(ctx, mustWARPTunnelRequest(t))
			require.Error(t, err)
			require.Zero(t, fix.tcpAccepts.Load())
		})

		t.Run("wrong_spki_pin_with_and_without_insecure", func(t *testing.T) {
			_, wrongPubHash := generateTestWARPCert(t)
			for _, insecure := range []bool{false, true} {
				fix := startDualProtocolWARPFixture(t, serverCert)
				client := newTestWARPClient(t, fix.addr, wrongPubHash, clientCert, option.OutboundTLSOptions{
					Insecure: insecure,
				}, false)
				_, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
				require.ErrorContains(t, err, "unrecognized peer certificate")
				require.Zero(t, fix.tcpAccepts.Load(), "wrong SPKI pin (insecure=%v) must not fall back to H2", insecure)
				require.Zero(t, client.http3Broken.Load())
			}
		})

		t.Run("http_non_200_status_no_fallback", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.h3Mode.Store(3) // 403
			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
			_, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
			require.Error(t, err)
			require.Zero(t, fix.tcpAccepts.Load())
			require.Zero(t, client.http3Broken.Load())
		})

		t.Run("caller_cancel_no_fallback", func(t *testing.T) {
			fix := startDualProtocolWARPFixture(t, serverCert)
			fix.udpBlackhole.Store(true)
			client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			// Parent expires before http3AttemptContext half-budget? Force explicit cancel:
			ctx2, cancel2 := context.WithCancel(t.Context())
			go func() {
				time.Sleep(50 * time.Millisecond)
				cancel2()
			}()
			_, err := client.OpenTunnel(ctx2, mustWARPTunnelRequest(t))
			require.ErrorIs(t, err, context.Canceled)
			require.Zero(t, fix.tcpAccepts.Load())
			_ = ctx
		})

		t.Run("warp_auth_alert_forms_never_classified_as_h3_unavailable", func(t *testing.T) {
			// Standard (non-WARP) bare tls.AlertError(49) retains ErrHTTP3Unavailable classification.
			require.ErrorIs(t, wrapHTTP3Error(stdTLS.AlertError(49)), ErrHTTP3Unavailable)

			// WARP wraps all three access_denied forms as errWARPAuthRejected before wrapHTTP3Error.
			for _, err := range []error{
				wrapWARPQUICAuthError(&quic.TransportError{ErrorCode: quicAlertAccessDeniedCode, Remote: true}),
				wrapWARPQUICAuthError(stdTLS.AlertError(49)),
				wrapWARPQUICAuthError(&net.OpError{Op: "remote error", Err: errors.New("tls: access denied")}),
			} {
				wrapped := wrapHTTP3Error(err)
				require.NotErrorIs(t, wrapped, ErrHTTP3Unavailable)
				require.ErrorContains(t, wrapped, "WARP authentication rejected")
			}
		})
	})

	t.Run("warp_h2_failure_never_falls_back_to_http1", func(t *testing.T) {
		for _, mode := range []struct {
			name   string
			h2Mode int32
		}{
			{"h2_403_rejected", 1},
			{"tcp_negotiates_http1_only", 2},
		} {
			t.Run(mode.name, func(t *testing.T) {
				fix := startDualProtocolWARPFixture(t, serverCert)
				fix.h3Mode.Store(1)
				fix.h2Mode.Store(mode.h2Mode)
				client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
				_, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
				require.Error(t, err)
				require.Zero(t, fix.h1Requests.Load(), "WARP must never fall back to HTTP/1")
			})
		}
	})

	t.Run("protocol_violation_retries_once_on_h3_then_falls_back_once_to_h2", func(t *testing.T) {
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = tcpLn.Close()
			_ = udpConn.Close()
		})

		// Serve H3 that always accepts + returns SETTINGS_H3_DATAGRAM, while client readResponse injects ProtocolViolation.
		tr := &quic.Transport{Conn: udpConn}
		tr.SetSingleUse(true)
		h3Ln, err := tr.ListenEarly(&stdTLS.Config{
			Certificates: []stdTLS.Certificate{serverCert},
			ClientAuth:   stdTLS.RequireAnyClientCert,
			NextProtos:   []string{"h3"},
		}, &quic.Config{EnableDatagrams: true})
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = h3Ln.Close()
			_ = tr.Close()
		})

		var h3Conns, h2Reqs atomic.Int32
		go func() {
			for {
				conn, aErr := h3Ln.Accept(context.Background())
				if aErr != nil {
					return
				}
				h3Conns.Add(1)
				go func() {
					defer conn.CloseWithError(0, "")
					ctrl, _ := conn.OpenUniStream()
					if ctrl != nil {
						var b []byte
						b = appendQUICVarint(b, 0x00)
						b = append(b, encodeH3SettingsFrame(map[uint64]uint64{0x33: 1})...)
						_, _ = ctrl.Write(b)
					}
					<-conn.Context().Done()
				}()
			}
		}()

		go func() {
			for {
				raw, aErr := tcpLn.Accept()
				if aErr != nil {
					return
				}
				go func() {
					defer raw.Close()
					tlsConn := stdTLS.Server(raw, &stdTLS.Config{
						Certificates: []stdTLS.Certificate{serverCert},
						ClientAuth:   stdTLS.RequireAnyClientCert,
					})
					if tlsConn.Handshake() != nil {
						return
					}
					preface := make([]byte, len(http2.ClientPreface))
					if _, rErr := io.ReadFull(tlsConn, preface); rErr != nil {
						return
					}
					framer := http2.NewFramer(tlsConn, tlsConn)
					_ = framer.WriteSettings()
					for {
						fr, fErr := framer.ReadFrame()
						if fErr != nil {
							return
						}
						switch f := fr.(type) {
						case *http2.SettingsFrame:
							if !f.IsAck() {
								_ = framer.WriteSettingsAck()
							}
						case *http2.HeadersFrame:
							h2Reqs.Add(1)
							var hb bytes.Buffer
							enc := hpack.NewEncoder(&hb)
							_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
							_ = framer.WriteHeaders(http2.HeadersFrameParam{
								StreamID:      f.StreamID,
								BlockFragment: hb.Bytes(),
								EndHeaders:    true,
							})
						}
					}
				}()
			}
		}()

		addr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(port))
		client := newTestWARPClient(t, addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		var readCalls atomic.Int32
		client.http3.(*http3ClientImpl).readResponse = func(_ *http3.RequestStream) (*stdHTTP.Response, error) {
			readCalls.Add(1)
			return nil, &quic.TransportError{ErrorCode: quic.ProtocolViolation, Remote: true}
		}

		stream, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 := stream.(DatagramStream)
		require.False(t, isH3)
		require.NoError(t, stream.Close())
		require.Equal(t, int32(warpHTTP3MaxConnectAttempts), readCalls.Load())
		require.Equal(t, int32(warpHTTP3MaxConnectAttempts), h3Conns.Load())
		require.Equal(t, int32(1), h2Reqs.Load())
		require.Equal(t, int64(http3BrokenBackoffInitial), client.http3Backoff.Load(), "exhausted H3 retries must update outer backoff once")
	})

	t.Run("backoff_doubles_to_cap_and_reset_clears", func(t *testing.T) {
		addr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(1))
		_ = strconv.Itoa(1)
		client := newTestWARPClient(t, addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		expected := []time.Duration{
			5 * time.Second,
			10 * time.Second,
			20 * time.Second,
			40 * time.Second,
			80 * time.Second,
			160 * time.Second,
			5 * time.Minute,
			5 * time.Minute,
		}
		for _, want := range expected {
			client.markHTTP3Broken()
			require.Equal(t, int64(want), client.http3Backoff.Load())
			require.False(t, client.http3Available())
		}
		client.ResetConnections()
		require.Zero(t, client.http3Broken.Load())
		require.Zero(t, client.http3Backoff.Load())
		require.True(t, client.http3Available())
	})

	t.Run("reset_generation_blocks_stale_backoff_write", func(t *testing.T) {
		addr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(1))
		client := newTestWARPClient(t, addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		staleGen := client.http3ResetGeneration()
		client.ResetConnections()
		client.markHTTP3BrokenForGen(staleGen)
		client.markHTTP3ExtendedConnectUnsupportedForGen(staleGen)
		require.Zero(t, client.http3Broken.Load(), "stale attempt must not restore backoff after ResetConnections")
		require.Zero(t, client.http3Backoff.Load())
		require.False(t, client.http3ExtendedConnectUnsupported.Load())
		require.True(t, client.http3Available())

		currentGen := client.http3ResetGeneration()
		client.markHTTP3BrokenForGen(currentGen)
		require.False(t, client.http3Available())
	})

	t.Run("settings_timeout_evicts_stalled_quic_connection", func(t *testing.T) {
		fix := startDualProtocolWARPFixture(t, serverCert)
		fix.h3Mode.Store(5) // conn 1 withholds SETTINGS, conn 2 sends SETTINGS with EnableDatagrams=1

		client := newTestWARPClient(t, fix.addr, serverPubHash, clientCert, option.OutboundTLSOptions{}, false)
		ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
		defer cancel()

		// First open exhausts H3 fallback budget waiting for SETTINGS on conn 1 -> evicts conn 1 and falls back to H2.
		stream1, err := client.OpenTunnel(ctx, mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 := stream1.(DatagramStream)
		require.False(t, isH3)
		require.NoError(t, stream1.Close())
		require.Equal(t, int32(1), fix.udpAccepts.Load())

		// After backoff expires, next open MUST dial a fresh QUIC conn 2 (not reuse stalled conn 1) and succeed on H3.
		client.http3Broken.Store(time.Now().Add(-time.Second).UnixNano())
		stream2, err := client.OpenTunnel(t.Context(), mustWARPTunnelRequest(t))
		require.NoError(t, err)
		_, isH3 = stream2.(DatagramStream)
		require.True(t, isH3, "expected fresh QUIC conn 2 to succeed on H3 after stalled conn 1 was evicted")
		require.NoError(t, stream2.Close())
		require.Equal(t, int32(2), fix.udpAccepts.Load())
	})
}
