//go:build with_quic

package masque

import (
	std_bufio "bufio"
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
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
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func readH3TestCapsule(br *std_bufio.Reader) (uint64, []byte, error) {
	capsuleType, _, err := transportHTTP.ReadVarint(br)
	if err != nil {
		return 0, nil, err
	}
	length, _, err := transportHTTP.ReadVarint(br)
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, int(length))
	if _, err = io.ReadFull(br, payload); err != nil {
		return 0, nil, err
	}
	return capsuleType, payload, nil
}

func TestRequestedAddressFallbackAndRejectionOverHTTP3DoesNotFallbackToHTTP2(t *testing.T) {
	type scenario struct {
		name               string
		handler            func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, h3Reqs *atomic.Int32)
		expectReady        bool
		wantAddresses      []netip.Prefix
		expectReconnectsH3 bool
		wantErrContains    string
	}

	scenarios := []scenario{
		{
			name: "rejection_with_fallback_keeps_stream_open_and_becomes_ready",
			handler: func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, _ *atomic.Int32) {
				ct, _, err := readH3TestCapsule(br)
				if err != nil || ct != capsuleTypeAddressRequest {
					return
				}
				assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(assignCap.Bytes())
				assignCap.Release()
				w.(http.Flusher).Flush()
				_, _ = io.Copy(io.Discard, br)
			},
			expectReady:   true,
			wantAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")},
		},
		{
			name: "rejection_with_fallback_then_immediate_fin_stays_on_h3",
			handler: func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, _ *atomic.Int32) {
				ct, _, err := readH3TestCapsule(br)
				if err != nil || ct != capsuleTypeAddressRequest {
					return
				}
				assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(assignCap.Bytes())
				assignCap.Release()
				w.(http.Flusher).Flush()
				// Handler returns immediately -> quic-go closes stream with FIN + CancelRead(H3_NO_ERROR).
			},
			expectReconnectsH3: true,
		},
		{
			name: "strict_server_wildcard_retry_succeeds_over_h3",
			handler: func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, _ *atomic.Int32) {
				ct, _, err := readH3TestCapsule(br)
				if err != nil || ct != capsuleTypeAddressRequest {
					return
				}
				rej := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(rej.Bytes())
				rej.Release()
				w.(http.Flusher).Flush()

				ct2, payload2, err := readH3TestCapsule(br)
				if err != nil || ct2 != capsuleTypeAddressRequest {
					return
				}
				reqs, err := parseAddresses(payload2)
				if err != nil || len(reqs) != 1 || reqs[0].RequestID == 1 || !reqs[0].Prefix.Addr().IsUnspecified() {
					return
				}
				okCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: reqs[0].RequestID, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
				})
				_, _ = w.Write(okCap.Bytes())
				okCap.Release()
				w.(http.Flusher).Flush()
				_, _ = io.Copy(io.Discard, br)
			},
			expectReady:   true,
			wantAddresses: []netip.Prefix{netip.MustParsePrefix("10.80.1.9/32")},
		},
		{
			name: "double_rejection_fails_without_h2_fallback",
			handler: func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, _ *atomic.Int32) {
				ct, _, err := readH3TestCapsule(br)
				if err != nil || ct != capsuleTypeAddressRequest {
					return
				}
				rej1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(rej1.Bytes())
				rej1.Release()
				w.(http.Flusher).Flush()

				ct2, payload2, err := readH3TestCapsule(br)
				if err != nil || ct2 != capsuleTypeAddressRequest {
					return
				}
				reqs, err := parseAddresses(payload2)
				if err != nil || len(reqs) != 1 {
					return
				}
				rej2 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: reqs[0].RequestID, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(rej2.Bytes())
				rej2.Release()
				w.(http.Flusher).Flush()
				_, _ = io.Copy(io.Discard, br)
			},
			expectReconnectsH3: true,
			wantErrContains:    "no usable fallback address",
		},
		{
			name: "bare_rejection_then_immediate_fin_does_not_fallback_to_h2",
			handler: func(w http.ResponseWriter, r *http.Request, br *std_bufio.Reader, _ *atomic.Int32) {
				ct, _, err := readH3TestCapsule(br)
				if err != nil || ct != capsuleTypeAddressRequest {
					return
				}
				rej1 := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
					{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
				})
				_, _ = w.Write(rej1.Bytes())
				rej1.Release()
				w.(http.Flusher).Flush()
				// Return immediately so the client's wildcard retry / next read hits H3 FIN/H3_NO_ERROR.
			},
			expectReconnectsH3: true,
		},
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			serverCert, _ := generateTestCert(t)

			tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { tcpLn.Close() })
			port := tcpLn.Addr().(*net.TCPAddr).Port

			udpConn, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			require.NoError(t, err)
			t.Cleanup(func() { udpConn.Close() })

			var h3Reqs, h2Reqs atomic.Int32
			h3Listener, err := quic.ListenEarly(udpConn, &stdTLS.Config{
				Certificates: []stdTLS.Certificate{serverCert},
				NextProtos:   []string{http3.NextProtoH3},
			}, &quic.Config{EnableDatagrams: true})
			require.NoError(t, err)
			t.Cleanup(func() { h3Listener.Close() })

			h3Srv := &http3.Server{
				EnableDatagrams: true,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					h3Reqs.Add(1)
					w.Header().Set("Capsule-Protocol", "?1")
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					tc.handler(w, r, std_bufio.NewReader(r.Body), &h3Reqs)
				}),
			}
			h3Done := make(chan struct{})
			go func() {
				defer close(h3Done)
				_ = h3Srv.ServeListener(h3Listener)
			}()
			t.Cleanup(func() {
				_ = h3Srv.Close()
				<-h3Done
			})

			h2Srv := &http.Server{
				TLSConfig: &stdTLS.Config{
					Certificates: []stdTLS.Certificate{serverCert},
					NextProtos:   []string{"h2", "http/1.1"},
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					h2Reqs.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
				}),
			}
			go func() {
				_ = h2Srv.ServeTLS(tcpLn, "", "")
			}()
			t.Cleanup(func() { _ = h2Srv.Close() })

			httpClient, err := transportHTTP.NewClientWithTLS(
				t.Context(),
				log.NewNOPFactory().Logger(),
				N.SystemDialer,
				option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)},
				option.OutboundTLSOptions{Enabled: true, ServerName: "example.org", Insecure: true},
				nil,
				transportHTTP.ClientOptions{
					Version:                3,
					DisableVersionFallback: false,
				},
			)
			require.NoError(t, err)

			var cfgMu sync.Mutex
			var lastCfg Configuration
			client, err := NewClient(ClientOptions{
				Context:     t.Context(),
				Logger:      logger.NOP(),
				HTTPClient:  httpClient,
				Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
				AddressMode: AddressModeRequest,
				Handler: &testClientHandler{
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
			defer client.Close()

			if tc.expectReady {
				waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				require.NoError(t, client.WaitReady(waitCtx))
				cfgMu.Lock()
				require.Equal(t, tc.wantAddresses, lastCfg.Address)
				cfgMu.Unlock()
				require.Zero(t, h2Reqs.Load(), "successful request fallback over H3 must not hit H2")
				return
			}

			if tc.wantErrContains != "" {
				waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				err = client.WaitReady(waitCtx)
				require.ErrorContains(t, err, tc.wantErrContains)
			}

			if tc.expectReconnectsH3 {
				require.Eventually(t, func() bool {
					return h3Reqs.Load() >= 2
				}, 5*time.Second, 50*time.Millisecond)
				require.Zero(t, h2Reqs.Load(), "rejection / normal close after rejection must not trigger HTTP/3 -> HTTP/2 fallback")
			}
		})
	}
}

type capturingEarlyListener struct {
	*quic.EarlyListener
	firstConn chan *quic.Conn
}

func (l *capturingEarlyListener) Accept(ctx context.Context) (*quic.Conn, error) {
	conn, err := l.EarlyListener.Accept(ctx)
	if err == nil {
		select {
		case l.firstConn <- conn:
		default:
		}
	}
	return conn, err
}

func TestRequestedAddressWildcardSuccessThenConnectionCloseAllowsHTTP2Fallback(t *testing.T) {
	serverCert, _ := generateTestCert(t)

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { tcpLn.Close() })
	port := tcpLn.Addr().(*net.TCPAddr).Port

	udpConn, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	require.NoError(t, err)
	t.Cleanup(func() { udpConn.Close() })

	var h2Reqs atomic.Int32
	readyCh := make(chan struct{}, 1)
	firstConnCh := make(chan *quic.Conn, 1)

	rawH3Listener, err := quic.ListenEarly(udpConn, &stdTLS.Config{
		Certificates: []stdTLS.Certificate{serverCert},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { rawH3Listener.Close() })
	h3Listener := &capturingEarlyListener{
		EarlyListener: rawH3Listener,
		firstConn:     firstConnCh,
	}

	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			br := std_bufio.NewReader(r.Body)
			ct, _, rErr := readH3TestCapsule(br)
			if rErr != nil || ct != capsuleTypeAddressRequest {
				return
			}
			// Reject primary with no fallback -> triggers wildcard retry.
			rej := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
			})
			_, _ = w.Write(rej.Bytes())
			rej.Release()
			w.(http.Flusher).Flush()

			ct2, payload2, rErr := readH3TestCapsule(br)
			if rErr != nil || ct2 != capsuleTypeAddressRequest {
				return
			}
			reqs, rErr := parseAddresses(payload2)
			if rErr != nil || len(reqs) != 1 {
				return
			}
			okCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
				{RequestID: reqs[0].RequestID, Prefix: netip.MustParsePrefix("10.80.1.9/32")},
			})
			_, _ = w.Write(okCap.Bytes())
			okCap.Release()
			w.(http.Flusher).Flush()

			_, _ = io.Copy(io.Discard, br)
		}),
	}
	h3Done := make(chan struct{})
	go func() {
		defer close(h3Done)
		_ = h3Srv.ServeListener(h3Listener)
	}()
	t.Cleanup(func() {
		_ = h3Srv.Close()
		<-h3Done
	})

	h2Srv := &http.Server{
		TLSConfig: &stdTLS.Config{
			Certificates: []stdTLS.Certificate{serverCert},
			NextProtos:   []string{"h2", "http/1.1"},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h2Reqs.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	}
	go func() {
		_ = h2Srv.ServeTLS(tcpLn, "", "")
	}()
	t.Cleanup(func() { _ = h2Srv.Close() })

	httpClient, err := transportHTTP.NewClientWithTLS(
		t.Context(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)},
		option.OutboundTLSOptions{Enabled: true, ServerName: "example.org", Insecure: true},
		nil,
		transportHTTP.ClientOptions{
			Version:                3,
			DisableVersionFallback: false,
		},
	)
	require.NoError(t, err)

	client, err := NewClient(ClientOptions{
		Context:     t.Context(),
		Logger:      logger.NOP(),
		HTTPClient:  httpClient,
		Address:     []netip.Prefix{netip.MustParsePrefix("10.80.1.8/24")},
		AddressMode: AddressModeRequest,
		Handler: &testClientHandler{
			updateFn: func(Configuration) error {
				select {
				case readyCh <- struct{}{}:
				default:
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
	<-readyCh

	// Close ONLY the active QUIC connection with connection-level H3_NO_ERROR while keeping the H3
	// listener and server alive, isolating connection-level error classification from H3 redial failure.
	var firstConn *quic.Conn
	select {
	case firstConn = <-firstConnCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected accepted QUIC connection")
	}
	require.NoError(t, firstConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "server shutdown"))

	require.Eventually(t, func() bool {
		return h2Reqs.Load() >= 1
	}, 5*time.Second, 50*time.Millisecond, "connection-level H3 close after wildcard success must allow H2 fallback")
}
