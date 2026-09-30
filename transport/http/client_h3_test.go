//go:build with_quic

package http

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	stdHTTP "net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestHTTP3TransportErrorClassification(t *testing.T) {
	for _, testCase := range []struct {
		name     string
		err      error
		fallback bool
	}{
		{"handshake_timeout", &quic.HandshakeTimeoutError{}, true},
		{"idle_timeout", &quic.IdleTimeoutError{}, true},
		{"connection_reset", &quic.StatelessResetError{}, true},
		{"connect_eof", io.EOF, true},
		{"no_h3_alpn", &quic.TransportError{ErrorCode: 0x178}, true},
		{"bad_certificate", &quic.TransportError{ErrorCode: 0x12a}, false},
		{"certificate_verification", &tls.CertificateVerificationError{Err: errors.New("untrusted")}, false},
		{"canceled", context.Canceled, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			err := wrapHTTP3Error(testCase.err)
			require.Equal(t, testCase.fallback, errors.Is(err, ErrHTTP3Unavailable))
			require.ErrorIs(t, err, testCase.err)
		})
	}
}

func TestHTTP3DatagramSessionErrorClassification(t *testing.T) {
	serverStream := &datagramStream{}
	require.NotErrorIs(t, serverStream.wrapError(&quic.IdleTimeoutError{}), ErrHTTP3Unavailable)

	stream := &datagramStream{clientErrors: true}
	streamError := &quic.StreamError{ErrorCode: 0, Remote: false}
	require.NotErrorIs(t, stream.wrapError(streamError), ErrHTTP3Unavailable)
	require.ErrorIs(t, stream.wrapError(&quic.IdleTimeoutError{}), ErrHTTP3Unavailable)
	require.ErrorIs(t, stream.wrapError(&quic.ApplicationError{Remote: true}), ErrHTTP3Unavailable)
	require.NotErrorIs(t, stream.wrapError(context.Canceled), ErrHTTP3Unavailable)
	require.NotErrorIs(t, stream.wrapError(&quic.ApplicationError{Remote: false}), ErrHTTP3Unavailable)
	stream.closed.Store(true)
	require.NotErrorIs(t, stream.wrapError(io.ErrUnexpectedEOF), ErrHTTP3Unavailable)
}

func TestHTTP3CongestionNoneBypassPolicy(t *testing.T) {
	certificateServer := httptest.NewTLSServer(nil)
	tlsConfig := certificateServer.TLS.Clone()
	certificateServer.Close()
	tlsConfig.NextProtos = []string{http3.NextProtoH3}

	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { socket.Close() })

	listener, err := quic.ListenEarly(socket, tlsConfig, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	server := &http3.Server{
		EnableDatagrams: true,
		Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
			writer.WriteHeader(stdHTTP.StatusOK)
			writer.(stdHTTP.Flusher).Flush()
			<-request.Context().Done()
		}),
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = server.ServeListener(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-serverDone
	})

	address := M.SocksaddrFromNet(socket.LocalAddr())
	for _, tc := range []struct {
		name       string
		protocol   string
		congestion option.H3CongestionControl
		wantBypass bool
	}{
		{"connect_ip_none", "connect-ip", option.H3CongestionNone, true},
		{"custom_protocol_none", "example-ip", option.H3CongestionNone, true},
		{"connect_udp_none", connectUDPProtocol, option.H3CongestionNone, false},
		{"custom_protocol_cubic", "example-ip", option.H3CongestionCubic, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), N.SystemDialer,
				option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
				option.OutboundTLSOptions{Enabled: true, Insecure: true}, nil,
				ClientOptions{
					Version:                3,
					DisableVersionFallback: true,
					H3CongestionControl:    tc.congestion,
				})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stream, err := client.OpenTunnel(ctx, mustTestTunnelRequest(t, tc.protocol, "/"))
			require.NoError(t, err)
			defer stream.Close()

			h3Stream, ok := stream.(*datagramStream)
			require.True(t, ok)
			require.Equal(t, tc.wantBypass, h3Stream.bypassIPCongestion)
		})
	}
}

func TestHTTP3TunnelFailureFallback(t *testing.T) {
	for _, testCase := range []struct {
		mode      string
		algorithm option.H3CongestionControl
	}{
		{"before_response", ""},
		{"established", ""},
		{"authentication", ""},
		{"certificate", ""},
		{"before_response", "none"},
		{"established", "none"},
		{"authentication", "none"},
		{"certificate", "none"},
	} {
		t.Run(testCase.mode+"/"+string(testCase.algorithm), func(t *testing.T) {
			mode := testCase.mode
			certificateServer := httptest.NewTLSServer(nil)
			tlsConfig := certificateServer.TLS.Clone()
			certificateServer.Close()
			tlsConfig.NextProtos = []string{http3.NextProtoH3}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { socket.Close() })
			listener, err := quic.ListenEarly(socket, tlsConfig, &quic.Config{EnableDatagrams: true})
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })
			type connectionKey struct{}
			connections := make(chan *quic.Conn, 1)
			server := &http3.Server{
				EnableDatagrams: true,
				ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
					return context.WithValue(ctx, connectionKey{}, conn)
				},
				Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
					conn := request.Context().Value(connectionKey{}).(*quic.Conn)
					switch mode {
					case "before_response":
						conn.CloseWithError(0x102, "test connection failure")
					case "authentication":
						writer.WriteHeader(stdHTTP.StatusUnauthorized)
					default:
						writer.WriteHeader(stdHTTP.StatusOK)
						writer.(stdHTTP.Flusher).Flush()
						connections <- conn
						<-request.Context().Done()
					}
				}),
			}
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				server.ServeListener(listener)
			}()
			t.Cleanup(func() {
				server.Close()
				<-serverDone
			})
			address := M.SocksaddrFromNet(socket.LocalAddr())
			client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), N.SystemDialer,
				option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
				option.OutboundTLSOptions{Enabled: true, Insecure: mode != "certificate"}, nil,
				ClientOptions{Version: 3, H3CongestionControl: testCase.algorithm})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })
			tcp := &fallbackTestDialer{}
			client.http2 = nil
			client.http1Dialer = tcp
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			stream, err := client.OpenTunnel(ctx, mustTestTunnelRequest(t, "connect-ip", "/"))
			if mode == "authentication" || mode == "certificate" {
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrHTTP3Unavailable)
				require.Zero(t, tcp.calls)
				return
			}
			require.NoError(t, err)
			defer stream.Close()
			if mode == "established" {
				require.Zero(t, tcp.calls)
				var conn *quic.Conn
				select {
				case conn = <-connections:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				require.NoError(t, conn.CloseWithError(0x102, "test connection failure"))
				// MASQUE continuously reads capsules as well as datagrams. Reading
				// the closed stream also notifies its HTTP/3 datagram receiver.
				_, err = stream.Read(make([]byte, 1))
				require.ErrorIs(t, err, ErrHTTP3Unavailable)
				_, err = stream.(DatagramStream).ReceiveDatagram(ctx)
				require.ErrorIs(t, err, ErrHTTP3Unavailable)
				client.ReportTunnelError(err)
				nextStream, err := client.OpenTunnel(ctx, mustTestTunnelRequest(t, "connect-ip", "/"))
				require.NoError(t, err)
				nextStream.Close()
			}
			require.Equal(t, 1, tcp.calls)
		})
	}
}

type deadlineCaptureDialer struct {
	N.Dialer
	deadlineCh chan time.Time
}

func (d *deadlineCaptureDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		d.deadlineCh <- dl
	}
	return nil, errors.New("dial sentinel")
}

func TestHTTP3DialConnUsesSingleAttemptBudget(t *testing.T) {
	capture := &deadlineCaptureDialer{deadlineCh: make(chan time.Time, 1)}
	client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), capture,
		option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		option.OutboundTLSOptions{Enabled: true, Insecure: true}, nil,
		ClientOptions{Version: 3})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.http2 = nil
	client.http1Dialer = &fallbackTestDialer{}

	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	conn.Close()

	select {
	case gotDeadline := <-capture.deadlineCh:
		budget := gotDeadline.Sub(start)
		// openStream allocates min(C.TCPConnectTimeout, remaining/2) ≈ 4s.
		// dialConn must not halve it a second time down to ~2s.
		require.Greater(t, budget, 3*time.Second)
		require.Less(t, budget, 5*time.Second)
	default:
		t.Fatal("expected HTTP/3 dialer to receive a deadline")
	}
}

type blockingUDPDialer struct {
	N.Dialer
}

func (d *blockingUDPDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHTTP3TimeoutFallsBackWithRemainingDeadline(t *testing.T) {
	for _, tunnel := range []bool{true, false} {
		name := "CONNECT"
		if tunnel {
			name = "CONNECT-IP"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), &blockingUDPDialer{},
					option.ServerOptions{Server: "example.org", ServerPort: 443},
					option.OutboundTLSOptions{Enabled: true, Insecure: true}, nil,
					ClientOptions{Version: 3})
				require.NoError(t, err)
				t.Cleanup(func() { client.Close() })
				tcp := &fallbackTestDialer{}
				client.http2 = nil
				client.http1Dialer = tcp
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				started := time.Now()
				var conn io.ReadWriteCloser
				if tunnel {
					conn, err = client.OpenTunnel(ctx, mustTestTunnelRequest(t, "connect-ip", "/"))
				} else {
					conn, err = client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("example.net:80"))
				}
				require.NoError(t, err)
				defer conn.Close()
				require.Less(t, time.Since(started), 15*time.Second)
				require.NoError(t, ctx.Err())
				require.Equal(t, 1, tcp.calls)
				require.False(t, client.http3Available())
				_, err = conn.Write([]byte("echo"))
				require.NoError(t, err)
				response := make([]byte, 4)
				_, err = io.ReadFull(conn, response)
				require.NoError(t, err)
				require.Equal(t, "echo", string(response))
			})
		})
	}
}
