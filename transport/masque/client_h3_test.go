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
	"strconv"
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

func TestRequestedStaticAddressRejectionOverHTTP3DoesNotFallbackToHTTP2(t *testing.T) {
	for _, tc := range []struct {
		name         string
		finishStream bool
	}{
		{name: "peer_keeps_stream_open", finishStream: false},
		{name: "peer_finishes_stream_after_rejection", finishStream: true},
	} {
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
					br := std_bufio.NewReader(r.Body)
					capsuleType, _, readErr := transportHTTP.ReadVarint(br)
					if readErr != nil || capsuleType != capsuleTypeAddressRequest {
						return
					}
					length, _, readErr := transportHTTP.ReadVarint(br)
					if readErr != nil {
						return
					}
					payload := make([]byte, int(length))
					if _, readErr = io.ReadFull(br, payload); readErr != nil {
						return
					}
					assignCap := newAddressCapsule(capsuleTypeAddressAssign, []AssignedAddress{
						{RequestID: 0, Prefix: netip.MustParsePrefix("10.80.1.2/32")},
						{RequestID: 1, Prefix: netip.MustParsePrefix("0.0.0.0/32")},
					})
					_, _ = w.Write(assignCap.Bytes())
					assignCap.Release()
					w.(http.Flusher).Flush()
					if tc.finishStream {
						return
					}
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
				Handler:     &testClientHandler{},
			})
			require.NoError(t, err)
			client.Start()
			defer client.Close()

			waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = client.WaitReady(waitCtx)
			require.ErrorContains(t, err, "rejected requested address 10.80.1.8")

			// Wait for retry after 1s backoff: must stay on HTTP/3 and never fall back to HTTP/2.
			require.Eventually(t, func() bool {
				return h3Reqs.Load() >= 2
			}, 5*time.Second, 50*time.Millisecond)
			require.Zero(t, h2Reqs.Load(), "business address rejection must not trigger HTTP/3 -> HTTP/2 fallback")
		})
	}
}
