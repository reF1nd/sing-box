//go:build with_quic

package route

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type fixedErrorDialer struct {
	N.Dialer
	err error
}

func (d fixedErrorDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, d.err
}

func (d fixedErrorDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}

func TestResolvedChainNotifiesQUICDialFailure(t *testing.T) {
	tlsAccessDenied := &quic.TransportError{
		Remote:    true,
		ErrorCode: 0x100 + 49,
	}

	for _, tc := range []struct {
		name      string
		addresses []netip.Addr
	}{
		{name: "direct"},
		{name: "resolved-serial", addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener := new(failureListenerGroup)
			metadata := adapter.InboundContext{
				Destination:          M.ParseSocksaddr("example.com:443"),
				DestinationAddresses: tc.addresses,
				OutboundChain:        []adapter.Outbound{listener},
			}
			manager := NewConnectionManager(t.Context(), logger.NOP())

			conn, peer := net.Pipe()
			defer peer.Close()
			manager.NewConnection(t.Context(), fixedErrorDialer{err: tlsAccessDenied}, conn, metadata, nil)
			require.Equal(t, 1, listener.calls)

			manager.NewPacketConnection(t.Context(), fixedErrorDialer{err: tlsAccessDenied}, &quicClosePacketConn{}, metadata, nil)
			require.Equal(t, 2, listener.calls)

			connectMetadata := metadata
			connectMetadata.UDPConnect = true
			manager.NewPacketConnection(t.Context(), fixedErrorDialer{err: tlsAccessDenied}, &quicClosePacketConn{}, connectMetadata, nil)
			require.Equal(t, 3, listener.calls)

			// Graceful QUIC / HTTP/3 closure must not trigger a health check.
			gracefulErrs := []error{
				&quic.TransportError{Remote: true, ErrorCode: quic.NoError},
				&quic.ApplicationError{Remote: true, ErrorCode: 0},
				&http3.Error{Remote: false, ErrorCode: 0},
				&http3.Error{Remote: true, ErrorCode: http3.ErrCodeNoError},
			}
			for _, err := range gracefulErrs {
				conn, peer := net.Pipe()
				manager.NewConnection(t.Context(), fixedErrorDialer{err: err}, conn, metadata, nil)
				peer.Close()
				manager.NewPacketConnection(t.Context(), fixedErrorDialer{err: err}, &quicClosePacketConn{}, metadata, nil)
				manager.NewPacketConnection(t.Context(), fixedErrorDialer{err: err}, &quicClosePacketConn{}, connectMetadata, nil)
			}
			require.Equal(t, 3, listener.calls)

			// Canceled context must not trigger a health check even on QUIC TLS alert.
			canceledCtx, cancel := context.WithCancel(t.Context())
			cancel()
			conn2, peer2 := net.Pipe()
			defer peer2.Close()
			manager.NewConnection(canceledCtx, fixedErrorDialer{err: tlsAccessDenied}, conn2, metadata, nil)
			require.Equal(t, 3, listener.calls)
		})
	}
}

func TestResolvedChainIgnoresHTTP3ResetConnection(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{http3.NextProtoH3},
	}

	serverPacketConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0})
	require.NoError(t, err)
	defer serverPacketConn.Close()

	connectReceived := make(chan struct{}, 1)
	releaseHandler := make(chan struct{})
	defer close(releaseHandler)
	h3Server := &http3.Server{
		TLSConfig: serverTLS,
		Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				select {
				case connectReceived <- struct{}{}:
				default:
				}
				select {
				case <-releaseHandler:
				case <-r.Context().Done():
				}
			}
		}),
	}
	defer h3Server.Close()
	go func() {
		_ = h3Server.Serve(serverPacketConn)
	}()

	clientPacketConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0})
	require.NoError(t, err)
	defer clientPacketConn.Close()

	transport := &http3.Transport{}
	defer transport.Close()

	quicConn, err := quic.Dial(t.Context(), clientPacketConn, serverPacketConn.LocalAddr(), &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, nil)
	require.NoError(t, err)
	defer quicConn.CloseWithError(0, "")

	clientConn := transport.NewClientConn(quicConn)
	stream, err := clientConn.OpenRequestStream(t.Context())
	require.NoError(t, err)
	err = stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: "example.com:443"},
		Host:   "example.com:443",
		Header: make(http.Header),
	})
	require.NoError(t, err)

	select {
	case <-connectReceived:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for HTTP/3 CONNECT")
	}

	// Simulate http3ClientImpl.ResetConnection() closing the QUIC connection with code 0.
	err = quicConn.CloseWithError(0, "")
	require.NoError(t, err)

	_, resetErr := stream.ReadResponse()
	require.Error(t, resetErr)
	if h3Err, ok := errors.AsType[*http3.Error](resetErr); ok {
		require.Equal(t, http3.ErrCode(0), h3Err.ErrorCode)
	} else {
		appErr, ok := errors.AsType[*quic.ApplicationError](resetErr)
		require.True(t, ok, "expected *http3.Error or *quic.ApplicationError from reset, got %T: %v", resetErr, resetErr)
		require.Equal(t, quic.ApplicationErrorCode(0), appErr.ErrorCode)
	}

	listener := new(failureListenerGroup)
	metadata := adapter.InboundContext{
		Destination:          M.ParseSocksaddr("example.com:443"),
		DestinationAddresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")},
		OutboundChain:        []adapter.Outbound{listener},
	}
	manager := NewConnectionManager(t.Context(), logger.NOP())
	conn, peer := net.Pipe()
	defer peer.Close()
	manager.NewConnection(t.Context(), fixedErrorDialer{err: resetErr}, conn, metadata, nil)
	require.Equal(t, 0, listener.calls)
}
