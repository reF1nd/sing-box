package masque

import (
	"context"
	stdTLS "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestMASQUEServerTCPDirectScopeCloseInterruptsPendingConnections(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	cert := ts.TLS.Certificates[0]
	ts.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, ln.Close())

	parentCtx := service.ContextWith[adapter.NetworkManager](context.Background(), gsoTestNetworkManager{})
	rawEndpoint, err := NewServerEndpoint(parentCtx, nil, log.NewNOPFactory().Logger(), "masque-srv", option.MASQUEServerEndpointOptions{
		ListenOptions: option.ListenOptions{
			Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
			ListenPort: port,
		},
		Version: badoption.Listable[int]{1, 2},
		Address: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.200.0.1/24")},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: badoption.Listable[string]{string(certPEM)},
				Key:         badoption.Listable[string]{string(keyPEM)},
			},
		},
	})
	require.NoError(t, err)

	scope := adapter.NewScope(parentCtx, log.NewNOPFactory().Logger())
	require.NoError(t, rawEndpoint.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, rawEndpoint.Start(adapter.StartStateStart, scope))
	require.NoError(t, rawEndpoint.Start(adapter.StartStatePostStart, scope))
	t.Cleanup(func() { _ = scope.Close() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	// 1. Stalled TLS handshake.
	stalledTLS, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stalledTLS.Close() })

	// 2. Completed TLS handshake, then partial HTTP/1 request.
	tlsClient, err := stdTLS.Dial("tcp", addr, &stdTLS.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tlsClient.Close() })
	_, err = tlsClient.Write([]byte("GET /masque"))
	require.NoError(t, err)

	time.Sleep(30 * time.Millisecond)

	// Close scope directly WITHOUT canceling parentCtx.
	require.NoError(t, scope.Close())
	require.NoError(t, parentCtx.Err())

	for name, c := range map[string]net.Conn{
		"stalled_tls":  stalledTLS,
		"partial_http": tlsClient,
	} {
		require.NoError(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
		var b [1]byte
		_, readErr := c.Read(b[:])
		require.Error(t, readErr, "%s should observe peer close", name)
		if netErr, ok := readErr.(net.Error); ok && netErr.Timeout() {
			t.Fatalf("%s timed out waiting for peer close: %v", name, readErr)
		}
	}
}
