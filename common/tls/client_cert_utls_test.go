//go:build with_utls

package tls

import (
	"crypto/ecdsa"
	stdTLS "crypto/tls"
	"crypto/x509"
	"net"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestUTLSClientDynamicClientCertificateMTLSAndPin(t *testing.T) {
	serverCert, serverPubHash := generateTestECDSACert(t, "warp.example")
	clientCert, _ := generateTestECDSACert(t, "")

	var providerCalls atomic.Int32
	cfg, err := NewClientWithOptions(ClientOptions{
		Context:       t.Context(),
		Logger:        logger.NOP(),
		ServerAddress: "127.0.0.1",
		Options: option.OutboundTLSOptions{
			Enabled:                    true,
			ServerName:                 "consumer-masque.cloudflareclient.com",
			ALPN:                       []string{"h2"},
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
			UTLS: &option.OutboundUTLSOptions{
				Enabled:     true,
				Fingerprint: "chrome",
			},
		},
		ClientCertificate: func() (*stdTLS.Certificate, error) {
			providerCalls.Add(1)
			return &clientCert, nil
		},
	})
	require.NoError(t, err)

	cloned := cfg.Clone()
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	var observedPeerCert *x509.Certificate
	var observedProtos []string
	serverErrCh := make(chan error, 1)
	go func() {
		srv := stdTLS.Server(serverSide, &stdTLS.Config{
			Certificates:           []stdTLS.Certificate{serverCert},
			ClientAuth:             stdTLS.RequireAnyClientCert,
			SessionTicketsDisabled: true,
			GetConfigForClient: func(info *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
				observedProtos = append([]string(nil), info.SupportedProtos...)
				return nil, nil
			},
		})
		err := srv.HandshakeContext(t.Context())
		if err == nil {
			state := srv.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				observedPeerCert = state.PeerCertificates[0]
			}
		}
		serverErrCh <- err
	}()

	cliConn, err := cloned.Client(clientSide)
	require.NoError(t, err)
	require.NoError(t, cliConn.HandshakeContext(t.Context()))
	require.NoError(t, <-serverErrCh)

	require.Equal(t, int32(1), providerCalls.Load())
	require.Contains(t, observedProtos, "h2")
	require.NotNil(t, observedPeerCert)
	require.True(t, observedPeerCert.PublicKey.(*ecdsa.PublicKey).Equal(clientCert.Leaf.PublicKey))
}
