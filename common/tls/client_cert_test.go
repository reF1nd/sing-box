package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func generateTestECDSACert(t *testing.T, dnsName string) (stdTLS.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if dnsName != "" {
		tmpl.DNSNames = []string{dnsName}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	sum := sha256.Sum256(spki)
	return stdTLS.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, sum[:]
}

func TestSTDClientDynamicClientCertificatePreservedAcrossClone(t *testing.T) {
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
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
		},
		ClientCertificate: func() (*stdTLS.Certificate, error) {
			providerCalls.Add(1)
			return &clientCert, nil
		},
	})
	require.NoError(t, err)

	cloned := cfg.Clone()
	cloned.SetServerName("zt-masque.cloudflareclient.com")
	cloned.SetNextProtos([]string{"h2"})

	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	var observedPeerCert *x509.Certificate
	var observedSNI string
	serverErrCh := make(chan error, 1)
	go func() {
		srv := stdTLS.Server(serverSide, &stdTLS.Config{
			Certificates:           []stdTLS.Certificate{serverCert},
			ClientAuth:             stdTLS.RequireAnyClientCert,
			SessionTicketsDisabled: true,
		})
		err := srv.HandshakeContext(t.Context())
		if err == nil {
			state := srv.ConnectionState()
			observedSNI = state.ServerName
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
	require.Equal(t, "zt-masque.cloudflareclient.com", observedSNI)
	require.NotNil(t, observedPeerCert)
	require.True(t, observedPeerCert.PublicKey.(*ecdsa.PublicKey).Equal(clientCert.Leaf.PublicKey))
}

func TestDynamicClientCertificateConflictsAndUnsupportedEngines(t *testing.T) {
	provider := func() (*stdTLS.Certificate, error) { return nil, nil }

	_, err := NewClientWithOptions(ClientOptions{
		Context:       t.Context(),
		Logger:        logger.NOP(),
		ServerAddress: "example.com",
		Options: option.OutboundTLSOptions{
			Enabled:           true,
			ClientCertificate: []string{"cert"},
		},
		ClientCertificate: provider,
	})
	require.ErrorContains(t, err, "conflicts")

	for _, engine := range []string{C.TLSEngineApple, C.TLSEngineWindows} {
		_, err = NewClientWithOptions(ClientOptions{
			Context:       t.Context(),
			Logger:        logger.NOP(),
			ServerAddress: "example.com",
			Options: option.OutboundTLSOptions{
				Enabled: true,
				Engine:  engine,
			},
			ClientCertificate: provider,
		})
		require.ErrorContains(t, err, "unsupported")
	}

	_, err = NewClientWithOptions(ClientOptions{
		Context:       t.Context(),
		Logger:        logger.NOP(),
		ServerAddress: "example.com",
		Options: option.OutboundTLSOptions{
			Enabled: true,
			Reality: &option.OutboundRealityOptions{Enabled: true},
		},
		ClientCertificate: provider,
	})
	require.ErrorContains(t, err, "reality")
}
