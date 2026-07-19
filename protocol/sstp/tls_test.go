package sstp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestClientEAPTLSInheritsPinAndCertificateServerName(t *testing.T) {
	ctx := context.Background()
	logger := log.NewNOPFactory().NewLogger("test")

	keyPEM, certPEM, err := boxTLS.GenerateCertificate(nil, nil, time.Now, "cert.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	keyPair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(keyPair.Certificate[0])
	require.NoError(t, err)
	pinSum := sha256.Sum256(leaf.Raw)
	pinHex := hex.EncodeToString(pinSum[:])

	outer := option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            "sni.example",
		CertificateServerName: "cert.example",
		CertificatePinSHA256:  pinHex,
	}
	inherited, err := clientEAPTLS(ctx, logger, "sni.example", outer, nil)
	require.NoError(t, err)
	require.Equal(t, "sni.example", inherited.ServerName)
	require.True(t, inherited.InsecureSkipVerify)
	require.NotNil(t, inherited.VerifyConnection)
	require.NoError(t, inherited.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}))

	outerCertOnly := option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            "sni.example",
		CertificateServerName: "cert.example",
		Certificate:           []string{string(certPEM)},
	}
	inheritedName, err := clientEAPTLS(ctx, logger, "sni.example", outerCertOnly, nil)
	require.NoError(t, err)
	require.Equal(t, "sni.example", inheritedName.ServerName)
	require.NotNil(t, inheritedName.VerifyPeerCertificate)
	require.NoError(t, inheritedName.VerifyPeerCertificate([][]byte{leaf.Raw}, nil))

	explicit, err := clientEAPTLS(ctx, logger, "sni.example", outer, &option.SSTPClientEAPTLSOptions{
		ServerName: "eap.example",
	})
	require.NoError(t, err)
	require.Equal(t, "eap.example", explicit.ServerName)
	require.False(t, explicit.InsecureSkipVerify)
	require.Nil(t, explicit.VerifyConnection)
	require.Nil(t, explicit.VerifyPeerCertificate)
}
