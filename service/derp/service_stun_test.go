//go:build with_tailscale

package derp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func writeSelfSignedDERPCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0o600))
	return certPath, keyPath
}

func allocateFreeDERPUDPPort(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, conn.Close())
	return port
}

func TestDERPSTUNListenerClosesOnScopeClose(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedDERPCert(t, dir)
	stunPort := allocateFreeDERPUDPPort(t)

	logger := log.NewNOPFactory().NewLogger("derp-test")
	svc, err := NewService(t.Context(), logger, "derp-in", option.DERPServiceOptions{
		ListenOptions: option.ListenOptions{
			Listen:     new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: 0,
		},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:         true,
				CertificatePath: certPath,
				KeyPath:         keyPath,
			},
		},
		ConfigPath: filepath.Join(dir, "derp.key"),
		STUN: &option.DERPSTUNListenOptions{
			Enabled: true,
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: stunPort,
			},
		},
	})
	require.NoError(t, err)

	scope := adapter.NewScope(t.Context(), logger)
	require.NoError(t, scope.Start("derp", svc, adapter.StartStateStart))
	require.NoError(t, scope.Close())

	rebind, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(stunPort)})
	require.NoError(t, err, "STUN UDP port must be released when DERP service scope closes")
	require.NoError(t, rebind.Close())
}
