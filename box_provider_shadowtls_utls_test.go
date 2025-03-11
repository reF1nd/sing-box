//go:build with_utls

package box_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func generateTestClientCertPair(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "client.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM([]byte(certPEM)))
	return certPEM, keyPEM, pool
}

func TestProviderClashShadowTLSUTLSAndMTLS(t *testing.T) {
	tcpEchoAddr := startLocalTCPEcho(t)
	clientCertPEM, clientKeyPEM, clientCA := generateTestClientCertPair(t)
	handshake := startLocalTLSHandshakeServer(t, "utls.example.test", 0x0303, clientCA)

	ssPassword := "ss-utls-pw"
	stlsPassword := "stls-utls-pw"
	ssIn := option.Inbound{
		Type: C.TypeShadowsocks,
		Tag:  "ss-in-utls",
		Options: &option.ShadowsocksInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: freeLocalTCPPort(t),
			},
			Method:   "aes-128-gcm",
			Password: ssPassword,
		},
	}
	stlsV3Port := startLocalShadowTLSBackendBox(t, 3, stlsPassword, handshake.port, ssIn)

	indentPEM := func(raw string) string {
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		for i, line := range lines {
			lines[i] = "        " + line
		}
		return strings.Join(lines, "\n")
	}

	subPath := filepath.Join(t.TempDir(), "utls.yaml")
	yamlContent := fmt.Sprintf(`
proxies:
  - name: ss-v3-utls
    type: ss
    server: 127.0.0.1
    port: %d
    cipher: aes-128-gcm
    password: %q
    client-fingerprint: chrome
    plugin: shadow-tls
    plugin-opts:
      host: utls.example.test
      password: %q
      version: 3
      fingerprint: %q
      certificate: |
%s
      private-key: |
%s
`, stlsV3Port, ssPassword, stlsPassword, handshake.certPinSHA256, indentPEM(clientCertPEM), indentPEM(clientKeyPEM))
	require.NoError(t, os.WriteFile(subPath, []byte(yamlContent), 0o600))

	ctx := include.Context(t.Context())
	clientOpts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(`{
		"log": {"disabled": true},
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "selector", "tag": "select", "providers": ["sub"]}
		],
		"providers": [
			{"type": "local", "tag": "sub", "path": %q}
		]
	}`, subPath)))
	require.NoError(t, err)

	clientBox, err := box.New(box.Options{Context: ctx, Options: clientOpts})
	require.NoError(t, err)
	require.NoError(t, clientBox.Start())
	defer clientBox.Close()

	outMgr := service.FromContext[adapter.OutboundManager](ctx)
	ob, ok := outMgr.Outbound("sub/ss-v3-utls")
	require.True(t, ok)

	dialCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := ob.DialContext(dialCtx, N.NetworkTCP, tcpEchoAddr)
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("hello-utls-mtls"))
	require.NoError(t, err)
	reply := make([]byte, len("hello-utls-mtls"))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "hello-utls-mtls", string(reply))

	var result localTLSHandshakeResult
	select {
	case result = <-handshake.handshakes:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for local TLS handshake server to finish mTLS handshake")
	}
	require.NoError(t, result.err, "local TLS handshake server failed mTLS handshake")
	require.GreaterOrEqual(t, result.clientCertSeen, 1, "local TLS handshake server must observe mTLS client certificate via uTLS (tls version=0x%x)", result.version)

	handshake.mu.Lock()
	seen := handshake.clientCertSeen
	handshake.mu.Unlock()
	require.GreaterOrEqual(t, seen, 1, "local TLS handshake server must observe mTLS client certificate via uTLS")
}
