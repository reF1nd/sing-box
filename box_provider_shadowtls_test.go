package box_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	snellprotocol "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type localTLSHandshakeResult struct {
	err            error
	version        uint16
	clientCertSeen int
}

type localTLSHandshakeCapture struct {
	port           uint16
	certPEM        string
	certPinSHA256  string
	mu             sync.Mutex
	serverNames    []string
	clientALPNs    [][]string
	clientCertSeen int
	handshakes     chan localTLSHandshakeResult
}

func startLocalTLSHandshakeServer(t *testing.T, dnsName string, minVersion uint16, clientCA *x509.CertPool) *localTLSHandshakeCapture {
	t.Helper()
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	capture := &localTLSHandshakeCapture{
		certPEM:       certPEM,
		certPinSHA256: hex.EncodeToString(sum[:]),
		handshakes:    make(chan localTLSHandshakeResult, 16),
	}
	tlsCfg := &stdTLS.Config{
		Certificates: []stdTLS.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		MinVersion:   minVersion,
		NextProtos:   []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
			capture.mu.Lock()
			capture.serverNames = append(capture.serverNames, hello.ServerName)
			capture.clientALPNs = append(capture.clientALPNs, append([]string(nil), hello.SupportedProtos...))
			capture.mu.Unlock()
			return nil, nil
		},
	}
	if clientCA != nil {
		tlsCfg.ClientCAs = clientCA
		tlsCfg.ClientAuth = stdTLS.RequireAndVerifyClientCert
		tlsCfg.SessionTicketsDisabled = true
	}

	ln, err := stdTLS.Listen("tcp", "127.0.0.1:0", tlsCfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	capture.port = uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tlsConn := c.(*stdTLS.Conn)
				hsErr := tlsConn.Handshake()
				var state stdTLS.ConnectionState
				clientCerts := 0
				if hsErr == nil {
					state = tlsConn.ConnectionState()
					clientCerts = len(state.PeerCertificates)
					if clientCerts > 0 {
						capture.mu.Lock()
						capture.clientCertSeen++
						capture.mu.Unlock()
					}
				}
				select {
				case capture.handshakes <- localTLSHandshakeResult{
					err:            hsErr,
					version:        state.Version,
					clientCertSeen: clientCerts,
				}:
				default:
				}
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
			}(conn)
		}
	}()
	return capture
}

func startLocalTCPEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return M.SocksaddrFromNet(ln.Addr())
}

func startLocalUDPEcho(t *testing.T) M.Socksaddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return M.SocksaddrFromNet(pc.LocalAddr())
}

func freeLocalTCPPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, ln.Close())
	return port
}

func startLocalShadowTLSBackendBox(t *testing.T, stlsVersion int, stlsPassword string, handshakePort uint16, backendInbound option.Inbound) uint16 {
	t.Helper()
	stlsPort := freeLocalTCPPort(t)
	ctx := include.Context(t.Context())
	stlsInOpts := &option.ShadowTLSInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: stlsPort,
			Detour:     backendInbound.Tag,
		},
		Handshake: option.ShadowTLSHandshakeOptions{
			ServerOptions: option.ServerOptions{
				Server:     "127.0.0.1",
				ServerPort: handshakePort,
			},
		},
		Version:  stlsVersion,
		Password: stlsPassword,
	}
	if stlsVersion == 3 {
		stlsInOpts.Users = []option.ShadowTLSUser{{Name: "u1", Password: stlsPassword}}
	}
	serverBox, err := box.New(box.Options{
		Context: ctx,
		Options: option.Options{
			Log: &option.LogOptions{Disabled: true},
			Inbounds: []option.Inbound{
				{Type: C.TypeShadowTLS, Tag: "stls-in", Options: stlsInOpts},
				backendInbound,
			},
			Outbounds: []option.Outbound{
				{Type: C.TypeDirect, Tag: "direct"},
			},
			Route: &option.RouteOptions{
				Final: option.OutboundReference{Tag: "direct"},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, serverBox.Start())
	t.Cleanup(func() { _ = serverBox.Close() })
	return stlsPort
}

func TestProviderClashShadowTLSEndToEnd(t *testing.T) {
	tcpEchoAddr := startLocalTCPEcho(t)
	udpEchoAddr := startLocalUDPEcho(t)

	// Handshake server supporting TLS 1.2 & 1.3 for v1/v2/v3 testing.
	handshake := startLocalTLSHandshakeServer(t, "decoy.example.test", stdTLS.VersionTLS12, nil)

	ssPassword := "ss-secret-password"
	snellPSK := "snell-secret-psk-1234"
	stlsPassword := "stls-shared-secret"

	newSSInbound := func(tag string) option.Inbound {
		return option.Inbound{
			Type: C.TypeShadowsocks,
			Tag:  tag,
			Options: &option.ShadowsocksInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
					ListenPort: freeLocalTCPPort(t),
				},
				Method:   "aes-128-gcm",
				Password: ssPassword,
			},
		}
	}
	newSnellInbound := func(tag string, version int) option.Inbound {
		return option.Inbound{
			Type: C.TypeSnell,
			Tag:  tag,
			Options: &option.SnellInboundOptions{
				Version: version,
				AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
					ListenOptions: option.ListenOptions{
						Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
						ListenPort: freeLocalTCPPort(t),
					},
					PSK: snellPSK,
				},
			},
		}
	}

	ssV1Port := startLocalShadowTLSBackendBox(t, 1, "", handshake.port, newSSInbound("ss-in-v1"))
	ssV2Port := startLocalShadowTLSBackendBox(t, 2, stlsPassword, handshake.port, newSSInbound("ss-in-v2"))
	ssV3Port := startLocalShadowTLSBackendBox(t, 3, stlsPassword, handshake.port, newSSInbound("ss-in-v3"))
	snellV3Port := startLocalShadowTLSBackendBox(t, 3, stlsPassword, handshake.port, newSnellInbound("snell-in-v5", 5))
	snellV6Port := startLocalShadowTLSBackendBox(t, 3, stlsPassword, handshake.port, newSnellInbound("snell-in-v6", 6))

	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	subPath := filepath.Join(t.TempDir(), "clash.yaml")
	writeSub := func(ssV3StlsPass string) {
		yamlContent := fmt.Sprintf(`
proxies:
  - name: ss-v1
    type: ss
    server: 127.0.0.1
    port: %d
    cipher: aes-128-gcm
    password: %q
    udp: true
    plugin: shadow-tls
    plugin-opts:
      host: decoy.example.test
      version: 1
      fingerprint: %q
  - name: ss-v2-default
    type: ss
    server: 127.0.0.1
    port: %d
    cipher: aes-128-gcm
    password: %q
    udp: true
    udp-over-tcp: true
    plugin: shadow-tls
    plugin-opts:
      host: decoy.example.test
      password: %q
      fingerprint: %q
  - name: ss-v3
    type: ss
    server: 127.0.0.1
    port: %d
    cipher: aes-128-gcm
    password: %q
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
    plugin: shadow-tls
    plugin-opts:
      host: decoy.example.test
      password: %q
      version: 3
      alpn:
        - http/1.1
      fingerprint: %q
  - name: snell-v4-stls
    type: snell
    server: 127.0.0.1
    port: %d
    psk: %q
    version: 4
    udp: true
    obfs-opts:
      mode: shadow-tls
      host: decoy.example.test
      password: %q
      version: 3
      fingerprint: %q
  - name: snell-v5-stls
    type: snell
    server: 127.0.0.1
    port: %d
    psk: %q
    version: 5
    udp: true
    obfs-opts:
      mode: shadow-tls
      host: decoy.example.test
      password: %q
      version: 3
      fingerprint: %q
  - name: snell-v6-stls
    type: snell
    server: 127.0.0.1
    port: %d
    psk: %q
    version: 6
    udp: true
    obfs-opts:
      mode: shadow-tls
      host: decoy.example.test
      password: %q
      version: 3
      fingerprint: %q
`, ssV1Port, ssPassword, handshake.certPinSHA256,
			ssV2Port, ssPassword, stlsPassword, handshake.certPinSHA256,
			ssV3Port, ssPassword, ssV3StlsPass, handshake.certPinSHA256,
			snellV3Port, snellPSK, stlsPassword, handshake.certPinSHA256,
			snellV3Port, snellPSK, stlsPassword, handshake.certPinSHA256,
			snellV6Port, snellPSK, stlsPassword, handshake.certPinSHA256)
		require.NoError(t, os.WriteFile(subPath, []byte(yamlContent), 0o600))
	}
	writeSub(stlsPassword)

	ctx := include.Context(t.Context())
	clientOpts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(fmt.Sprintf(`{
		"log": {"disabled": true},
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "selector", "tag": "select", "providers": ["sub"]},
			{"type": "urltest", "tag": "auto", "providers": ["sub"], "url": %q}
		],
		"providers": [
			{"type": "local", "tag": "sub", "path": %q}
		]
	}`, probeServer.URL, subPath)))
	require.NoError(t, err)

	clientBox, err := box.New(box.Options{Context: ctx, Options: clientOpts})
	require.NoError(t, err)
	require.NoError(t, clientBox.Start())
	defer clientBox.Close()

	outMgr := service.FromContext[adapter.OutboundManager](ctx)
	provMgr := service.FromContext[adapter.ProviderManager](ctx)

	// Verify groups contain ONLY primary nodes and ZERO shadowtls helpers.
	wantGroupMembers := []string{
		"sub/ss-v1",
		"sub/ss-v2-default",
		"sub/ss-v3",
		"sub/snell-v4-stls",
		"sub/snell-v5-stls",
		"sub/snell-v6-stls",
	}
	for _, groupTag := range []string{"select", "auto"} {
		grp, ok := outMgr.Outbound(groupTag)
		require.True(t, ok)
		require.Equal(t, wantGroupMembers, grp.(adapter.OutboundGroup).All())
	}

	// Verify helpers exist in OutboundManager but are hidden from Provider.Outbounds().
	for _, name := range wantGroupMembers {
		_, ok := outMgr.Outbound(name + " [shadowtls]")
		require.True(t, ok, "helper for %s must exist in OutboundManager", name)
	}
	p, ok := provMgr.Get("sub")
	require.True(t, ok)
	for _, ob := range p.Outbounds() {
		require.NotEqual(t, C.TypeShadowTLS, ob.Type())
	}

	// SS with udp: true but without UoT/smux must report TCP-only network.
	ssV1Out, ok := outMgr.Outbound("sub/ss-v1")
	require.True(t, ok)
	require.Equal(t, []string{N.NetworkTCP}, ssV1Out.Network())

	// TCP echo through every ShadowTLS-backed node (SS v1/v2/v3 + Snell v4/v6).
	dialTCPEcho := func(tag string, payload string) error {
		ob, loaded := outMgr.Outbound(tag)
		require.True(t, loaded, "missing %s", tag)
		dialCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := ob.DialContext(dialCtx, N.NetworkTCP, tcpEchoAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = conn.Write([]byte(payload)); err != nil {
			return err
		}
		reply := make([]byte, len(payload))
		if _, err = io.ReadFull(conn, reply); err != nil {
			return err
		}
		require.Equal(t, payload, string(reply))
		return nil
	}

	for _, tag := range wantGroupMembers {
		require.NoError(t, dialTCPEcho(tag, "hello-"+tag), "TCP echo failed for %s", tag)
	}

	// Verify local TLS handshake server captured expected SNI & ALPN.
	handshake.mu.Lock()
	serverNames := append([]string(nil), handshake.serverNames...)
	clientALPNs := make([][]string, len(handshake.clientALPNs))
	for i, alpn := range handshake.clientALPNs {
		clientALPNs[i] = append([]string(nil), alpn...)
	}
	handshake.mu.Unlock()
	require.GreaterOrEqual(t, len(serverNames), 5)
	for _, sni := range serverNames {
		require.Equal(t, "decoy.example.test", sni)
	}
	require.Contains(t, clientALPNs, []string{"h2", "http/1.1"})
	require.Contains(t, clientALPNs, []string{"http/1.1"})

	// UDP echo through SS+UoT (v2/v3) and Snell (v4/v5/v6) over ShadowTLS.
	dialUDPEchoBytes := func(tag string, payload []byte) {
		ob, loaded := outMgr.Outbound(tag)
		require.True(t, loaded)
		dialCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		pc, err := ob.ListenPacket(dialCtx, udpEchoAddr)
		require.NoError(t, err, "ListenPacket failed for %s", tag)
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = pc.WriteTo(payload, udpEchoAddr.UDPAddr())
		require.NoError(t, err)
		buf := make([]byte, len(payload)+16)
		n, _, err := pc.ReadFrom(buf)
		require.NoError(t, err, "UDP read failed for %s", tag)
		require.Equal(t, payload, buf[:n])
	}
	for _, tag := range []string{"sub/ss-v2-default", "sub/ss-v3", "sub/snell-v4-stls", "sub/snell-v5-stls", "sub/snell-v6-stls"} {
		dialUDPEchoBytes(tag, []byte("udp-"+tag))
	}
	// Verify QUIC Initial packets traverse Clash Snell v5 + ShadowTLS over UDP-over-TCP instead of failing UDP QUIC proxy.
	quicInitial := make([]byte, 1200)
	quicInitial[0] = 0xc0 // Long header, Initial packet type
	quicInitial[1] = 0x00
	quicInitial[2] = 0x00
	quicInitial[3] = 0x00
	quicInitial[4] = 0x01 // QUIC v1
	quicInitial[5] = 8    // DCID len
	quicInitial[14] = 8   // SCID len
	copy(quicInitial[32:], "quic-over-snell-v5-shadowtls")
	require.True(t, snellprotocol.IsQUICInitial(quicInitial), "test payload must trigger Snell QUIC detection")
	dialUDPEchoBytes("sub/snell-v5-stls", quicInitial)

	// Reload with wrong ShadowTLS password on ss-v3: unchanged v1 instance stays identical,
	// while ss-v3 now fails authentication.
	v1HelperBefore, _ := outMgr.Outbound("sub/ss-v1 [shadowtls]")
	writeSub("wrong-stls-password")
	p.(adapter.LocalFileProvider).ReloadFile()
	v1HelperAfter, _ := outMgr.Outbound("sub/ss-v1 [shadowtls]")
	require.Same(t, v1HelperBefore, v1HelperAfter, "unchanged ShadowTLS v1 helper must not be recreated on reload")
	require.Error(t, dialTCPEcho("sub/ss-v3", "should-fail"))
}
