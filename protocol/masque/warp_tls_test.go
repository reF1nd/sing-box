package masque

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type warpTestNetworkManager struct {
	adapter.NetworkManager
}

func (warpTestNetworkManager) InterfaceFinder() control.InterfaceFinder  { return nil }
func (warpTestNetworkManager) DefaultOptions() adapter.NetworkOptions    { return adapter.NetworkOptions{} }
func (warpTestNetworkManager) AutoDetectInterface() bool                 { return false }
func (warpTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func  { return nil }
func (warpTestNetworkManager) AutoRedirectOutputMark() uint32            { return 0 }

func TestParseWARPPrivateKeyFormatsAndErrors(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	sec1DER, err := x509.MarshalECPrivateKey(p256Key)
	require.NoError(t, err)
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(p256Key)
	require.NoError(t, err)

	sec1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1DER}))
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))
	sec1B64 := base64.StdEncoding.EncodeToString(sec1DER)
	pkcs8B64 := base64.StdEncoding.EncodeToString(pkcs8DER)

	for name, input := range map[string]string{
		"pem_sec1":    sec1PEM,
		"pem_pkcs8":   pkcs8PEM,
		"b64_sec1":    sec1B64,
		"b64_pkcs8":   pkcs8B64,
		"b64_trimmed": "  " + sec1B64 + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			parsed, parseErr := ParseWARPPrivateKey(input)
			require.NoError(t, parseErr)
			require.True(t, parsed.Equal(p256Key))
		})
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384DER, err := x509.MarshalECPrivateKey(p384Key)
	require.NoError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)

	wrongPEMType := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: sec1DER}))
	trailingJunkPEM := sec1PEM + "\nEXTRA_SECRET_TOKEN"
	badB64 := "not-valid-base64-SECRET!!!"
	corruptDER := base64.StdEncoding.EncodeToString([]byte("corrupt-der-payload"))

	for _, tc := range []struct {
		name      string
		input     string
		noLeakStr string
	}{
		{"empty", "", ""},
		{"p384_curve", base64.StdEncoding.EncodeToString(p384DER), base64.StdEncoding.EncodeToString(p384DER)},
		{"rsa_pkcs8", base64.StdEncoding.EncodeToString(rsaPKCS8), base64.StdEncoding.EncodeToString(rsaPKCS8)},
		{"wrong_pem_type", wrongPEMType, "MIGH"},
		{"trailing_pem_junk", trailingJunkPEM, "EXTRA_SECRET_TOKEN"},
		{"bad_base64", badB64, "SECRET"},
		{"corrupt_der", corruptDER, corruptDER},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, parseErr := ParseWARPPrivateKey(tc.input)
			require.Error(t, parseErr)
			if tc.noLeakStr != "" {
				require.NotContains(t, parseErr.Error(), tc.noLeakStr)
			}
		})
	}
}

func TestParseWARPPublicKeySHA256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spkiDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	wantHash := sha256.Sum256(spkiDER)

	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER}))
	pubB64 := base64.StdEncoding.EncodeToString(spkiDER)

	gotPEM, err := ParseWARPPublicKeySHA256(pubPEM)
	require.NoError(t, err)
	require.Equal(t, wantHash[:], gotPEM)

	gotB64, err := ParseWARPPublicKeySHA256(pubB64)
	require.NoError(t, err)
	require.Equal(t, wantHash[:], gotB64)

	_, err = ParseWARPPublicKeySHA256(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spkiDER})))
	require.Error(t, err)
	_, err = ParseWARPPublicKeySHA256(pubPEM + "trailing")
	require.Error(t, err)
	_, err = ParseWARPPublicKeySHA256(base64.StdEncoding.EncodeToString([]byte("bad")))
	require.Error(t, err)
}

func TestWARPClientCertCacheRotationFallbackAndConcurrency(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	baseTime := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	var currentTime atomic.Int64
	currentTime.Store(baseTime.UnixNano())

	var genCalls atomic.Int32
	var failGen atomic.Bool
	cache := newWARPClientCertCache(key, func() time.Time {
		return time.Unix(0, currentTime.Load()).UTC()
	})
	cache.generate = func(privateKey *ecdsa.PrivateKey, now time.Time) (*stdTLS.Certificate, error) {
		genCalls.Add(1)
		if failGen.Load() {
			return nil, errors.New("synthetic cert generation failure")
		}
		return generateWARPSelfSignedCertificate(privateKey, now)
	}

	cert1, err := cache.GetCertificate()
	require.NoError(t, err)
	require.Equal(t, int32(1), genCalls.Load())
	require.NotNil(t, cert1.Leaf)
	require.Zero(t, cert1.Leaf.SerialNumber.Sign())
	require.Equal(t, baseTime.Add(-warpCertBackdate), cert1.Leaf.NotBefore)
	require.Equal(t, baseTime.Add(warpCertLifetime), cert1.Leaf.NotAfter)
	require.True(t, cert1.Leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey))
	require.NoError(t, cert1.Leaf.CheckSignature(cert1.Leaf.SignatureAlgorithm, cert1.Leaf.RawTBSCertificate, cert1.Leaf.Signature))

	// Within validity window (>1h left): returns cached cert without regenerating.
	currentTime.Store(baseTime.Add(22 * time.Hour).UnixNano())
	cert2, err := cache.GetCertificate()
	require.NoError(t, err)
	require.Same(t, cert1, cert2)
	require.Equal(t, int32(1), genCalls.Load())

	// Inside renewal window (<1h left) while generation fails: falls back to still-valid cached cert.
	currentTime.Store(baseTime.Add(23*time.Hour + 10*time.Minute).UnixNano())
	failGen.Store(true)
	cert3, err := cache.GetCertificate()
	require.NoError(t, err)
	require.Same(t, cert1, cert3)
	require.Equal(t, int32(2), genCalls.Load())

	// After expiration while generation still fails: returns error instead of expired cert.
	currentTime.Store(baseTime.Add(24*time.Hour + time.Minute).UnixNano())
	_, err = cache.GetCertificate()
	require.ErrorContains(t, err, "synthetic cert generation failure")

	// Generation recovers: rotates to new cert and handles concurrent callers cleanly.
	failGen.Store(false)
	var wg sync.WaitGroup
	certs := make([]*stdTLS.Certificate, 8)
	for i := range certs {
		wg.Go(func() {
			got, getErr := cache.GetCertificate()
			require.NoError(t, getErr)
			certs[i] = got
		})
	}
	wg.Wait()
	for i := 1; i < len(certs); i++ {
		require.Same(t, certs[0], certs[i])
	}
	require.NotSame(t, cert1, certs[0])
}

func TestNewClientEndpointWARPNoQUICBuildGuardAndNoCallerMutation(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
	callerTLS := &option.OutboundTLSOptions{}
	opts := option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: "162.159.198.1", ServerPort: 443},
		Address:       []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: callerTLS,
		},
		Warp: &option.MASQUEWarpOptions{
			Enabled:       true,
			PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
			PeerPublicKey: base64.StdEncoding.EncodeToString(pubDER),
		},
	}

	// Simulate build without QUIC support.
	savedH3 := transportHTTP.NewHTTP3Client
	transportHTTP.NewHTTP3Client = nil
	t.Cleanup(func() { transportHTTP.NewHTTP3Client = savedH3 })

	// Omitted version (0) falls back to WARP H2 when QUIC is absent, regardless of disable_version_fallback,
	// even with advertise_routes configured (skipped with warning at session time), without mutating callerTLS.
	for _, disableFB := range []bool{false, true} {
		omittedOpts := opts
		omittedOpts.DisableVersionFallback = disableFB
		omittedOpts.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
		ep, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-omitted", omittedOpts)
		require.NoError(t, err)
		require.NotNil(t, ep)
		require.NoError(t, ep.(*ClientEndpoint).client.Close())
		require.False(t, callerTLS.Enabled)
		require.Empty(t, callerTLS.ServerName)
		require.Empty(t, callerTLS.ALPN)
		require.Empty(t, callerTLS.CertificatePublicKeySHA256)
	}

	// Explicit version 3 must still fail with ErrQUICNotIncluded when QUIC is absent.
	for _, disableFB := range []bool{false, true} {
		explicitH3 := opts
		explicitH3.Version = 3
		explicitH3.DisableVersionFallback = disableFB
		_, err = NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-h3", explicitH3)
		require.ErrorIs(t, err, C.ErrQUICNotIncluded)
	}

	// Omitted version with h3_congestion_control still requires QUIC support.
	ccOpts := opts
	ccOpts.H3CongestionControl = option.H3CongestionControl("bbr")
	_, err = NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-cc", ccOpts)
	require.ErrorContains(t, err, "h3_congestion_control requires QUIC support")

	// Explicit WARP H2 succeeds even without QUIC support and rejects non-empty advertise_routes.
	opts.Version = 2
	ep, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-h2", opts)
	require.NoError(t, err)
	require.NotNil(t, ep)
	require.NoError(t, ep.(*ClientEndpoint).client.Close())
	require.False(t, callerTLS.Enabled)
	require.Empty(t, callerTLS.ServerName)
	require.Empty(t, callerTLS.ALPN)
	require.Empty(t, callerTLS.CertificatePublicKeySHA256)

	badH2 := opts
	badH2.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	_, err = NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-h2-routes", badH2)
	require.ErrorContains(t, err, "advertise_routes")

	// Standard RFC masque-client still retains omitted-version downgrade to H2 when QUIC is absent.
	stdOpts := option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	}
	stdEp, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "std", stdOpts)
	require.NoError(t, err)
	require.NotNil(t, stdEp)
	require.NoError(t, stdEp.(*ClientEndpoint).client.Close())
}

func TestNewClientEndpointWARPNativeBuildTagBehavior(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
	base := option.MASQUEClientEndpointOptions{
		ServerOptions:   option.ServerOptions{Server: "162.159.198.2", ServerPort: 443},
		Address:         []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Warp: &option.MASQUEWarpOptions{
			Enabled:       true,
			PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
			PeerPublicKey: base64.StdEncoding.EncodeToString(pubDER),
		},
	}

	// Omitted version (0) succeeds in both QUIC and non-QUIC builds.
	ep0, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-native-0", base)
	require.NoError(t, err)
	require.NotNil(t, ep0)
	require.NoError(t, ep0.(*ClientEndpoint).client.Close())

	// Explicit version 3 succeeds with QUIC and fails with ErrQUICNotIncluded without QUIC.
	v3 := base
	v3.Version = 3
	ep3, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-native-3", v3)
	if transportHTTP.NewHTTP3Client != nil {
		require.NoError(t, err)
		require.NotNil(t, ep3)
		require.NoError(t, ep3.(*ClientEndpoint).client.Close())
	} else {
		require.ErrorIs(t, err, C.ErrQUICNotIncluded)
	}
}

func TestWARPPeerPublicKeyStillEnforcedWhenInsecureIsTrue(t *testing.T) {
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientPrivDER, err := x509.MarshalECPrivateKey(clientKey)
	require.NoError(t, err)

	expectedPeerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	expectedPeerPubDER, err := x509.MarshalPKIXPublicKey(&expectedPeerKey.PublicKey)
	require.NoError(t, err)

	// Server presents a DIFFERENT key than warp.peer_public_key.
	wrongServerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	wrongServerDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}, &x509.Certificate{}, &wrongServerKey.PublicKey, wrongServerKey)
	require.NoError(t, err)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		tlsConn := stdTLS.Server(conn, &stdTLS.Config{
			Certificates: []stdTLS.Certificate{{Certificate: [][]byte{wrongServerDER}, PrivateKey: wrongServerKey}},
			ClientAuth:   stdTLS.RequireAnyClientCert,
		})
		_ = tlsConn.Handshake()
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), warpTestNetworkManager{})
	ep, err := NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "warp-pin", option.MASQUEClientEndpointOptions{
		ServerOptions: option.ServerOptions{Server: tcpAddr.IP.String(), ServerPort: uint16(tcpAddr.Port)},
		Version:       2,
		Address:       []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Insecure: true},
		},
		Warp: &option.MASQUEWarpOptions{
			Enabled:       true,
			PrivateKey:    base64.StdEncoding.EncodeToString(clientPrivDER),
			PeerPublicKey: base64.StdEncoding.EncodeToString(expectedPeerPubDER),
		},
	})
	require.NoError(t, err)
	clientEp := ep.(*ClientEndpoint)
	defer clientEp.client.Close()

	clientEp.client.Start()
	err = clientEp.client.WaitReady(t.Context())
	require.ErrorContains(t, err, "unrecognized peer certificate")
}
