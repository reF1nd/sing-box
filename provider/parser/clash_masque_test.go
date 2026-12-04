package parser

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	"github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type clashMASQUETestKeys struct {
	privateKeySEC1  string
	privateKeyPKCS8 string
	publicKeySPKI   string
	p384PrivateKey  string
	rsaPublicKey    string
}

func generateClashMASQUETestKeys(t *testing.T) clashMASQUETestKeys {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sec1, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	peerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubSPKI, err := x509.MarshalPKIXPublicKey(&peerPriv.PublicKey)
	require.NoError(t, err)

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384SEC1, err := x509.MarshalECPrivateKey(p384Priv)
	require.NoError(t, err)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaSPKI, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	require.NoError(t, err)

	return clashMASQUETestKeys{
		privateKeySEC1:  base64.StdEncoding.EncodeToString(sec1),
		privateKeyPKCS8: base64.StdEncoding.EncodeToString(pkcs8),
		publicKeySPKI:   base64.StdEncoding.EncodeToString(pubSPKI),
		p384PrivateKey:  base64.StdEncoding.EncodeToString(p384SEC1),
		rsaPublicKey:    base64.StdEncoding.EncodeToString(rsaSPKI),
	}
}

type stubMASQUENetworkManager struct {
	adapter.NetworkManager
}

func (stubMASQUENetworkManager) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}

func (stubMASQUENetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (stubMASQUENetworkManager) AutoDetectInterface() bool {
	return false
}

func (stubMASQUENetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

func (stubMASQUENetworkManager) AutoRedirectOutputMark() uint32 {
	return 0
}

func TestParseClashMASQUEBasicAndVariants(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	yamlDoc := fmt.Sprintf(`
proxies:
  - name: warp-h3-default
    type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    ipv6: 2606:4700:110:8a36:df92:102a:9602:fa18
    mtu: 1280
    udp: true
    congestion-controller: bbr_meta_v2
    cwnd: 64
    bbr-profile: aggressive
    handshake-timeout: 10
    name-cert-verify: ignored
    remote-dns-resolve: true
    dns: [1.1.1.1, 8.8.8.8]
    ip-stack:
      mode: auto
      congestion-controller: cubic
    interface-name: en0
    routing-mark: 123
    tfo: true
    mptcp: true
    dialer-proxy: upstream
  - name: warp-h3-explicit
    type: masque
    server: 162.159.197.2
    port: 443
    network: h3
    private-key: %q
    public-key: %q
    ip: 172.16.0.2/24
    sni: zt-masque.cloudflareclient.com
    uri: https://edge.example:8443/a%%2Fb?k=1&k=2
    congestion-controller: new_reno
    ip-stack:
      mode: mips
      congestion-controller: bbr3
  - name: warp-quic-alias
    type: masque
    server: 162.159.197.2
    port: 443
    network: quic
    private-key: %q
    public-key: %q
    ipv6: 2606:4700:110::2/64
    congestion-controller: bbr_meta_v1
  - name: warp-h2
    type: masque
    server: 162.159.198.2
    port: 443
    network: h2
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    uri: https://edge.example:8443/ignored-path?k=1
    congestion-controller: bbr
    ip-stack:
      mode: auto
      congestion-controller: bbr
  - name: upstream
    type: socks5
    server: 127.0.0.1
    port: 1080
`, keys.privateKeySEC1, keys.publicKeySPKI,
		keys.privateKeyPKCS8, keys.publicKeySPKI,
		keys.privateKeySEC1, keys.publicKeySPKI,
		keys.privateKeySEC1, keys.publicKeySPKI)

	outbounds, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, "upstream", outbounds[0].Tag)
	require.Len(t, endpoints, 4)

	// 1. Default H3
	ep0 := endpoints[0]
	require.Equal(t, C.TypeMASQUEClient, ep0.Type)
	require.Equal(t, "warp-h3-default", ep0.Tag)
	opt0 := ep0.Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt0.Validate())
	require.Equal(t, 0, opt0.Version)
	require.Equal(t, "162.159.197.2", opt0.Server)
	require.Equal(t, uint16(443), opt0.ServerPort)
	require.Equal(t, uint32(1280), opt0.MTU)
	require.False(t, opt0.OnDemand)
	require.Equal(t, option.H3CongestionBBR, opt0.H3CongestionControl)
	require.Equal(t, option.TCPCongestionCubic, opt0.TCPCongestionControl)
	require.Equal(t, badoption.Listable[netip.Prefix]{
		netip.MustParsePrefix("172.16.0.2/32"),
		netip.MustParsePrefix("2606:4700:110:8a36:df92:102a:9602:fa18/128"),
	}, opt0.Address)
	require.Equal(t, &option.MASQUEWarpOptions{
		Enabled:       true,
		PrivateKey:    keys.privateKeySEC1,
		PeerPublicKey: keys.publicKeySPKI,
	}, opt0.Warp)
	require.Equal(t, &option.OutboundTLSOptions{Enabled: true}, opt0.TLS)
	require.Empty(t, opt0.Path)
	require.Empty(t, opt0.Headers)
	require.Equal(t, option.OutboundReference{Tag: "upstream"}, opt0.Detour)
	require.Equal(t, "en0", opt0.BindInterface)
	require.Equal(t, option.FwMark(123), opt0.RoutingMark)
	require.True(t, opt0.TCPFastOpen)
	require.True(t, opt0.TCPMultiPath)

	// 2. Explicit H3 with custom SNI, URI host+encoded path+query, CIDR host bits preserved, unsupported bbr3 ignored
	opt1 := endpoints[1].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt1.Validate())
	require.Equal(t, 3, opt1.Version)
	require.Equal(t, option.H3CongestionNewReno, opt1.H3CongestionControl)
	require.Empty(t, opt1.TCPCongestionControl)
	require.Equal(t, "zt-masque.cloudflareclient.com", opt1.TLS.ServerName)
	require.Equal(t, badoption.HTTPHeader{"Host": {"edge.example:8443"}}, opt1.Headers)
	require.Equal(t, "/a%2Fb?k=1&k=2", opt1.Path)
	require.Equal(t, badoption.Listable[netip.Prefix]{netip.MustParsePrefix("172.16.0.2/24")}, opt1.Address)

	// 3. network: quic alias & IPv6-only CIDR host bits preserved
	opt2 := endpoints[2].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt2.Validate())
	require.Equal(t, 3, opt2.Version)
	require.Equal(t, option.H3CongestionBBR, opt2.H3CongestionControl)
	require.Equal(t, badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2606:4700:110::2/64")}, opt2.Address)

	// 4. H2: H3CongestionControl must stay empty, Path must stay empty, Host preserved, inner TCP bbr mapped
	opt3 := endpoints[3].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt3.Validate())
	require.Equal(t, 2, opt3.Version)
	require.Empty(t, opt3.H3CongestionControl)
	require.Equal(t, option.TCPCongestionBBR, opt3.TCPCongestionControl)
	require.Equal(t, badoption.HTTPHeader{"Host": {"edge.example:8443"}}, opt3.Headers)
	require.Empty(t, opt3.Path)
}

func TestParseClashMASQUESkipCertVerifyMatrix(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	testCases := []struct {
		name           string
		skipCertVerify bool
		publicKey      string
		wantAccepted   bool
		wantInsecure   bool
		wantPeerPubKey string
	}{
		{
			name:           "verify enabled with valid public key",
			skipCertVerify: false,
			publicKey:      keys.publicKeySPKI,
			wantAccepted:   true,
			wantInsecure:   false,
			wantPeerPubKey: keys.publicKeySPKI,
		},
		{
			name:           "verify enabled without public key skipped",
			skipCertVerify: false,
			wantAccepted:   false,
		},
		{
			name:           "verify enabled with invalid public key skipped",
			skipCertVerify: false,
			publicKey:      "not-base64!!!",
			wantAccepted:   false,
		},
		{
			name:           "skip cert verify with valid public key discards peer pin",
			skipCertVerify: true,
			publicKey:      keys.publicKeySPKI,
			wantAccepted:   true,
			wantInsecure:   true,
			wantPeerPubKey: "",
		},
		{
			name:           "skip cert verify without public key accepted",
			skipCertVerify: true,
			wantAccepted:   true,
			wantInsecure:   true,
			wantPeerPubKey: "",
		},
		{
			name:           "skip cert verify with malformed public key skipped",
			skipCertVerify: true,
			publicKey:      "not-base64!!!",
			wantAccepted:   false,
		},
		{
			name:           "skip cert verify with non-ECDSA public key skipped",
			skipCertVerify: true,
			publicKey:      keys.rsaPublicKey,
			wantAccepted:   false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			yamlDoc := fmt.Sprintf(`
proxies:
  - name: warp
    type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    skip-cert-verify: %t
`, keys.privateKeySEC1, tc.publicKey, tc.skipCertVerify)
			_, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
			require.NoError(t, err)
			if !tc.wantAccepted {
				require.Empty(t, endpoints)
				return
			}
			require.Len(t, endpoints, 1)
			opts := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
			require.NoError(t, opts.Validate())
			require.Equal(t, tc.wantInsecure, opts.TLS.Insecure)
			require.Equal(t, tc.wantPeerPubKey, opts.Warp.PeerPublicKey)
		})
	}
}

func TestParseClashMASQUEInvalidEntriesSkippedAndMixedListPreserved(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	invalidEntries := []struct {
		name  string
		extra string
	}{
		{"h3-l4proxy unsupported", "network: h3-l4proxy"},
		{"unknown network", "network: h1"},
		{"missing server", "server: \"\""},
		{"server with embedded port", "server: \"edge.example:443\""},
		{"server with invalid chars", "server: \"bad<host>\""},
		{"server invalid empty dns label", "server: \"edge..example\""},
		{"server bracketed ipv6", "server: \"[2606:4700:102::2]\""},
		{"port zero", "port: 0"},
		{"port overflow", "port: 70000"},
		{"port wrong type", "port: bogus"},
		{"name wrong type sequence", "name: [warp]"},
		{"name boolean scalar", "name: false"},
		{"name empty string", "name: \"\""},
		{"duplicate literal skip-cert-verify", "skip-cert-verify: true\n    skip-cert-verify: false"},
		{"skip-cert-verify yaml on string", "skip-cert-verify: \"on\""},
		{"skip-cert-verify yaml on unquoted", "skip-cert-verify: on"},
		{"ip-stack boolean scalar", "ip-stack: true"},
		{"uppercase Network h3-l4proxy", "Network: h3-l4proxy"},
		{"negative mtu", "mtu: -1"},
		{"mtu overflow", "mtu: 5000000000"},
		{"negative handshake-timeout", "handshake-timeout: -1"},
		{"missing private key", "private-key: \"\""},
		{"wrong curve private key", fmt.Sprintf("private-key: %q", keys.p384PrivateKey)},
		{"no ip or ipv6", "ip: \"\""},
		{"malformed ipv4 alongside valid ipv6", "ip: bad-ip\n    ipv6: 2606:4700:110::2"},
		{"ipv6 in ip field", "ip: 2606:4700:110::2"},
		{"ipv4 in ipv6 field", "ip: \"\"\n    ipv6: 172.16.0.2"},
		{"unspecified ipv4", "ip: 0.0.0.0"},
		{"zoned ipv6", "ip: \"\"\n    ipv6: fe80::1%eth0"},
		{"http uri scheme", "uri: http://cloudflareaccess.com"},
		{"uri with invalid host chars", "uri: https://bad<host>/"},
		{"uri with explicit empty port on h2", "network: h2\n    uri: https://edge.example:/path"},
		{"uri with userinfo", "uri: https://user:pass@cloudflareaccess.com"},
		{"uri with fragment", "uri: https://cloudflareaccess.com/#frag"},
		{"uri with template var", "uri: https://cloudflareaccess.com/{target}"},
		{"uri with bare query", "uri: https://cloudflareaccess.com/?"},
		{"uri with bad query escape", "uri: https://cloudflareaccess.com/?a=%ZZ"},
	}

	for _, tc := range invalidEntries {
		t.Run(tc.name, func(t *testing.T) {
			// Build a mixed subscription with one broken MASQUE entry + one valid sibling outbound.
			base := map[string]string{
				"name":        "bad-warp",
				"server":      "162.159.197.2",
				"port":        "443",
				"private-key": fmt.Sprintf("%q", keys.privateKeySEC1),
				"public-key":  fmt.Sprintf("%q", keys.publicKeySPKI),
				"ip":          "172.16.0.2",
			}
			var lines []string
			lines = append(lines, "proxies:")
			lines = append(lines, "  - type: masque")
			overrideKeys := make(map[string]bool)
			for line := range strings.SplitSeq(tc.extra, "\n") {
				if key, _, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
					overrideKeys[strings.TrimSpace(key)] = true
				}
			}
			for _, k := range []string{"name", "server", "port", "private-key", "public-key", "ip"} {
				if !overrideKeys[k] {
					lines = append(lines, fmt.Sprintf("    %s: %s", k, base[k]))
				}
			}
			for line := range strings.SplitSeq(tc.extra, "\n") {
				lines = append(lines, "    "+strings.TrimSpace(line))
			}
			lines = append(lines,
				"  - name: good-socks",
				"    type: socks5",
				"    server: 127.0.0.1",
				"    port: 1080",
			)
			outbounds, endpoints, err := ParseClashSubscription(context.Background(), strings.Join(lines, "\n"))
			require.NoError(t, err)
			require.Empty(t, endpoints)
			require.Len(t, outbounds, 1)
			require.Equal(t, "good-socks", outbounds[0].Tag)
		})
	}

	t.Run("absent name key skipped while sibling preserved", func(t *testing.T) {
		yamlDoc := fmt.Sprintf(`
proxies:
  - type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
  - name: good-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
`, keys.privateKeySEC1, keys.publicKeySPKI)
		outbounds, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
		require.NoError(t, err)
		require.Empty(t, endpoints)
		require.Len(t, outbounds, 1)
		require.Equal(t, "good-socks", outbounds[0].Tag)
	})

	t.Run("all-invalid MASQUE yields no servers found", func(t *testing.T) {
		yamlDoc := fmt.Sprintf(`
proxies:
  - name: l4
    type: masque
    server: 162.159.197.2
    port: 443
    network: h3-l4proxy
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
`, keys.privateKeySEC1, keys.publicKeySPKI)
		_, _, err := ParseSubscription(context.Background(), yamlDoc, nil, nil, nil, nil, "sub")
		require.ErrorContains(t, err, "no servers found")
	})

	t.Run("document-level YAML syntax error fails", func(t *testing.T) {
		_, _, err := ParseClashSubscription(context.Background(), "proxies:\n  - [unclosed")
		require.Error(t, err)
	})
}

func TestParseClashMASQUEURIAndCongestionEdgeCases(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	yamlDoc := fmt.Sprintf(`
proxies:
  - name: query-only
    type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    uri: https://cloudflareaccess.com?foo=bar
    congestion-controller: none
  - name: default-uri
    type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    uri: https://cloudflareaccess.com/
    ip-stack: gvisor
`, keys.privateKeySEC1, keys.publicKeySPKI, keys.privateKeySEC1, keys.publicKeySPKI)

	_, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
	require.NoError(t, err)
	require.Len(t, endpoints, 2)

	opt0 := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Empty(t, opt0.Headers)
	require.Equal(t, "/?foo=bar", opt0.Path)
	require.Empty(t, opt0.H3CongestionControl, "source 'none' must not map to sing-box H3CongestionNone")

	opt1 := endpoints[1].Options.(*option.MASQUEClientEndpointOptions)
	require.Empty(t, opt1.Headers)
	require.Empty(t, opt1.Path)
	require.False(t, opt1.System)
}

func TestParseClashMASQUEMihomoKeySpellingsScalarsAndIPv6Authority(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	yamlDoc := fmt.Sprintf(`
proxies:
  - name: normalized-keys-and-scalars
    type: masque
    server: 2606:4700:102::2
    port: "443"
    Private_Key: %q
    Public_Key: %q
    ip: 172.16.0.2
    MTU: "1280"
    dialer_proxy: upstream
    interface_name: en0
    routing_mark: "42"
    TFO: "true"
    IP_Stack:
      Mode: AUTO
      Congestion_Controller: BBR
    uri: https://[2606:4700:102::2]:8443/tunnel
  - name: exact-key-precedence
    type: masque
    server: edge.example.com
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    dialer_proxy: wrong-detour
    dialer-proxy: upstream
    uri: https://[2606:4700:102::2]/
  - name: h2-empty-query-accepted
    type: masque
    server: 162.159.198.2
    port: "443"
    Network: H2
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    uri: https://edge.example/path?
    ip-stack: null
  - name: upstream
    type: socks5
    server: 127.0.0.1
    port: 1080
`, keys.privateKeySEC1, keys.publicKeySPKI,
		keys.privateKeySEC1, keys.publicKeySPKI,
		keys.privateKeySEC1, keys.publicKeySPKI)

	outbounds, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Len(t, endpoints, 3)

	opt0 := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt0.Validate())
	require.Equal(t, "2606:4700:102::2", opt0.Server)
	require.Equal(t, uint16(443), opt0.ServerPort)
	require.Equal(t, uint32(1280), opt0.MTU)
	require.Equal(t, option.OutboundReference{Tag: "upstream"}, opt0.Detour)
	require.Equal(t, "en0", opt0.BindInterface)
	require.Equal(t, option.FwMark(42), opt0.RoutingMark)
	require.True(t, opt0.TCPFastOpen)
	require.Equal(t, option.TCPCongestionBBR, opt0.TCPCongestionControl)
	require.Equal(t, badoption.HTTPHeader{"Host": {"[2606:4700:102::2]:8443"}}, opt0.Headers)
	require.Equal(t, "/tunnel", opt0.Path)

	opt1 := endpoints[1].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt1.Validate())
	require.Equal(t, option.OutboundReference{Tag: "upstream"}, opt1.Detour)
	require.Equal(t, badoption.HTTPHeader{"Host": {"[2606:4700:102::2]"}}, opt1.Headers)
	require.Empty(t, opt1.Path)

	opt2 := endpoints[2].Options.(*option.MASQUEClientEndpointOptions)
	require.NoError(t, opt2.Validate())
	require.Equal(t, 2, opt2.Version)
	require.Equal(t, badoption.HTTPHeader{"Host": {"edge.example"}}, opt2.Headers)
	require.Empty(t, opt2.Path)
}

func TestParseClashMASQUEYAMLMergeAliasesAndBaseZeroScalars(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	yamlDoc := fmt.Sprintf(`
x-kind: &kind masque
x-ipstack-defaults: &ipstack_defaults
  mode: auto
  congestion-controller: cubic
x-masque-defaults: &masque_defaults
  type: masque
  server: 162.159.197.2
  port: 443
  private-key: %q
  public-key: %q
  ip: 172.16.0.2
  skip-cert-verify: false
  dialer_proxy: upstream
  ip-stack:
    <<: *ipstack_defaults
    Congestion_Controller: bbr
proxies:
  - <<: *masque_defaults
    name: merged-pin-preserved
    Skip_Cert_Verify: true
    tfo: 0
    mptcp: 1
  - name: aliased-type-and-base0-port
    type: *kind
    server: 162.159.197.2
    port: "0100"
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
  - <<: *masque_defaults
    name: [bad-merged-name]
  - name: upstream
    type: socks5
    server: 127.0.0.1
    port: 1080
`, keys.privateKeySEC1, keys.publicKeySPKI,
		keys.privateKeySEC1, keys.publicKeySPKI)

	outbounds, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, "upstream", outbounds[0].Tag)
	require.Len(t, endpoints, 2)

	// Inherited exact canonical skip-cert-verify: false wins over local Skip_Cert_Verify: true,
	// inherited dialer_proxy is normalized, nested merged ip-stack keeps exact canonical cubic,
	// and integer booleans tfo: 0 / mptcp: 1 decode cleanly.
	opt0 := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "merged-pin-preserved", endpoints[0].Tag)
	require.NoError(t, opt0.Validate())
	require.False(t, opt0.TLS.Insecure)
	require.Equal(t, keys.publicKeySPKI, opt0.Warp.PeerPublicKey)
	require.Equal(t, option.OutboundReference{Tag: "upstream"}, opt0.Detour)
	require.Equal(t, option.TCPCongestionCubic, opt0.TCPCongestionControl)
	require.False(t, opt0.TCPFastOpen)
	require.True(t, opt0.TCPMultiPath)

	// Aliased type: *kind and base-0 quoted octal port "0100" -> 64.
	opt1 := endpoints[1].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "aliased-type-and-base0-port", endpoints[1].Tag)
	require.NoError(t, opt1.Validate())
	require.Equal(t, uint16(64), opt1.ServerPort)
}

func TestParseClashMASQUEQuotedMergeKeyDuplicateMergeAndAnchorDAG(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	// 1. Quoted "<<" key must be treated as an ordinary string key (never a merge directive),
	// while a single merge directive with a sequence of mappings works and duplicate << directives fail locally.
	yamlDoc := fmt.Sprintf(`
x-a: &a
  server: 162.159.197.2
  port: 443
x-b: &b
  private-key: %q
  public-key: %q
  ip: 172.16.0.2
proxies:
  - name: quoted-merge-key-scalar
    type: masque
    <<: [*a, *b]
    "<<": not-a-merge
  - name: quoted-merge-key-map-ignored
    type: masque
    <<: [*a, *b]
    "<<":
      skip-cert-verify: true
  - name: duplicate-merge-directives-rejected
    type: masque
    <<: *a
    <<: *b
  - name: good-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
`, keys.privateKeySEC1, keys.publicKeySPKI)

	outbounds, endpoints, err := ParseClashSubscription(context.Background(), yamlDoc)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, "good-socks", outbounds[0].Tag)
	require.Len(t, endpoints, 2)
	require.Equal(t, "quoted-merge-key-scalar", endpoints[0].Tag)
	require.Equal(t, "quoted-merge-key-map-ignored", endpoints[1].Tag)
	opt1 := endpoints[1].Options.(*option.MASQUEClientEndpointOptions)
	require.False(t, opt1.TLS.Insecure)
	require.Equal(t, keys.publicKeySPKI, opt1.Warp.PeerPublicKey)

	// 2. Shared-anchor DAG (2^24 paths without memoization) must resolve linearly and instantly.
	var dagBuilder strings.Builder
	fmt.Fprintf(&dagBuilder, "x-l0: &l0\n  type: masque\n  server: 162.159.197.2\n  port: 443\n  private-key: %q\n  public-key: %q\n  ip: 172.16.0.2\n", keys.privateKeySEC1, keys.publicKeySPKI)
	for i := 1; i <= 24; i++ {
		fmt.Fprintf(&dagBuilder, "x-l%d: &l%d\n  <<: [*l%d, *l%d]\n", i, i, i-1, i-1)
	}
	dagBuilder.WriteString("proxies:\n  - name: dag-warp\n    <<: *l24\n")
	_, dagEndpoints, err := ParseClashSubscription(context.Background(), dagBuilder.String())
	require.NoError(t, err)
	require.Len(t, dagEndpoints, 1)
	require.Equal(t, "dag-warp", dagEndpoints[0].Tag)
}

func TestParseSubscriptionClashMASQUEOverridesAndEndpointConstruction(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)

	yamlDoc := fmt.Sprintf(`
proxies:
  - name: warp-h2
    type: masque
    server: 162.159.198.2
    port: 443
    network: h2
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
    sni: zt-masque.cloudflareclient.com
    dialer-proxy: upstream
  - name: warp-h3
    type: masque
    server: 162.159.197.2
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
  - name: upstream
    type: trojan
    server: 192.0.2.10
    port: 443
    password: secret
    sni: trojan.example.com
`, keys.privateKeySEC1, keys.publicKeySPKI, keys.privateKeySEC1, keys.publicKeySPKI)

	// Default: on_demand is false, override_tls applies to trojan ONLY, dialer-proxy qualified to sub/upstream.
	outbounds, endpoints, err := ParseSubscription(
		context.Background(),
		yamlDoc,
		&option.OverrideDialerOptions{BindInterface: common.Ptr("en0")},
		&option.OverrideTLSOptions{
			Enabled:    common.Ptr(false),
			ServerName: common.Ptr("bad.example.com"),
			Insecure:   common.Ptr(true),
		},
		nil,
		nil,
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Len(t, endpoints, 2)

	trOpts := outbounds[0].Options.(*option.TrojanOutboundOptions)
	require.Equal(t, &option.OutboundTLSOptions{}, trOpts.TLS)

	h2Opts := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.False(t, h2Opts.OnDemand)
	require.Equal(t, option.OutboundReference{Tag: "sub/upstream"}, h2Opts.Detour)
	require.Equal(t, "en0", h2Opts.BindInterface)
	require.Equal(t, &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "zt-masque.cloudflareclient.com",
		Insecure:   false,
	}, h2Opts.TLS)

	// Override on_demand=true
	_, endpointsTrue, err := ParseSubscription(
		context.Background(),
		yamlDoc,
		nil,
		&option.OverrideTLSOptions{Insecure: common.Ptr(true)},
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.NoError(t, err)
	h2OptsTrue := endpointsTrue[0].Options.(*option.MASQUEClientEndpointOptions)
	require.True(t, h2OptsTrue.OnDemand)
	require.False(t, h2OptsTrue.TLS.Insecure)

	// Override on_demand=false
	_, endpointsFalse, err := ParseSubscription(
		context.Background(),
		yamlDoc,
		nil,
		nil,
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
		"sub",
	)
	require.NoError(t, err)
	h2OptsFalse := endpointsFalse[0].Options.(*option.MASQUEClientEndpointOptions)
	require.False(t, h2OptsFalse.OnDemand)

	// End-to-end masque.NewClientEndpoint construction check (no network dial).
	ctx := service.ContextWith[adapter.NetworkManager](context.Background(), stubMASQUENetworkManager{})
	// Remove detour so NewClientEndpoint doesn't need an OutboundManager lookup in this unit test.
	h2OptsTrue.Detour = option.OutboundReference{}
	epH2, err := masque.NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "sub/warp-h2", *h2OptsTrue)
	require.NoError(t, err)
	onDemandEP, ok := epH2.(adapter.OnDemandEndpoint)
	require.True(t, ok)
	require.True(t, onDemandEP.OnDemand())

	h3OptsTrue := endpointsTrue[1].Options.(*option.MASQUEClientEndpointOptions)
	// Omitted network (version=0) succeeds in both QUIC and non-QUIC builds (falls back to WARP H2 when QUIC is absent).
	require.Equal(t, 0, h3OptsTrue.Version)
	require.False(t, h3OptsTrue.DisableVersionFallback)
	epOmitted, err := masque.NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "sub/warp-omitted", *h3OptsTrue)
	require.NoError(t, err)
	require.True(t, epOmitted.(adapter.OnDemandEndpoint).OnDemand())

	// Explicit version=3 succeeds with QUIC and fails with ErrQUICNotIncluded without QUIC.
	explicitH3 := *h3OptsTrue
	explicitH3.Version = 3
	epH3, err := masque.NewClientEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "sub/warp-h3", explicitH3)
	if http.NewHTTP3Client != nil {
		require.NoError(t, err)
		require.True(t, epH3.(adapter.OnDemandEndpoint).OnDemand())
	} else {
		require.ErrorIs(t, err, C.ErrQUICNotIncluded)
	}
}

func TestClashMASQUEMixedWithShadowTLS(t *testing.T) {
	t.Parallel()
	keys := generateClashMASQUETestKeys(t)
	yamlDoc := fmt.Sprintf(`
proxies:
  - name: "warp [shadowtls]"
    type: masque
    server: 162.159.198.1
    port: 443
    private-key: %q
    public-key: %q
    ip: 172.16.0.2
  - name: warp
    type: ss
    server: 192.0.2.50
    port: 443
    cipher: aes-128-gcm
    password: ss-pw
    plugin: shadow-tls
    plugin-opts:
      host: stls.example.com
      password: stls-pw
      version: 3
`, keys.privateKeySEC1, keys.publicKeySPKI)

	dialerOverride := &option.OverrideDialerOptions{
		BindInterface: common.Ptr("eth0"),
	}
	outbounds, endpoints, err := ParseSubscription(
		t.Context(),
		yamlDoc,
		dialerOverride,
		nil,
		nil,
		nil,
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 1)
	require.Equal(t, C.TypeMASQUEClient, endpoints[0].Type)
	require.Equal(t, "warp [shadowtls]", endpoints[0].Tag)
	require.Equal(t, "eth0", endpoints[0].Options.(*option.MASQUEClientEndpointOptions).BindInterface)

	require.Len(t, outbounds, 2)
	require.Equal(t, C.TypeShadowsocks, outbounds[0].Type)
	require.Equal(t, "warp", outbounds[0].Tag)
	ssOpts := outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/warp [shadowtls #2]"}, ssOpts.Detour)
	require.Empty(t, ssOpts.BindInterface)

	require.Equal(t, C.TypeShadowTLS, outbounds[1].Type)
	require.Equal(t, "warp [shadowtls #2]", outbounds[1].Tag)
	stlsOpts := outbounds[1].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, "eth0", stlsOpts.BindInterface)
}
