package parser

import (
	"reflect"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestParseClashShadowTLSShadowsocks(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: ss-default-v2
    type: ss
    server: 192.0.2.10
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: "  ss-pass  "
    udp: true
    udp-over-tcp: true
    client-fingerprint: chrome
    dialer-proxy: relay
    tfo: true
    mptcp: true
    interface-name: eth0
    routing-mark: 1234
    plugin: shadow-tls
    plugin-opts:
      host: decoy.example.com
      password: "  stls-pass  "
  - name: relay
    type: socks5
    server: 192.0.2.1
    port: 1080
`
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 3)

	// Primary outbounds preserve subscription order; helpers are appended after.
	require.Equal(t, "ss-default-v2", outbounds[0].Tag)
	require.Equal(t, C.TypeShadowsocks, outbounds[0].Type)
	require.Equal(t, "relay", outbounds[1].Tag)
	require.Equal(t, C.TypeSOCKS, outbounds[1].Type)
	require.Equal(t, "ss-default-v2 [shadowtls]", outbounds[2].Tag)
	require.Equal(t, C.TypeShadowTLS, outbounds[2].Type)

	ssOpts := outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	require.Empty(t, ssOpts.Server)
	require.Zero(t, ssOpts.ServerPort)
	require.Empty(t, ssOpts.Plugin)
	require.Empty(t, ssOpts.PluginOptions)
	require.Equal(t, "2022-blake3-aes-128-gcm", ssOpts.Method)
	require.Equal(t, "  ss-pass  ", ssOpts.Password)
	require.Equal(t, option.OutboundReference{Tag: "ss-default-v2 [shadowtls]"}, ssOpts.Detour)
	require.False(t, ssOpts.TCPFastOpen)
	require.False(t, ssOpts.TCPMultiPath)
	require.Empty(t, ssOpts.BindInterface)
	require.Zero(t, ssOpts.RoutingMark)
	require.Equal(t, option.NetworkList(""), ssOpts.Network)
	require.NotNil(t, ssOpts.UDPOverTCP)
	require.True(t, ssOpts.UDPOverTCP.Enabled)
	require.Equal(t, uint8(1), ssOpts.UDPOverTCP.Version)

	stlsOpts := outbounds[2].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, "192.0.2.10", stlsOpts.Server)
	require.Equal(t, uint16(443), stlsOpts.ServerPort)
	require.Equal(t, 2, stlsOpts.Version)
	require.Equal(t, "  stls-pass  ", stlsOpts.Password)
	require.Equal(t, option.OutboundReference{Tag: "relay"}, stlsOpts.Detour)
	require.True(t, stlsOpts.TCPFastOpen)
	require.True(t, stlsOpts.TCPMultiPath)
	require.Equal(t, "eth0", stlsOpts.BindInterface)
	require.Equal(t, option.FwMark(1234), stlsOpts.RoutingMark)
	require.NotNil(t, stlsOpts.TLS)
	require.True(t, stlsOpts.TLS.Enabled)
	require.Equal(t, "decoy.example.com", stlsOpts.TLS.ServerName)
	require.Equal(t, badoption.Listable[string]{"h2", "http/1.1"}, stlsOpts.TLS.ALPN)
	require.NotNil(t, stlsOpts.TLS.UTLS)
	require.True(t, stlsOpts.TLS.UTLS.Enabled)
	require.Equal(t, "chrome", stlsOpts.TLS.UTLS.Fingerprint)
}

func TestParseClashShadowTLSSnell(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: snell-v4
    type: snell
    server: 192.0.2.20
    port: 8443
    psk: "my-snell-psk-value"
    userkey: "my-userkey"
    version: 4
    reuse: true
    udp: true
    tfo: true
    client-fingerprint: firefox
    obfs-opts:
      mode: shadow-tls
      host: snell.example.com
      password: stls-snell-password
      version: 3
      alpn:
        - http/1.1
  - name: snell-v6
    type: snell
    server: 192.0.2.21
    port: 443
    psk: "twelve-chars-psk"
    version: 6
    mode: unshaped
    udp: true
    obfs-opts:
      mode: ShadowTLS
      host: snell6.example.com
      password: p6
      version: 3
  - name: snell-v2-default-clamp
    type: snell
    server: 192.0.2.22
    port: 443
    psk: "v2-psk"
    version: 2
    reuse: true
    udp: true
    obfs-opts:
      mode: " shadow-tls "
      host: snell2.example.com
      version: 1
      client-fingerprint: chrome
  - name: snell-default-v1
    type: snell
    server: 192.0.2.23
    port: 443
    psk: "v1-psk"
    obfs-opts:
      mode: shadow-tls
      host: snell1.example.com
  - name: snell-plain-http
    type: snell
    server: 192.0.2.24
    port: 443
    psk: "plain-psk"
    version: 4
    obfs-opts:
      mode: http
      host: bing.com
`
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 9) // 5 primaries + 4 helpers

	// snell-v4
	v4 := outbounds[0].Options.(*option.SnellOutboundOptions)
	require.Equal(t, 4, v4.Version)
	require.Empty(t, v4.Server)
	require.Zero(t, v4.ServerPort)
	require.Equal(t, "my-snell-psk-value", v4.PSK)
	require.Equal(t, "my-userkey", v4.UserKey)
	require.True(t, v4.Reuse)
	require.Equal(t, clashSnellNetworks(true), v4.Network)
	require.Empty(t, v4.ObfsOptions.ObfsMode)
	require.Empty(t, v4.ObfsOptions.ObfsHost)
	require.Equal(t, option.OutboundReference{Tag: "snell-v4 [shadowtls]"}, v4.Detour)

	v4Helper := outbounds[5].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, "snell-v4 [shadowtls]", outbounds[5].Tag)
	require.Equal(t, "192.0.2.20", v4Helper.Server)
	require.Equal(t, uint16(8443), v4Helper.ServerPort)
	require.Equal(t, 3, v4Helper.Version)
	require.Equal(t, "stls-snell-password", v4Helper.Password)
	require.True(t, v4Helper.TCPFastOpen)
	require.Equal(t, "snell.example.com", v4Helper.TLS.ServerName)
	require.Equal(t, badoption.Listable[string]{"http/1.1"}, v4Helper.TLS.ALPN)
	require.NotNil(t, v4Helper.TLS.UTLS)
	require.Equal(t, "firefox", v4Helper.TLS.UTLS.Fingerprint)

	// snell-v6
	v6 := outbounds[1].Options.(*option.SnellOutboundOptions)
	require.Equal(t, 6, v6.Version)
	require.Equal(t, "unshaped", v6.V6Options.Mode)
	require.Equal(t, clashSnellNetworks(true), v6.Network)
	require.Equal(t, option.OutboundReference{Tag: "snell-v6 [shadowtls]"}, v6.Detour)

	// snell-v2: reuse and udp clamped off for version < 3; ShadowTLS v1 disables uTLS
	v2 := outbounds[2].Options.(*option.SnellOutboundOptions)
	require.Equal(t, 2, v2.Version)
	require.False(t, v2.Reuse)
	require.Equal(t, option.NetworkList(N.NetworkTCP), v2.Network)
	v2Helper := outbounds[7].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, 1, v2Helper.Version)
	require.Nil(t, v2Helper.TLS.UTLS)

	// snell-default-v1
	v1 := outbounds[3].Options.(*option.SnellOutboundOptions)
	require.Equal(t, 1, v1.Version)
	require.Equal(t, option.NetworkList(N.NetworkTCP), v1.Network)

	// snell-plain-http untouched
	plain := outbounds[4].Options.(*option.SnellOutboundOptions)
	require.Equal(t, "192.0.2.24", plain.Server)
	require.Equal(t, "http", plain.ObfsOptions.ObfsMode)
	require.Equal(t, "bing.com", plain.ObfsOptions.ObfsHost)
}

func TestParseClashShadowTLSNetworkMatrix(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: ss-udp-only
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    udp: true
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
  - name: ss-udp-uot-v2
    type: ss
    server: 192.0.2.2
    port: 443
    cipher: aes-128-gcm
    password: pw
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
  - name: ss-no-udp-uot
    type: ss
    server: 192.0.2.3
    port: 443
    cipher: aes-128-gcm
    password: pw
    udp: false
    udp-over-tcp: true
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
  - name: ss-udp-smux
    type: ss
    server: 192.0.2.4
    port: 443
    cipher: aes-128-gcm
    password: pw
    udp: true
    smux:
      enabled: true
      protocol: h2mux
      padding: true
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
  - name: ss-udp-smux-only-tcp
    type: ss
    server: 192.0.2.5
    port: 443
    cipher: aes-128-gcm
    password: pw
    udp: true
    smux:
      enabled: true
      protocol: h2mux
      only-tcp: true
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
`
	outbounds, _, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Len(t, outbounds, 10)

	byTag := make(map[string]*option.ShadowsocksOutboundOptions)
	for _, ob := range outbounds {
		if ob.Type == C.TypeShadowsocks {
			byTag[ob.Tag] = ob.Options.(*option.ShadowsocksOutboundOptions)
		}
	}
	require.Equal(t, option.NetworkList(N.NetworkTCP), byTag["ss-udp-only"].Network)
	require.Nil(t, byTag["ss-udp-only"].UDPOverTCP)

	require.Equal(t, option.NetworkList(""), byTag["ss-udp-uot-v2"].Network)
	require.NotNil(t, byTag["ss-udp-uot-v2"].UDPOverTCP)
	require.True(t, byTag["ss-udp-uot-v2"].UDPOverTCP.Enabled)
	require.Equal(t, uint8(2), byTag["ss-udp-uot-v2"].UDPOverTCP.Version)

	require.Equal(t, option.NetworkList(N.NetworkTCP), byTag["ss-no-udp-uot"].Network)

	require.Equal(t, option.NetworkList(""), byTag["ss-udp-smux"].Network)
	require.NotNil(t, byTag["ss-udp-smux"].Multiplex)
	require.True(t, byTag["ss-udp-smux"].Multiplex.Enabled)
	require.Equal(t, "h2mux", byTag["ss-udp-smux"].Multiplex.Protocol)
	require.True(t, byTag["ss-udp-smux"].Multiplex.Padding)

	require.Equal(t, option.NetworkList(N.NetworkTCP), byTag["ss-udp-smux-only-tcp"].Network)
}

func TestParseClashShadowTLSCertificatesALPNAndWeakTypes(t *testing.T) {
	t.Parallel()
	const content = `
base_opts: &base_opts
  host: anchor.example.com
  password: "anchor-password"
  version: "3"
proxies:
  - name: inline-pem
    type: ss
    server: 192.0.2.10
    port: "443"
    cipher: dummy
    password: pw
    udp: 1
    udp-over-tcp: "true"
    client-fingerprint: none
    plugin: SHADOWTLS
    plugin-opts:
      <<: *base_opts
      alpn: []
      skip-cert-verify: true
      name-cert-verify: cert.example.com
      fingerprint: "AA:BB:CC"
      certificate: |
        -----BEGIN CERTIFICATE-----
        MIIB
        -----END CERTIFICATE-----
      private-key: |
        -----BEGIN PRIVATE KEY-----
        MIIE
        -----END PRIVATE KEY-----
  - name: file-path-pem
    type: ss
    server: 192.0.2.11
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: file.example.com
      skip-cert-verify: true
      name-cert-verify: verify.example.com
      certificate: /tmp/client.pem
      private-key: /tmp/client.key
`
	outbounds, _, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Len(t, outbounds, 4)

	ss0 := outbounds[0].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, "none", ss0.Method) // dummy -> none
	require.Equal(t, option.NetworkList(""), ss0.Network)

	h0 := outbounds[2].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, uint16(443), h0.ServerPort)
	require.Equal(t, 3, h0.Version)
	require.Equal(t, "anchor-password", h0.Password)
	require.Equal(t, "anchor.example.com", h0.TLS.ServerName)
	require.NotNil(t, h0.TLS.ALPN)
	require.Empty(t, h0.TLS.ALPN)
	require.Nil(t, h0.TLS.UTLS) // client-fingerprint: none
	require.Equal(t, "AA:BB:CC", h0.TLS.CertificatePinSHA256)
	require.Equal(t, "cert.example.com", h0.TLS.CertificateServerName)
	require.True(t, h0.TLS.Insecure) // fingerprint present -> keep skip-cert-verify
	require.Equal(t, badoption.Listable[string]{"-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"}, h0.TLS.ClientCertificate)
	require.Empty(t, h0.TLS.ClientCertificatePath)
	require.Equal(t, badoption.Listable[string]{"-----BEGIN PRIVATE KEY-----", "MIIE", "-----END PRIVATE KEY-----"}, h0.TLS.ClientKey)
	require.Empty(t, h0.TLS.ClientKeyPath)

	// name-cert-verify without fingerprint clears Insecure so name verification stays active
	h1 := outbounds[3].Options.(*option.ShadowTLSOutboundOptions)
	require.False(t, h1.TLS.Insecure)
	require.Equal(t, "verify.example.com", h1.TLS.CertificateServerName)
	require.Equal(t, "/tmp/client.pem", h1.TLS.ClientCertificatePath)
	require.Equal(t, "/tmp/client.key", h1.TLS.ClientKeyPath)

	// Remote context rejects subscription-supplied local cert/key file paths, keeps inline PEM.
	remoteOutbounds, _, err := ParseClashSubscription(WithRejectSubscriptionCertPaths(t.Context()), content)
	require.NoError(t, err)
	require.Len(t, remoteOutbounds, 2)
	require.Equal(t, "inline-pem", remoteOutbounds[0].Tag)
	require.Equal(t, "inline-pem [shadowtls]", remoteOutbounds[1].Tag)
}

func TestParseClashShadowTLSInvalidNodesSkippedAndReusedProxy(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: bad-version-zero
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
      version: 0
  - name: bad-version-4
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
      version: 4
  - name: missing-host
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      version: 3
  - name: half-mtls
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
      certificate: /tmp/only-cert.pem
  - name: wildcard-name-verify
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
      name-cert-verify: "*"
  - name: bad-snell-mode
    type: snell
    server: 192.0.2.1
    port: 443
    psk: "twelve-chars-psk"
    version: 6
    mode: invalid-mode
    obfs-opts:
      mode: shadow-tls
      host: a.example.com
  - name: "   "
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
  - name: valid-sibling
    type: ss
    server: 192.0.2.9
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: ok.example.com
  - name: normal-obfs-ss
    type: ss
    server: 192.0.2.8
    port: 8388
    cipher: aes-128-gcm
    password: pw
    plugin: obfs
    plugin-opts:
      mode: tls
      host: bing.com
`
	outbounds, _, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Len(t, outbounds, 3)
	require.Equal(t, "valid-sibling", outbounds[0].Tag)
	require.Equal(t, "normal-obfs-ss", outbounds[1].Tag)
	require.Equal(t, "valid-sibling [shadowtls]", outbounds[2].Tag)

	// Reusing ClashProxy clears stale state when subsequent ShadowTLS proxy is invalid.
	var reused ClashProxy
	require.NoError(t, yaml.Unmarshal([]byte(`
name: good
type: ss
server: 192.0.2.1
port: 443
cipher: aes-128-gcm
password: pw
plugin: shadow-tls
plugin-opts:
  host: ok.example.com
`), &reused))
	require.Equal(t, C.TypeShadowsocks, reused.SingType)
	require.NotNil(t, reused.Options)
	// Direct Build() never returns a broken naked SS with Plugin: "shadow-tls".
	require.Nil(t, reused.Build().Options)

	require.NoError(t, yaml.Unmarshal([]byte(`
name: bad
type: ss
server: 192.0.2.1
port: 443
cipher: aes-128-gcm
password: pw
plugin: shadow-tls
plugin-opts:
  version: 99
`), &reused))
	require.Empty(t, reused.SingType)
	require.Nil(t, reused.Options)
}

func TestParseClashShadowTLSTagCollisionsAndDeterminism(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: HK
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw1
    plugin: shadow-tls
    plugin-opts:
      host: h1.example.com
      password: st1
      version: 3
  - name: HK
    type: ss
    server: 192.0.2.2
    port: 443
    cipher: aes-128-gcm
    password: pw2
    plugin: shadow-tls
    plugin-opts:
      host: h2.example.com
      password: st2
      version: 2
  - name: "HK [shadowtls]"
    type: socks5
    server: 192.0.2.3
    port: 1080
  - name: "WG [shadowtls]"
    type: wireguard
    server: 192.0.2.4
    port: 51820
    private-key: priv
    public-key: pub
    ip: 10.0.0.2
  - name: WG
    type: snell
    server: 192.0.2.5
    port: 443
    psk: psk-val
    version: 4
    obfs-opts:
      mode: shadow-tls
      host: wg.example.com
  - name: chained
    type: trojan
    server: 192.0.2.6
    port: 443
    password: tp
    dialer-proxy: HK
`
	firstOut, firstEP, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Len(t, firstEP, 1)
	require.Equal(t, "WG [shadowtls]", firstEP[0].Tag)
	require.Len(t, firstOut, 8) // 5 primaries + 3 helpers

	// Both duplicate HK nodes avoid colliding with existing "HK [shadowtls]" socks5 node
	// and each binds to its own distinct helper tag.
	ss1 := firstOut[0].Options.(*option.ShadowsocksOutboundOptions)
	ss2 := firstOut[1].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "HK [shadowtls #2]"}, ss1.Detour)
	require.Equal(t, option.OutboundReference{Tag: "HK [shadowtls #3]"}, ss2.Detour)
	require.Equal(t, "HK [shadowtls #2]", firstOut[5].Tag)
	require.Equal(t, "st1", firstOut[5].Options.(*option.ShadowTLSOutboundOptions).Password)
	require.Equal(t, "HK [shadowtls #3]", firstOut[6].Tag)
	require.Equal(t, "st2", firstOut[6].Options.(*option.ShadowTLSOutboundOptions).Password)

	// Snell named WG avoids colliding with WireGuard endpoint "WG [shadowtls]".
	snellOpt := firstOut[3].Options.(*option.SnellOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "WG [shadowtls #2]"}, snellOpt.Detour)
	require.Equal(t, "WG [shadowtls #2]", firstOut[7].Tag)

	// Chained dialer-proxy still targets HK (the SS node), not the helper.
	chainedOpt := firstOut[4].Options.(*option.TrojanOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "HK"}, chainedOpt.Detour)

	// Repeated parses produce identical output for hot-update reflect.DeepEqual stability.
	for range 20 {
		out, ep, err := ParseClashSubscription(t.Context(), content)
		require.NoError(t, err)
		require.True(t, reflect.DeepEqual(firstOut, out))
		require.True(t, reflect.DeepEqual(firstEP, ep))
	}
}

func TestClashShadowTLSReviewRegressions(t *testing.T) {
	t.Parallel()
	const content = `
proxies:
  - name: plain-ss-weak-only-tcp
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: pw1
    smux:
      enabled: true
      only-tcp: "true"
  - name: plain-trojan-int-only-tcp
    type: trojan
    server: 192.0.2.11
    port: 443
    password: pw2
    smux:
      enabled: true
      only-tcp: 1
  - name: snell-v5-shadowtls
    type: snell
    server: 192.0.2.12
    port: 443
    psk: psk-v5
    userkey: uk-v5
    version: 5
    reuse: true
    udp: true
    obfs-opts:
      mode: shadow-tls
      host: snell5.example.com
      password: st5
      version: 3
  - name: ss-bad-alpn-types
    type: ss
    server: 192.0.2.13
    port: 443
    cipher: aes-128-gcm
    password: pw3
    plugin: shadow-tls
    plugin-opts:
      host: bad.example.com
      alpn:
        - h2
        - false
        - 123
`
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	// 3 valid primaries (plain SS, plain Trojan, Snell v5->v4) + 1 helper; ss-bad-alpn-types skipped.
	require.Len(t, outbounds, 4)
	require.Equal(t, "plain-ss-weak-only-tcp", outbounds[0].Tag)
	require.Equal(t, "plain-trojan-int-only-tcp", outbounds[1].Tag)
	require.Equal(t, "snell-v5-shadowtls", outbounds[2].Tag)
	require.Equal(t, "snell-v5-shadowtls [shadowtls]", outbounds[3].Tag)

	snellOpt := outbounds[2].Options.(*option.SnellOutboundOptions)
	require.Equal(t, 4, snellOpt.Version, "Snell v5 over ShadowTLS must normalize to v4 so QUIC traffic uses UDP-over-TCP instead of UDP QUIC proxy")
	require.Equal(t, "psk-v5", snellOpt.PSK)
	require.Equal(t, "uk-v5", snellOpt.UserKey)
	require.True(t, snellOpt.Reuse)
	require.Equal(t, clashSnellNetworks(true), snellOpt.Network)
}
