package parser

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestParseSubscriptionShadowTLSOverrides(t *testing.T) {
	t.Parallel()
	const clashSub = `
proxies:
  - name: ss-direct
    type: ss
    server: 192.0.2.10
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: orig.example.com
      password: stls-pw
      version: 3
  - name: ss-internal-relay
    type: ss
    server: 192.0.2.11
    port: 443
    cipher: aes-128-gcm
    password: pw
    dialer-proxy: relay
    plugin: shadow-tls
    plugin-opts:
      host: relay.example.com
      password: stls-pw
      version: 3
  - name: snell-ext-relay
    type: snell
    server: 192.0.2.12
    port: 443
    psk: psk-val
    version: 4
    dialer-proxy: external-not-in-sub
    obfs-opts:
      mode: shadow-tls
      host: snell.example.com
      password: stls-pw
      version: 3
  - name: relay
    type: socks5
    server: 192.0.2.1
    port: 1080
`
	dialerOverride := &option.OverrideDialerOptions{
		Detour:         &option.OutboundReference{Tag: "fallback-detour"},
		BindInterface:  common.Ptr("eth0"),
		TCPFastOpen:    common.Ptr(true),
		RoutingMark:    common.Ptr(option.FwMark(42)),
		DomainResolver: &option.DomainResolveOptions{Server: "dns-local"},
	}
	tlsOverride := &option.OverrideTLSOptions{
		ServerName:            common.Ptr("override.example.com"),
		Insecure:              common.Ptr(true),
		ClientCertificatePath: common.Ptr("/local/user-cert.pem"),
		ClientKeyPath:         common.Ptr("/local/user-key.pem"),
	}

	outbounds, _, err := ParseSubscription(
		WithRejectSubscriptionCertPaths(t.Context()),
		clashSub,
		dialerOverride,
		tlsOverride,
		nil,
		nil,
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, outbounds, 7)

	byTag := make(map[string]option.Outbound, len(outbounds))
	for _, ob := range outbounds {
		byTag[ob.Tag] = ob
	}

	// Generated SS/Snell primaries ONLY get prefixed internal helper detour; no physical dialer override.
	ssDirect := byTag["ss-direct"].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/ss-direct [shadowtls]"}, ssDirect.Detour)
	require.Empty(t, ssDirect.BindInterface)
	require.False(t, ssDirect.TCPFastOpen)
	require.Zero(t, ssDirect.RoutingMark)
	require.Nil(t, ssDirect.DomainResolver)

	snellExt := byTag["snell-ext-relay"].Options.(*option.SnellOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/snell-ext-relay [shadowtls]"}, snellExt.Detour)
	require.Empty(t, snellExt.BindInterface)
	require.Nil(t, snellExt.DomainResolver)

	// Helper without dialer-proxy receives override_dialer.detour + all physical dialer & TLS overrides.
	stDirect := byTag["ss-direct [shadowtls]"].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "fallback-detour"}, stDirect.Detour)
	require.Equal(t, "eth0", stDirect.BindInterface)
	require.True(t, stDirect.TCPFastOpen)
	require.Equal(t, option.FwMark(42), stDirect.RoutingMark)
	require.Equal(t, &option.DomainResolveOptions{Server: "dns-local"}, stDirect.DomainResolver)
	require.Equal(t, "override.example.com", stDirect.TLS.ServerName)
	require.True(t, stDirect.TLS.Insecure)
	require.Equal(t, "/local/user-cert.pem", stDirect.TLS.ClientCertificatePath)
	require.Equal(t, "/local/user-key.pem", stDirect.TLS.ClientKeyPath)

	// Helper with internal dialer-proxy keeps prefixed internal detour (not overwritten by override_dialer.detour).
	stInternal := byTag["ss-internal-relay [shadowtls]"].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, stInternal.Detour)
	require.Equal(t, "eth0", stInternal.BindInterface)

	// Helper with external dialer-proxy follows standard rule: external tag cleared, falls back to override_dialer.detour.
	stExt := byTag["snell-ext-relay [shadowtls]"].Options.(*option.ShadowTLSOutboundOptions)
	require.Equal(t, option.OutboundReference{Tag: "fallback-detour"}, stExt.Detour)

	// Native sing-box JSON shadowsocks still receives full override_dialer.
	outReg := outbound.NewRegistry()
	outbound.Register[option.ShadowsocksOutboundOptions](outReg, C.TypeShadowsocks, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, _ string, _ option.ShadowsocksOutboundOptions) (adapter.Outbound, error) {
		return nil, nil
	})
	nativeCtx := service.ContextWith[option.OutboundOptionsRegistry](t.Context(), outReg)
	const nativeJSON = `{"outbounds":[{"type":"shadowsocks","tag":"native-ss","server":"192.0.2.50","server_port":8388,"method":"aes-128-gcm","password":"pw"}]}`
	nativeOuts, _, err := ParseSubscription(nativeCtx, nativeJSON, dialerOverride, nil, nil, nil, "sub")
	require.NoError(t, err)
	require.Len(t, nativeOuts, 1)
	require.Equal(t, C.TypeShadowsocks, nativeOuts[0].Type)
	nativeSS := nativeOuts[0].Options.(*option.ShadowsocksOutboundOptions)
	require.Equal(t, "eth0", nativeSS.BindInterface)
	require.Equal(t, option.OutboundReference{Tag: "fallback-detour"}, nativeSS.Detour)
	require.Equal(t, &option.DomainResolveOptions{Server: "dns-local"}, nativeSS.DomainResolver)

	// override_tls with explicit ALPN overrides default ShadowTLS ALPN.
	alpnOverride := &option.OverrideTLSOptions{
		ALPN: common.Ptr(badoption.Listable[string]{"http/1.1"}),
	}
	alpnOuts, _, err := ParseSubscription(t.Context(), clashSub, nil, alpnOverride, nil, nil, "sub")
	require.NoError(t, err)
	for _, ob := range alpnOuts {
		if ob.Type == C.TypeShadowTLS {
			require.Equal(t, badoption.Listable[string]{"http/1.1"}, ob.Options.(*option.ShadowTLSOutboundOptions).TLS.ALPN)
		}
	}
}
