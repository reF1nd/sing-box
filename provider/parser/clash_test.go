package parser

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestParseClashVLESSEncryption(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
proxies:
  - name: vless-unset
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
  - name: vless-none
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
    tls: true
  - name: vless-none-upper
    type: vless
    server: 192.0.2.3
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: NONE
    tls: true
  - name: vless-none-space
    type: vless
    server: 192.0.2.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: " none "
    tls: true
  - name: vless-empty
    type: vless
    server: 192.0.2.5
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: ""
    tls: true
  - name: vless-null
    type: vless
    server: 192.0.2.6
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: null
    tls: true
  - name: vless-mlkem
    type: vless
    server: 192.0.2.7
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
    tls: true
  - name: vless-auto
    type: vless
    server: 192.0.2.8
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: auto
    tls: true
  - name: socks-ok
    type: socks5
    server: 192.0.2.9
    port: 1080
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 7)

	wantTags := []string{
		"vless-unset",
		"vless-none",
		"vless-none-upper",
		"vless-none-space",
		"vless-empty",
		"vless-null",
		"socks-ok",
	}
	for i, tag := range wantTags {
		require.Equal(t, tag, outbounds[i].Tag)
		if tag == "socks-ok" {
			require.Equal(t, C.TypeSOCKS, outbounds[i].Type)
		} else {
			require.Equal(t, C.TypeVLESS, outbounds[i].Type)
			options, ok := outbounds[i].Options.(*option.VLESSOutboundOptions)
			require.True(t, ok)
			require.Equal(t, "11111111-1111-1111-1111-111111111111", options.UUID)
		}
	}
}

func TestClashConfigUnmarshalVLESSEncryption(t *testing.T) {
	var config ClashConfig
	err := yaml.Unmarshal([]byte(`
proxies:
  - name: vless-ok
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: none
  - name: vless-enc
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
  - name: trojan-ok
    type: trojan
    server: 192.0.2.3
    port: 443
    password: secret
`), &config)
	require.NoError(t, err)
	require.Len(t, config.Proxies, 3)

	require.Equal(t, C.TypeVLESS, config.Proxies[0].SingType)
	_, ok := config.Proxies[0].Options.(*VlessOption)
	require.True(t, ok)

	require.Equal(t, "vless-enc", config.Proxies[1].Name)
	require.Equal(t, "vless", config.Proxies[1].Type)
	require.Empty(t, config.Proxies[1].SingType)
	require.Nil(t, config.Proxies[1].Options)
	built := config.Proxies[1].Build()
	require.Empty(t, built.Type)
	require.Nil(t, built.Options)

	require.Equal(t, C.TypeTrojan, config.Proxies[2].SingType)
	require.NotNil(t, config.Proxies[2].Options)

	t.Run("reused ClashProxy clears stale state", func(t *testing.T) {
		var reused ClashProxy
		require.NoError(t, yaml.Unmarshal([]byte(`
name: vless-ok
type: vless
server: 192.0.2.1
port: 443
uuid: 11111111-1111-1111-1111-111111111111
`), &reused))
		require.Equal(t, C.TypeVLESS, reused.SingType)
		require.NotNil(t, reused.Options)

		require.NoError(t, yaml.Unmarshal([]byte(`
name: vless-enc
type: vless
server: 192.0.2.2
port: 443
uuid: 11111111-1111-1111-1111-111111111111
encryption: mlkem768x25519plus.native.0rtt.test-key
`), &reused))
		require.Empty(t, reused.SingType)
		require.Nil(t, reused.Options)
	})
}

func TestParseClashVLESSEncryptionYAMLValues(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
base_enc: &base_enc
  type: vless
  server: 192.0.2.1
  port: 443
  uuid: 11111111-1111-1111-1111-111111111111
  encryption: &enc_val mlkem768x25519plus.native.0rtt.test-key
proxies:
  - name: alias-enc
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: *enc_val
  - name: merge-inherited-enc
    <<: *base_enc
  - name: merge-override-none
    <<: *base_enc
    encryption: none
  - name: int-enc
    type: vless
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: 123
  - name: bool-enc
    type: vless
    server: 192.0.2.3
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: true
  - name: seq-enc
    type: vless
    server: 192.0.2.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: [none]
  - name: map-enc
    type: vless
    server: 192.0.2.5
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption:
      mode: none
  - name: sibling-ok
    type: trojan
    server: 192.0.2.6
    port: 443
    password: secret
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 2)
	require.Equal(t, "merge-override-none", outbounds[0].Tag)
	require.Equal(t, C.TypeVLESS, outbounds[0].Type)
	require.Equal(t, "sibling-ok", outbounds[1].Tag)
	require.Equal(t, C.TypeTrojan, outbounds[1].Type)

	t.Run("syntax error still fails", func(t *testing.T) {
		_, _, err := ParseClashSubscription(t.Context(), "proxies:\n  - [unclosed")
		require.Error(t, err)
	})
}

func TestParseClashVLESSEncryptionAllUnsupported(t *testing.T) {
	content := `
proxies:
  - name: vless-enc
    type: vless
    server: 192.0.2.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    encryption: mlkem768x25519plus.native.0rtt.test-key
`
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), content)
	require.NoError(t, err)
	require.Empty(t, outbounds)
	require.Empty(t, endpoints)
}

func TestParseClashHysteria2ALPN(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
proxies:
  - name: hy2-out
    type: hysteria2
    server: 192.0.2.1
    port: 443
    password: "user:pass"
    alpn:
      - h3
      - h2
    skip-cert-verify: true
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	options, ok := outbounds[0].Options.(*option.Hysteria2OutboundOptions)
	require.True(t, ok)
	require.Equal(t, "user:pass", options.Password)
	require.NotNil(t, options.TLS)
	require.True(t, options.TLS.Enabled)
	require.True(t, options.TLS.Insecure)
	require.Equal(t, badoption.Listable[string]{"h3", "h2"}, options.TLS.ALPN)
}

func TestParseClashNullYAMLDocumentDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"null", "~", "# comment only\n"} {
		t.Run(payload, func(t *testing.T) {
			t.Parallel()
			require.NotPanics(t, func() {
				outbounds, endpoints, err := ParseClashSubscription(t.Context(), payload)
				require.NoError(t, err)
				require.Empty(t, outbounds)
				require.Empty(t, endpoints)
			})
		})
	}
}

func TestParseClashProtocolDurations(t *testing.T) {
	t.Parallel()
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
x-hop: &hop_range "10-20"
x-hb: &tuic_hb 1500
proxies:
  - name: anytls-durations
    type: anytls
    server: 192.0.2.1
    port: 443
    password: pass
    idle-session-check-interval: 60
    idle-session-timeout: "120"
    min-idle-session: 2
  - name: tuic-ms
    type: tuic
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: *tuic_hb
  - name: tuic-str-ms
    type: tuic
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: "10000"
  - name: hy1-sec
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: 10
  - name: hy1-min-valid
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: 5
  - name: hy1-min-valid-str
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: "5"
  - name: hy2-int
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: 30
  - name: hy2-str-int
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "45"
  - name: hy2-small-int
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: 3
  - name: hy2-range-alias
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: *hop_range
  - name: hy2-range-reversed
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "20-10"
  - name: hy2-range-equal
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "10-10"
  - name: hy2-range-min-clamp
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "3-10"
  - name: hy2-range-both-clamp
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "1-3"
  - name: hy2-range-zero-start
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "0-60"
  - name: hy2-range-zero-start-small-end
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "0-20"
  - name: hy2-range-reversed-zero
    type: hysteria2
    server: 192.0.2.4
    port: 443
    ports: 20000-20010
    password: pass
    hop-interval: "60-0"
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 17)

	anyTLSOpts := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
	require.Equal(t, 60*time.Second, anyTLSOpts.IdleSessionCheckInterval.Build())
	require.Equal(t, 120*time.Second, anyTLSOpts.IdleSessionTimeout.Build())
	require.Equal(t, 2, anyTLSOpts.MinIdleSession)

	tuicOpts := outbounds[1].Options.(*option.TUICOutboundOptions)
	require.Equal(t, 1500*time.Millisecond, tuicOpts.Heartbeat.Build())

	tuicStrOpts := outbounds[2].Options.(*option.TUICOutboundOptions)
	require.Equal(t, 10*time.Second, tuicStrOpts.Heartbeat.Build())

	hy1Opts := outbounds[3].Options.(*option.HysteriaOutboundOptions)
	require.Equal(t, 10*time.Second, hy1Opts.HopInterval.Build())
	require.Equal(t, 5*time.Second, outbounds[4].Options.(*option.HysteriaOutboundOptions).HopInterval.Build())
	require.Equal(t, 5*time.Second, outbounds[5].Options.(*option.HysteriaOutboundOptions).HopInterval.Build())

	hy2Cases := []struct {
		index   int
		wantMin time.Duration
		wantMax time.Duration
	}{
		{index: 6, wantMin: 30 * time.Second, wantMax: 0},
		{index: 7, wantMin: 45 * time.Second, wantMax: 0},
		{index: 8, wantMin: 5 * time.Second, wantMax: 0},
		{index: 9, wantMin: 10 * time.Second, wantMax: 20 * time.Second},
		{index: 10, wantMin: 10 * time.Second, wantMax: 20 * time.Second},
		{index: 11, wantMin: 10 * time.Second, wantMax: 10 * time.Second},
		{index: 12, wantMin: 5 * time.Second, wantMax: 10 * time.Second},
		{index: 13, wantMin: 5 * time.Second, wantMax: 5 * time.Second},
		{index: 14, wantMin: 30 * time.Second, wantMax: 60 * time.Second},
		{index: 15, wantMin: 30 * time.Second, wantMax: 30 * time.Second},
		{index: 16, wantMin: 30 * time.Second, wantMax: 60 * time.Second},
	}
	for _, tc := range hy2Cases {
		hy2Opts := outbounds[tc.index].Options.(*option.Hysteria2OutboundOptions)
		require.Equal(t, tc.wantMin, hy2Opts.HopInterval.Build(), outbounds[tc.index].Tag)
		require.Equal(t, tc.wantMax, hy2Opts.HopIntervalMax.Build(), outbounds[tc.index].Tag)
	}
}

func TestParseClashDurationBoundariesAndFallback(t *testing.T) {
	t.Parallel()
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
x-base-anytls: &base_anytls_dur
  type: anytls
  server: 192.0.2.1
  port: 443
  password: pass
  idle-session-check-interval: 60
  idle-session-timeout: 120
proxies:
  - name: anytls-max-valid
    type: anytls
    server: 192.0.2.1
    port: 443
    password: pass
    idle-session-check-interval: 9223372036
    idle-session-timeout: 9223372037
  - name: anytls-invalid
    type: anytls
    server: 192.0.2.1
    port: 443
    password: pass
    idle-session-check-interval: -5
    idle-session-timeout: "30s"
  - name: anytls-non-scalar
    type: anytls
    server: 192.0.2.1
    port: 443
    password: pass
    idle-session-check-interval: [30]
    idle-session-timeout: {value: 30}
  - name: anytls-null-float-sci-huge
    <<: *base_anytls_dur
    idle-session-check-interval: null
    idle-session-timeout: 3.5
  - name: anytls-sci-and-huge-str
    <<: *base_anytls_dur
    idle-session-check-interval: 1e2
    idle-session-timeout: "99999999999999999999999"
  - name: tuic-max-valid
    type: tuic
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: 9223372036854
  - name: tuic-overflow
    type: tuic
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: 9223372036855
  - name: tuic-negative
    type: tuic
    server: 192.0.2.2
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    password: pass
    heartbeat-interval: -1
  - name: hy1-invalid
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: "10-20"
  - name: hy1-below-min-1
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: 1
  - name: hy1-below-min-4
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: 4
  - name: hy1-below-min-str-4
    type: hysteria
    server: 192.0.2.3
    port: 443
    ports: 20000-20010
    up: 10
    down: 10
    hop-interval: "4"
  - name: hy2-max-valid
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: 9223372036
  - name: hy2-overflow
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: 9223372037
  - name: hy2-range-overflow
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: "10-9223372037"
  - name: hy2-zero-range
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: "0-0"
  - name: hy2-invalid-range
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: "10-20-30"
  - name: hy2-invalid-str
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: "30s"
  - name: hy2-negative
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: -10
  - name: hy2-non-scalar
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: [10, 20]
  - name: hy2-null
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: null
  - name: hy2-float
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: 10.5
  - name: hy2-huge-str
    type: hysteria2
    server: 192.0.2.4
    port: 443
    password: pass
    hop-interval: "99999999999999999999999"
  - name: sibling-ok
    type: trojan
    server: 192.0.2.5
    port: 443
    password: secret
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 24)

	anyTLSMax := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
	require.Equal(t, time.Duration(9223372036)*time.Second, anyTLSMax.IdleSessionCheckInterval.Build())
	require.Zero(t, anyTLSMax.IdleSessionTimeout.Build())

	for _, idx := range []int{1, 2, 3, 4} {
		opts := outbounds[idx].Options.(*option.AnyTLSOutboundOptions)
		require.Zero(t, opts.IdleSessionCheckInterval.Build(), outbounds[idx].Tag)
		require.Zero(t, opts.IdleSessionTimeout.Build(), outbounds[idx].Tag)
	}

	tuicMax := outbounds[5].Options.(*option.TUICOutboundOptions)
	require.Equal(t, time.Duration(9223372036854)*time.Millisecond, tuicMax.Heartbeat.Build())

	for _, idx := range []int{6, 7} {
		opts := outbounds[idx].Options.(*option.TUICOutboundOptions)
		require.Zero(t, opts.Heartbeat.Build(), outbounds[idx].Tag)
	}

	for _, idx := range []int{8, 9, 10, 11} {
		opts := outbounds[idx].Options.(*option.HysteriaOutboundOptions)
		require.Zero(t, opts.HopInterval.Build(), outbounds[idx].Tag)
	}

	hy2Max := outbounds[12].Options.(*option.Hysteria2OutboundOptions)
	require.Equal(t, time.Duration(9223372036)*time.Second, hy2Max.HopInterval.Build())
	require.Zero(t, hy2Max.HopIntervalMax.Build())

	for _, idx := range []int{13, 14, 15, 16, 17, 18, 19, 20, 21, 22} {
		opts := outbounds[idx].Options.(*option.Hysteria2OutboundOptions)
		require.Zero(t, opts.HopInterval.Build(), outbounds[idx].Tag)
		require.Zero(t, opts.HopIntervalMax.Build(), outbounds[idx].Tag)
	}

	require.Equal(t, C.TypeTrojan, outbounds[23].Type)

	t.Run("reused ClashProxy clears previous state", func(t *testing.T) {
		var proxy ClashProxy
		require.NoError(t, yaml.Unmarshal([]byte("name: a\ntype: anytls\nserver: 192.0.2.1\nport: 443\npassword: p\nidle-session-timeout: 60\n"), &proxy))
		require.Equal(t, C.TypeAnyTLS, proxy.SingType)
		require.NotNil(t, proxy.Options)

		require.NoError(t, yaml.Unmarshal([]byte("name: b\ntype: unknown\n"), &proxy))
		require.Empty(t, proxy.SingType)
		require.Nil(t, proxy.Options)
	})
}

func TestParseBoxSubscriptionVLESSEncryption(t *testing.T) {
	registry := outbound.NewRegistry()
	outbound.Register[option.VLESSOutboundOptions](registry, C.TypeVLESS, nil)
	ctx := service.ContextWith[option.OutboundOptionsRegistry](t.Context(), registry)

	t.Run("valid vless json", func(t *testing.T) {
		outbounds, endpoints, err := ParseBoxSubscription(ctx, `{"outbounds":[{"type":"vless","tag":"vless-ok","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}]}`)
		require.NoError(t, err)
		require.Empty(t, endpoints)
		require.Len(t, outbounds, 1)
	})

	for _, enc := range []string{"mlkem768x25519plus.native.0rtt.test-key", "none"} {
		t.Run("rejects unknown encryption field/"+enc, func(t *testing.T) {
			_, _, err := ParseBoxSubscription(ctx, `{"outbounds":[{"type":"vless","tag":"vless-enc","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","encryption":"`+enc+`"}]}`)
			require.Error(t, err)
			require.Contains(t, err.Error(), `unknown field "encryption"`)
		})
	}
}

func TestParseClashSnellObfsOptions(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: snell-out
    type: snell
    server: 127.0.0.1
    port: 1080
    psk: password
    version: 5
    udp: true
    obfs-opts:
      mode: http
      host: example.com
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	snellOptions, ok := outbounds[0].Options.(*option.SnellOutboundOptions)
	require.True(t, ok)
	require.Equal(t, 5, snellOptions.Version)
	require.Equal(t, option.NetworkList("tcp\nudp"), snellOptions.Network)
	require.Equal(t, "http", snellOptions.ObfsOptions.ObfsMode)
	require.Equal(t, "example.com", snellOptions.ObfsOptions.ObfsHost)
}

func TestParseClashAnyTLSDisableReuse(t *testing.T) {
	outbounds, endpoints, err := ParseClashSubscription(context.Background(), `
proxies:
  - name: anytls-out
    type: anytls
    server: 127.0.0.1
    port: 443
    password: password
    disable-reuse: true
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 1)

	anyTLSOptions, ok := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
	require.True(t, ok)
	require.True(t, anyTLSOptions.DisableReuse)
}

func TestParseClashAnyTLSClientMetadata(t *testing.T) {
	t.Parallel()
	outbounds, endpoints, err := ParseClashSubscription(t.Context(), `
x-base: &base_anytls
  type: anytls
  server: 192.0.2.1
  port: 443
  password: password
  client-metadata: inherited
proxies:
  - name: with-metadata
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata: mihomo
  - name: with-empty
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata: ""
  - name: with-null
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata: null
  - name: without-metadata
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
  - name: merged-inherited
    <<: *base_anytls
  - name: merged-override-empty
    <<: *base_anytls
    client-metadata: ""
  - name: with-numeric-scalar
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata: 123
  - name: with-seq-non-scalar
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata: []
  - name: with-map-non-scalar
    type: anytls
    server: 192.0.2.1
    port: 443
    password: password
    client-metadata:
      client: mihomo
  - name: sibling-trojan
    type: trojan
    server: 192.0.2.2
    port: 443
    password: secret
`)
	require.NoError(t, err)
	require.Empty(t, endpoints)
	require.Len(t, outbounds, 10)

	expected := []struct {
		tag   string
		value *string
	}{
		{tag: "with-metadata", value: new("mihomo")},
		{tag: "with-empty", value: new("")},
		{tag: "with-null", value: nil},
		{tag: "without-metadata", value: nil},
		{tag: "merged-inherited", value: new("inherited")},
		{tag: "merged-override-empty", value: new("")},
		{tag: "with-numeric-scalar", value: new("123")},
		{tag: "with-seq-non-scalar", value: nil},
		{tag: "with-map-non-scalar", value: nil},
	}
	for i, tc := range expected {
		require.Equal(t, tc.tag, outbounds[i].Tag)
		opts, ok := outbounds[i].Options.(*option.AnyTLSOutboundOptions)
		require.True(t, ok)
		if tc.value == nil {
			require.Nil(t, opts.ClientMetadata)
		} else {
			require.NotNil(t, opts.ClientMetadata)
			require.Equal(t, *tc.value, *opts.ClientMetadata)
		}
	}
	require.Equal(t, "sibling-trojan", outbounds[9].Tag)
	require.Equal(t, C.TypeTrojan, outbounds[9].Type)
}

func TestParseSubscriptionClashAnyTLSOverrides(t *testing.T) {
	t.Parallel()
	const subWithMetadata = `
proxies:
  - name: anytls-node
    type: anytls
    server: 192.0.2.1
    port: 443
    password: secret
    idle-session-check-interval: 60
    idle-session-timeout: 120
    min-idle-session: 3
    client-metadata: mihomo
    disable-reuse: true
`
	const subWithEmpty = `
proxies:
  - name: anytls-node
    type: anytls
    server: 192.0.2.1
    port: 443
    password: secret
    client-metadata: ""
`
	const subWithoutMetadata = `
proxies:
  - name: anytls-node
    type: anytls
    server: 192.0.2.1
    port: 443
    password: secret
`
	testCases := []struct {
		name             string
		content          string
		override         *option.OverrideAnyTLSOptions
		wantMetadata     *string
		wantDisableReuse bool
		checkDurations   bool
	}{
		{
			name:         "unset metadata and nil override",
			content:      subWithoutMetadata,
			wantMetadata: nil,
		},
		{
			name:             "clash metadata preserved without override",
			content:          subWithMetadata,
			wantMetadata:     new("mihomo"),
			wantDisableReuse: true,
			checkDurations:   true,
		},
		{
			name:         "clash explicit empty metadata preserved without override",
			content:      subWithEmpty,
			wantMetadata: new(""),
		},
		{
			name:             "override replaces clash metadata",
			content:          subWithMetadata,
			override:         &option.OverrideAnyTLSOptions{ClientMetadata: new("custom")},
			wantMetadata:     new("custom"),
			wantDisableReuse: true,
			checkDurations:   true,
		},
		{
			name:             "override clears clash metadata to empty",
			content:          subWithMetadata,
			override:         &option.OverrideAnyTLSOptions{ClientMetadata: new("")},
			wantMetadata:     new(""),
			wantDisableReuse: true,
			checkDurations:   true,
		},
		{
			name:         "override sets metadata when clash omitted",
			content:      subWithoutMetadata,
			override:     &option.OverrideAnyTLSOptions{ClientMetadata: new("custom")},
			wantMetadata: new("custom"),
		},
		{
			name:             "disable_reuse override keeps clash metadata",
			content:          subWithMetadata,
			override:         &option.OverrideAnyTLSOptions{DisableReuse: new(false)},
			wantMetadata:     new("mihomo"),
			wantDisableReuse: false,
			checkDurations:   true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			outbounds, endpoints, err := ParseSubscription(t.Context(), tc.content, nil, nil, tc.override, "sub")
			require.NoError(t, err)
			require.Empty(t, endpoints)
			require.Len(t, outbounds, 1)

			opts, ok := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
			require.True(t, ok)
			require.Equal(t, "secret", opts.Password)
			require.Equal(t, tc.wantDisableReuse, opts.DisableReuse)
			if tc.wantMetadata == nil {
				require.Nil(t, opts.ClientMetadata)
			} else {
				require.NotNil(t, opts.ClientMetadata)
				require.Equal(t, *tc.wantMetadata, *opts.ClientMetadata)
			}
			if tc.checkDurations {
				require.Equal(t, 60*time.Second, opts.IdleSessionCheckInterval.Build())
				require.Equal(t, 120*time.Second, opts.IdleSessionTimeout.Build())
				require.Equal(t, 3, opts.MinIdleSession)
			}
		})
	}
}
