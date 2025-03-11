package parser

import (
	"context"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestOverrideAnyTLSOptions(t *testing.T) {
	testCases := []struct {
		name                   string
		clientMetadata         *string
		disableReuse           bool
		override               *option.OverrideAnyTLSOptions
		expectedClientMetadata *string
		expectedDisableReuse   bool
	}{
		{
			name: "preserve unset",
		},
		{
			name:                   "preserve value",
			clientMetadata:         common.Ptr("original-client/1.0"),
			disableReuse:           true,
			expectedClientMetadata: common.Ptr("original-client/1.0"),
			expectedDisableReuse:   true,
		},
		{
			name:           "clear",
			clientMetadata: common.Ptr("original-client/1.0"),
			disableReuse:   true,
			override: &option.OverrideAnyTLSOptions{
				ClientMetadata: common.Ptr(""),
				DisableReuse:   common.Ptr(false),
			},
			expectedClientMetadata: common.Ptr(""),
		},
		{
			name: "replace",
			override: &option.OverrideAnyTLSOptions{
				ClientMetadata: common.Ptr("custom-client/1.0"),
				DisableReuse:   common.Ptr(true),
			},
			expectedClientMetadata: common.Ptr("custom-client/1.0"),
			expectedDisableReuse:   true,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			outbounds := overrideOutbounds([]option.Outbound{{
				Type: C.TypeAnyTLS,
				Options: &option.AnyTLSOutboundOptions{
					ClientMetadata: testCase.clientMetadata,
					DisableReuse:   testCase.disableReuse,
				},
			}}, nil, nil, testCase.override, nil, "")
			options := outbounds[0].Options.(*option.AnyTLSOutboundOptions)
			require.Equal(t, testCase.expectedClientMetadata, options.ClientMetadata)
			require.Equal(t, testCase.expectedDisableReuse, options.DisableReuse)
		})
	}
}

func TestOverrideTLSOptionCertificatePinAndConflicts(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	outbounds := overrideOutbounds([]option.Outbound{{
		Type: C.TypeTrojan,
		Options: &option.TrojanOutboundOptions{
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:    true,
					ServerName: "example.com",
					Insecure:   true,
				},
			},
		},
	}}, nil, &option.OverrideTLSOptions{
		CertificatePinSHA256: common.Ptr(pin),
	}, nil, nil, "")
	tlsOpts := outbounds[0].Options.(*option.TrojanOutboundOptions).TLS
	require.Equal(t, pin, tlsOpts.CertificatePinSHA256)
	_, err := tls.NewClient(context.Background(), logger.NOP(), "example.com", *tlsOpts)
	require.NoError(t, err)

	// Overriding pin onto a node that already specifies certificate triggers TLS conflict validation.
	conflictOutbounds := overrideOutbounds([]option.Outbound{{
		Type: C.TypeTrojan,
		Options: &option.TrojanOutboundOptions{
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:     true,
					ServerName:  "example.com",
					Certificate: []string{"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"},
				},
			},
		},
	}}, nil, &option.OverrideTLSOptions{
		CertificatePinSHA256: common.Ptr(pin),
	}, nil, nil, "")
	_, err = tls.NewClient(context.Background(), logger.NOP(), "example.com", *conflictOutbounds[0].Options.(*option.TrojanOutboundOptions).TLS)
	require.ErrorContains(t, err, "conflict")

	// Disabling TLS via override clears TLS options cleanly.
	disabled := overrideTLSOption(&option.OutboundTLSOptions{Enabled: true, ServerName: "example.com"}, &option.OverrideTLSOptions{
		Enabled: common.Ptr(false),
	})
	require.Equal(t, &option.OutboundTLSOptions{}, disabled)
}

func TestOverrideDialerOptionPreservesDomainResolver(t *testing.T) {
	resolver := &option.DomainResolveOptions{Server: "dns-local"}
	timeout := badoption.Duration(5 * time.Second)
	var base option.DialerOptions
	base.DomainResolver = resolver
	got := overrideDialerOption(base, &option.OverrideDialerOptions{
		ConnectTimeout: &timeout,
	}, nil, "")
	require.Equal(t, resolver, got.DomainResolver)
	require.Equal(t, timeout, got.ConnectTimeout)

	newResolver := &option.DomainResolveOptions{Server: "dns-override"}
	got = overrideDialerOption(base, &option.OverrideDialerOptions{
		DomainResolver: newResolver,
	}, nil, "")
	require.Equal(t, newResolver, got.DomainResolver)
}

func TestParseBoxSubscriptionMalformedInputDoesNotPanic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		errPart string
	}{
		{"outbounds not array", `{"outbounds":"bad"}`, "expected array"},
		{"outbound element null", `{"outbounds":[null]}`, "outbound[0]"},
		{"outbound element scalar", `{"outbounds":[123]}`, "outbound[0]"},
		{"outbound missing type", `{"outbounds":[{"tag":"a"}]}`, "missing type in outbound[0]"},
		{"outbound non-string type", `{"outbounds":[{"type":123}]}`, "invalid type in outbound[0]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseBoxSubscription(context.Background(), tc.payload)
				require.ErrorContains(t, err, tc.errPart)
			})
		})
	}
}

func TestOverrideOutboundsAppliesTLSPinToNaive(t *testing.T) {
	t.Parallel()
	const pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	outbounds := []option.Outbound{
		{
			Type: C.TypeNaive,
			Tag:  "naive-node",
			Options: &option.NaiveOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: 443,
				},
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ServerName: "naive.example.com",
					},
				},
			},
		},
	}
	pinVal := pin
	overridden := overrideOutbounds(outbounds, nil, &option.OverrideTLSOptions{
		CertificatePinSHA256: &pinVal,
	}, nil, []string{"naive-node"}, "sub")
	require.Len(t, overridden, 1)
	naiveOpts, ok := overridden[0].Options.(*option.NaiveOutboundOptions)
	require.True(t, ok)
	require.NotNil(t, naiveOpts.TLS)
	require.Equal(t, pin, naiveOpts.TLS.CertificatePinSHA256)
}

func TestOverrideEndpoints(t *testing.T) {
	t.Parallel()
	newEndpoints := func(initialOnDemand bool) []option.Endpoint {
		dialer := option.DialerOptions{
			Detour: option.OutboundReference{Tag: "upstream"},
			AbstractDialerOptions: option.AbstractDialerOptions{
				BindInterface: "eth0",
				ReuseAddr:     true,
			},
		}
		return []option.Endpoint{
			{
				Type: C.TypeWireGuard,
				Tag:  "wg",
				Options: &option.WireGuardEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeTailscale,
				Tag:  "ts",
				Options: &option.TailscaleEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeNetBird,
				Tag:  "nb",
				Options: &option.NetBirdEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeMASQUEClient,
				Tag:  "masque",
				Options: &option.MASQUEClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenVPNClient,
				Tag:  "ovpn",
				Options: &option.OpenVPNClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeOpenConnect,
				Tag:  "oc",
				Options: &option.OpenConnectEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeIKEv2Client,
				Tag:  "ikev2",
				Options: &option.IKEv2ClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type: C.TypeSSTPClient,
				Tag:  "sstp",
				Options: &option.SSTPClientEndpointOptions{
					DialerOptions: dialer,
					OnDemand:      initialOnDemand,
				},
			},
			{
				Type:    C.TypeMASQUEServer,
				Tag:     "masque-srv",
				Options: &option.MASQUEServerEndpointOptions{},
			},
			{
				Type:    C.TypeIKEv2Server,
				Tag:     "ikev2-srv",
				Options: &option.IKEv2ServerEndpointOptions{},
			},
			{
				Type:    C.TypeSSTPServer,
				Tag:     "sstp-srv",
				Options: &option.SSTPServerEndpointOptions{},
			},
		}
	}

	extract := func(t *testing.T, ep option.Endpoint) (option.DialerOptions, bool) {
		t.Helper()
		switch opts := ep.Options.(type) {
		case *option.WireGuardEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.TailscaleEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.NetBirdEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.MASQUEClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenVPNClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenConnectEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.IKEv2ClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.SSTPClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		default:
			t.Fatalf("unexpected endpoint options type %T", ep.Options)
			return option.DialerOptions{}, false
		}
	}

	testCases := []struct {
		name            string
		initialOnDemand bool
		overrideDialer  *option.OverrideDialerOptions
		overrideEP      *option.OverrideEndpointOptions
		wantOnDemand    bool
		wantBindIface   string
	}{
		{
			name:            "nil override preserves false and qualifies internal detour",
			initialOnDemand: false,
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
		{
			name:            "nil override preserves true",
			initialOnDemand: true,
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "empty override preserves true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{},
			wantOnDemand:    true,
			wantBindIface:   "eth0",
		},
		{
			name:            "explicit true overrides false and dialer override applies",
			initialOnDemand: false,
			overrideDialer: &option.OverrideDialerOptions{
				BindInterface: common.Ptr("en0"),
			},
			overrideEP:    &option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
			wantOnDemand:  true,
			wantBindIface: "en0",
		},
		{
			name:            "explicit false overrides true",
			initialOnDemand: true,
			overrideEP:      &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			wantOnDemand:    false,
			wantBindIface:   "eth0",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			eps := overrideEndpoints(
				newEndpoints(tc.initialOnDemand),
				tc.overrideDialer,
				tc.overrideEP,
				[]string{"upstream", "wg", "ts", "nb", "masque", "ovpn", "oc", "ikev2", "sstp", "masque-srv", "ikev2-srv", "sstp-srv"},
				"sub",
			)
			require.Len(t, eps, 11)
			for _, ep := range eps[:8] {
				dialerOpts, onDemand := extract(t, ep)
				require.Equal(t, tc.wantOnDemand, onDemand, ep.Type)
				require.Equal(t, option.OutboundReference{Tag: "sub/upstream"}, dialerOpts.Detour, ep.Type)
				require.Equal(t, tc.wantBindIface, dialerOpts.BindInterface, ep.Type)
				require.True(t, dialerOpts.ReuseAddr, ep.Type)
			}
			require.Equal(t, &option.MASQUEServerEndpointOptions{}, eps[8].Options)
			require.Equal(t, &option.IKEv2ServerEndpointOptions{}, eps[9].Options)
			require.Equal(t, &option.SSTPServerEndpointOptions{}, eps[10].Options)
		})
	}
}

func TestParseSubscriptionEndpointsIgnoreOverrideTLS(t *testing.T) {
	t.Parallel()
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)

	ctx := context.Background()
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)

	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "tr",
				"server": "127.0.0.1",
				"server_port": 443,
				"password": "secret",
				"tls": {
					"enabled": true,
					"server_name": "trojan.example.com"
				}
			}
		],
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq",
				"server": "192.0.2.1",
				"server_port": 443,
				"tls": {
					"enabled": true,
					"server_name": "masque.example.com",
					"insecure": false
				}
			},
			{
				"type": "openvpn-client",
				"tag": "ovpn",
				"server": "192.0.2.2",
				"server_port": 1194,
				"tls": {
					"server_name": "ovpn.example.com"
				}
			},
			{
				"type": "openconnect",
				"tag": "oc",
				"server": "https://192.0.2.3",
				"tls": {
					"server_name": "oc.example.com",
					"insecure": false
				}
			}
		]
	}`

	outbounds, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{BindInterface: common.Ptr("en0")},
		&option.OverrideTLSOptions{
			Enabled:              common.Ptr(false),
			ServerName:           common.Ptr("override.example.com"),
			Insecure:             common.Ptr(true),
			CertificatePinSHA256: common.Ptr(strings.Repeat("ab", 32)),
		},
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Len(t, endpoints, 3)

	trOpts := outbounds[0].Options.(*option.TrojanOutboundOptions)
	require.Equal(t, "en0", trOpts.BindInterface)
	require.Equal(t, &option.OutboundTLSOptions{}, trOpts.TLS)

	mqOpts := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.True(t, mqOpts.OnDemand)
	require.Equal(t, "en0", mqOpts.BindInterface)
	require.Equal(t, &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "masque.example.com",
		Insecure:   false,
	}, mqOpts.TLS)

	ovpnOpts := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.True(t, ovpnOpts.OnDemand)
	require.Equal(t, "en0", ovpnOpts.BindInterface)
	require.Equal(t, &option.OpenVPNOutboundTLSOptions{
		ServerName: "ovpn.example.com",
	}, ovpnOpts.TLS)

	ocOpts := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.True(t, ocOpts.OnDemand)
	require.Equal(t, "en0", ocOpts.BindInterface)
	require.Equal(t, option.OpenConnectTLSOptions{
		ServerName: "oc.example.com",
		Insecure:   false,
	}, ocOpts.TLS)
}

func TestOverrideEndpointsPreservesExternalDetour(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, nil)
	endpoint.Register[option.OpenVPNClientEndpointOptions](epReg, C.TypeOpenVPNClient, nil)
	endpoint.Register[option.OpenConnectEndpointOptions](epReg, C.TypeOpenConnect, nil)
	endpoint.Register[option.SSTPClientEndpointOptions](epReg, C.TypeSSTPClient, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](context.Background(), epReg)
	const payload = `{
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq",
				"server": "192.0.2.1",
				"server_port": 443,
				"detour": "corp-egress"
			},
			{
				"type": "openvpn-client",
				"tag": "ovpn",
				"server": "192.0.2.2",
				"server_port": 1194,
				"detour": "corp-egress"
			},
			{
				"type": "openconnect",
				"tag": "oc",
				"server": "https://192.0.2.3",
				"detour": "corp-egress"
			},
			{
				"type": "sstp-client",
				"tag": "sstp",
				"server": "192.0.2.5",
				"server_port": 443,
				"detour": "corp-egress"
			},
			{
				"type": "masque-client",
				"tag": "mq-empty-detour",
				"server": "192.0.2.4",
				"server_port": 443
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{Detour: common.Ptr(option.OutboundReference{Tag: "fallback-egress"})},
		nil,
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 5)

	mq := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, mq.Detour)
	require.True(t, mq.OnDemand)

	ovpn := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, ovpn.Detour)
	require.True(t, ovpn.OnDemand)

	oc := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, oc.Detour)
	require.True(t, oc.OnDemand)

	sstp := endpoints[3].Options.(*option.SSTPClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, sstp.Detour)
	require.True(t, sstp.OnDemand)

	mqEmpty := endpoints[4].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "fallback-egress"}, mqEmpty.Detour)
	require.True(t, mqEmpty.OnDemand)
}

func TestOverrideDialerOptionBindAddressCIDR(t *testing.T) {
	t.Parallel()
	orig4 := &option.BindAddress{Addr: netip.MustParseAddr("192.0.2.1")}
	orig6 := &option.BindAddress{Addr: netip.MustParseAddr("2001:db8::1")}
	base := option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{
			Inet4BindAddress: orig4,
			Inet6BindAddress: orig6,
		},
	}
	preserved := overrideDialerOption(base, &option.OverrideDialerOptions{}, nil, "")
	require.Equal(t, orig4, preserved.Inet4BindAddress)
	require.Equal(t, orig6, preserved.Inet6BindAddress)

	cidr4 := &option.BindAddress{Prefix: netip.MustParsePrefix("198.51.100.0/24")}
	cidr6 := &option.BindAddress{Prefix: netip.MustParsePrefix("2001:db8:1::/64")}
	overridden := overrideDialerOption(base, &option.OverrideDialerOptions{
		Inet4BindAddress: cidr4,
		Inet6BindAddress: cidr6,
	}, nil, "")
	require.Equal(t, cidr4, overridden.Inet4BindAddress)
	require.Equal(t, cidr6, overridden.Inet6BindAddress)
}

func TestOverrideTLSOptionFragment(t *testing.T) {
	t.Parallel()
	base := &option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            "example.com",
		Fragment:              option.TLSFragment(C.TLSFragmentSegment),
		FragmentFallbackDelay: badoption.Duration(250 * time.Millisecond),
	}
	preserved := overrideTLSOption(common.Ptr(*base), &option.OverrideTLSOptions{})
	require.Equal(t, option.TLSFragment(C.TLSFragmentSegment), preserved.Fragment)
	require.Equal(t, badoption.Duration(250*time.Millisecond), preserved.FragmentFallbackDelay)

	replaced := overrideTLSOption(common.Ptr(*base), &option.OverrideTLSOptions{
		Fragment:              common.Ptr(option.TLSFragment(C.TLSFragmentDisorder)),
		FragmentFallbackDelay: common.Ptr(badoption.Duration(500 * time.Millisecond)),
	})
	require.Equal(t, option.TLSFragment(C.TLSFragmentDisorder), replaced.Fragment)
	require.Equal(t, badoption.Duration(500*time.Millisecond), replaced.FragmentFallbackDelay)

	disabled := overrideTLSOption(common.Ptr(*base), &option.OverrideTLSOptions{
		Fragment:              common.Ptr(option.TLSFragment("")),
		FragmentFallbackDelay: common.Ptr(badoption.Duration(0)),
	})
	require.Equal(t, option.TLSFragment(""), disabled.Fragment)
	require.Equal(t, badoption.Duration(0), disabled.FragmentFallbackDelay)
}

func TestParseSubscriptionNullYAMLDocumentDoesNotPanic(t *testing.T) {
	t.Parallel()
	for _, payload := range []string{"null", "~", "# comment only\n"} {
		t.Run(payload, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, _, err := ParseSubscription(context.Background(), payload, nil, nil, nil, nil, "sub")
				require.ErrorContains(t, err, "no servers found")
			})
		})
	}
}

func TestOverrideTLSOptionFullFieldCoverageAndHandshakePinning(t *testing.T) {
	t.Parallel()

	alpn := badoption.Listable[string]{"h2", "http/1.1"}
	ciphers := badoption.Listable[string]{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
	curves := badoption.Listable[option.CurvePreference]{option.CurvePreference(option.X25519)}
	certPEM := badoption.Listable[string]{"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}
	clientCertPEM := badoption.Listable[string]{"-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"}
	clientKeyPEM := badoption.Listable[string]{"-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----"}
	echConfig := badoption.Listable[string]{"ech-config-line"}
	pubKeyHash := badoption.Listable[[]byte]{{1, 2, 3, 4}}

	override := &option.OverrideTLSOptions{
		ALPN:                       &alpn,
		MinVersion:                 common.Ptr("1.2"),
		MaxVersion:                 common.Ptr("1.3"),
		CipherSuites:               &ciphers,
		CurvePreferences:           &curves,
		Certificate:                &certPEM,
		CertificatePath:            common.Ptr("/tmp/ca.pem"),
		CertificatePublicKeySHA256: &pubKeyHash,
		ClientCertificate:          &clientCertPEM,
		ClientCertificatePath:      common.Ptr("/tmp/client.pem"),
		ClientKey:                  &clientKeyPEM,
		ClientKeyPath:              common.Ptr("/tmp/client.key"),
		ECH: &option.OverrideECHOptions{
			Enabled:    common.Ptr(true),
			Config:     &echConfig,
			ConfigPath: common.Ptr("/tmp/ech.pem"),
		},
		UTLS: &option.OverrideUTLSOptions{
			Enabled:     common.Ptr(true),
			Fingerprint: common.Ptr("firefox"),
		},
		Reality: &option.OverrideRealityOptions{
			Enabled:   common.Ptr(true),
			PublicKey: common.Ptr("pub-key"),
			ShortID:   common.Ptr("01ab"),
		},
	}

	outbounds := overrideOutbounds([]option.Outbound{
		{
			Type:    C.TypeTrojan,
			Tag:     "node-1",
			Options: &option.TrojanOutboundOptions{OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true}}},
		},
		{
			Type:    C.TypeTrojan,
			Tag:     "node-2",
			Options: &option.TrojanOutboundOptions{OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{Enabled: true}}},
		},
	}, nil, override, nil, nil, "")

	t1 := outbounds[0].Options.(*option.TrojanOutboundOptions).TLS
	t2 := outbounds[1].Options.(*option.TrojanOutboundOptions).TLS
	require.Equal(t, badoption.Listable[string]{"h2", "http/1.1"}, t1.ALPN)
	require.Equal(t, "1.2", t1.MinVersion)
	require.Equal(t, "1.3", t1.MaxVersion)
	require.Equal(t, option.LegacyListable[string]{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, t1.CipherSuites)
	require.Equal(t, option.LegacyListable[option.CurvePreference]{option.CurvePreference(option.X25519)}, t1.CurvePreferences)
	require.Equal(t, certPEM, t1.Certificate)
	require.Equal(t, "/tmp/ca.pem", t1.CertificatePath)
	require.Equal(t, pubKeyHash, t1.CertificatePublicKeySHA256)
	require.Equal(t, clientCertPEM, t1.ClientCertificate)
	require.Equal(t, "/tmp/client.pem", t1.ClientCertificatePath)
	require.Equal(t, clientKeyPEM, t1.ClientKey)
	require.Equal(t, "/tmp/client.key", t1.ClientKeyPath)
	require.Equal(t, &option.OutboundECHOptions{Enabled: true, Config: echConfig, ConfigPath: "/tmp/ech.pem"}, t1.ECH)
	require.Equal(t, &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "firefox"}, t1.UTLS)
	require.Equal(t, &option.OutboundRealityOptions{Enabled: true, PublicKey: "pub-key", ShortID: "01ab"}, t1.Reality)

	// Verify slice deep-copy isolation between outbounds.
	t1.CertificatePublicKeySHA256[0][0] = 0xff
	require.Equal(t, byte(1), t2.CertificatePublicKeySHA256[0][0])

	// Real TLS handshake verification for overridden certificate_public_key_sha256.
	privateKeyPEM, certificatePEM, err := tls.GenerateCertificate(nil, nil, time.Now, "pin.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	serverCert, err := stdtls.X509KeyPair(certificatePEM, privateKeyPEM)
	require.NoError(t, err)
	block, _ := pem.Decode(certificatePEM)
	require.NotNil(t, block)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	spkiBytes, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	require.NoError(t, err)
	goodHash := sha256.Sum256(spkiBytes)
	badHash := goodHash
	badHash[0] ^= 0xff

	runTLSHandshake := func(t *testing.T, hashes badoption.Listable[[]byte]) error {
		t.Helper()
		nodes := overrideOutbounds([]option.Outbound{{
			Type: C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ServerName: "pin.example",
					},
				},
			},
		}}, nil, &option.OverrideTLSOptions{
			CertificatePublicKeySHA256: &hashes,
		}, nil, nil, "")
		tlsCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *nodes[0].Options.(*option.TrojanOutboundOptions).TLS)
		require.NoError(t, err)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		require.NoError(t, clientConn.SetDeadline(deadline))
		require.NoError(t, serverConn.SetDeadline(deadline))
		serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCert}})
		serverDone := make(chan error, 1)
		go func() {
			serverDone <- serverTLS.Handshake()
		}()
		clientTLS, err := tlsCfg.Client(clientConn)
		require.NoError(t, err)
		handshakeErr := clientTLS.HandshakeContext(context.Background())
		_ = clientConn.Close()
		<-serverDone
		return handshakeErr
	}

	require.NoError(t, runTLSHandshake(t, badoption.Listable[[]byte]{goodHash[:]}))
	require.ErrorContains(t, runTLSHandshake(t, badoption.Listable[[]byte]{badHash[:]}), "unrecognized peer certificate")

	// R1: nil TLS + enabled=true/false/unset, and nil TLS + enabled=true + bad SPKI handshake.
	t.Run("nil_tls_override_enabled_variants", func(t *testing.T) {
		noEnable := overrideOutbounds([]option.Outbound{{
			Type:    C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{},
		}}, nil, &option.OverrideTLSOptions{
			ServerName: common.Ptr("pin.example"),
		}, nil, nil, "")
		require.Nil(t, noEnable[0].Options.(*option.TrojanOutboundOptions).TLS)

		explicitDisable := overrideOutbounds([]option.Outbound{{
			Type:    C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{},
		}}, nil, &option.OverrideTLSOptions{
			Enabled:    common.Ptr(false),
			ServerName: common.Ptr("pin.example"),
		}, nil, nil, "")
		require.Nil(t, explicitDisable[0].Options.(*option.TrojanOutboundOptions).TLS)

		badHashes := badoption.Listable[[]byte]{badHash[:]}
		explicitEnable := overrideOutbounds([]option.Outbound{{
			Type:    C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{},
		}}, nil, &option.OverrideTLSOptions{
			Enabled:                    common.Ptr(true),
			ServerName:                 common.Ptr("pin.example"),
			CertificatePublicKeySHA256: &badHashes,
		}, nil, nil, "")
		enabledTLS := explicitEnable[0].Options.(*option.TrojanOutboundOptions).TLS
		require.NotNil(t, enabledTLS)
		require.True(t, enabledTLS.Enabled)
		require.Equal(t, "pin.example", enabledTLS.ServerName)
		tlsCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *enabledTLS)
		require.NoError(t, err)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		require.NoError(t, clientConn.SetDeadline(deadline))
		require.NoError(t, serverConn.SetDeadline(deadline))
		serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCert}})
		serverDone := make(chan error, 1)
		go func() { serverDone <- serverTLS.Handshake() }()
		clientTLS, err := tlsCfg.Client(clientConn)
		require.NoError(t, err)
		handshakeErr := clientTLS.HandshakeContext(context.Background())
		_ = clientConn.Close()
		<-serverDone
		require.ErrorContains(t, handshakeErr, "unrecognized peer certificate")
	})

	// R2: inherited matching certificate_sha256 or certificate_pin_sha256 must not bypass overridden SPKI pin.
	t.Run("spki_override_clears_inherited_cert_hash_and_pin", func(t *testing.T) {
		leafCertHash := sha256.Sum256(block.Bytes)
		badHashes := badoption.Listable[[]byte]{badHash[:]}
		nodes := overrideOutbounds([]option.Outbound{{
			Type: C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:              true,
						ServerName:           "pin.example",
						CertificateSHA256:    badoption.Listable[[]byte]{leafCertHash[:]},
						CertificatePinSHA256: strings.Repeat("aa", 32),
					},
				},
			},
		}}, nil, &option.OverrideTLSOptions{
			CertificatePublicKeySHA256: &badHashes,
		}, nil, nil, "")
		mergedTLS := nodes[0].Options.(*option.TrojanOutboundOptions).TLS
		require.Empty(t, mergedTLS.CertificateSHA256)
		require.Empty(t, mergedTLS.CertificatePinSHA256)
		tlsCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *mergedTLS)
		require.NoError(t, err)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		require.NoError(t, clientConn.SetDeadline(deadline))
		require.NoError(t, serverConn.SetDeadline(deadline))
		serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCert}})
		serverDone := make(chan error, 1)
		go func() { serverDone <- serverTLS.Handshake() }()
		clientTLS, err := tlsCfg.Client(clientConn)
		require.NoError(t, err)
		handshakeErr := clientTLS.HandshakeContext(context.Background())
		_ = clientConn.Close()
		<-serverDone
		require.ErrorContains(t, handshakeErr, "unrecognized peer certificate")
	})

	// S2: overriding file path clears inherited inline certificate / client key material.
	t.Run("path_override_clears_inherited_inline_cert_and_key", func(t *testing.T) {
		tmpDir := t.TempDir()
		caPath := filepath.Join(tmpDir, "ca.pem")
		clientCertPath := filepath.Join(tmpDir, "client.pem")
		clientKeyPath := filepath.Join(tmpDir, "client.key")
		require.NoError(t, os.WriteFile(caPath, certificatePEM, 0o600))
		require.NoError(t, os.WriteFile(clientCertPath, certificatePEM, 0o600))
		require.NoError(t, os.WriteFile(clientKeyPath, privateKeyPEM, 0o600))

		nodes := overrideOutbounds([]option.Outbound{{
			Type: C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:           true,
						ServerName:        "pin.example",
						Certificate:       badoption.Listable[string]{"not-a-valid-pem"},
						ClientCertificate: badoption.Listable[string]{"not-a-valid-client-cert"},
						ClientKey:         badoption.Listable[string]{"not-a-valid-client-key"},
					},
				},
			},
		}}, nil, &option.OverrideTLSOptions{
			CertificatePath:       common.Ptr(caPath),
			ClientCertificatePath: common.Ptr(clientCertPath),
			ClientKeyPath:         common.Ptr(clientKeyPath),
		}, nil, nil, "")
		mergedTLS := nodes[0].Options.(*option.TrojanOutboundOptions).TLS
		require.Empty(t, mergedTLS.Certificate)
		require.Empty(t, mergedTLS.ClientCertificate)
		require.Empty(t, mergedTLS.ClientKey)
		tlsCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *mergedTLS)
		require.NoError(t, err)
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		require.NoError(t, clientConn.SetDeadline(deadline))
		require.NoError(t, serverConn.SetDeadline(deadline))
		serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCert}})
		serverDone := make(chan error, 1)
		go func() { serverDone <- serverTLS.Handshake() }()
		clientTLS, err := tlsCfg.Client(clientConn)
		require.NoError(t, err)
		require.NoError(t, clientTLS.HandshakeContext(context.Background()))
		_ = clientConn.Close()
		<-serverDone
	})
}

func TestOverrideEndpointsTailscaleNestedDialers(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.TailscaleEndpointOptions](epReg, C.TypeTailscale, nil)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](t.Context(), epReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "relay",
				"server": "192.0.2.10",
				"server_port": 443,
				"password": "secret"
			}
		],
		"endpoints": [
			{
				"type": "tailscale",
				"tag": "ts",
				"detour": "relay",
				"derp_dialer": {
					"detour": "relay",
					"bind_interface": "eth1"
				},
				"wireguard_dialer": {
					"detour": "corp-egress"
				}
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{
			BindInterface: new("en0"),
			Detour:        new(option.OutboundReference{Tag: "fallback-egress"}),
		},
		nil,
		nil,
		nil,
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 1)

	ts := endpoints[0].Options.(*option.TailscaleEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, ts.Detour)
	require.Equal(t, "en0", ts.BindInterface)
	require.NotNil(t, ts.DERPDialer)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, ts.DERPDialer.Detour)
	require.Equal(t, "eth1", ts.DERPDialer.BindInterface)
	require.NotNil(t, ts.WireGuardDialer)
	require.Equal(t, option.OutboundReference{Tag: "corp-egress"}, ts.WireGuardDialer.Detour)
	require.Empty(t, ts.WireGuardDialer.BindInterface)
}

func TestOverrideEndpointsNetBirdNestedDialers(t *testing.T) {
	t.Parallel()
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, nil)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, nil)

	ctx := service.ContextWith[option.EndpointOptionsRegistry](t.Context(), epReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	const payload = `{
		"outbounds": [
			{
				"type": "trojan",
				"tag": "relay",
				"server": "192.0.2.10",
				"server_port": 443,
				"password": "secret"
			}
		],
		"endpoints": [
			{
				"type": "netbird",
				"tag": "nb-ext",
				"detour": "corp-control",
				"relay_dialer": {
					"detour": "relay",
					"bind_interface": "eth1"
				},
				"wireguard_dialer": {
					"detour": "corp-wg"
				}
			},
			{
				"type": "netbird",
				"tag": "nb-int",
				"detour": "relay"
			}
		]
	}`

	_, endpoints, err := ParseSubscription(
		ctx,
		payload,
		&option.OverrideDialerOptions{
			BindInterface: new("en0"),
			Detour:        new(option.OutboundReference{Tag: "fallback-egress"}),
		},
		nil,
		nil,
		&option.OverrideEndpointOptions{OnDemand: new(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 2)

	nbExt := endpoints[0].Options.(*option.NetBirdEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "corp-control"}, nbExt.Detour)
	require.Equal(t, "en0", nbExt.BindInterface)
	require.True(t, nbExt.OnDemand)
	require.NotNil(t, nbExt.RelayDialer)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, nbExt.RelayDialer.Detour)
	require.Equal(t, "eth1", nbExt.RelayDialer.BindInterface)
	require.NotNil(t, nbExt.WireGuardDialer)
	require.Equal(t, option.OutboundReference{Tag: "corp-wg"}, nbExt.WireGuardDialer.Detour)
	require.Empty(t, nbExt.WireGuardDialer.BindInterface)

	nbInt := endpoints[1].Options.(*option.NetBirdEndpointOptions)
	require.Equal(t, option.OutboundReference{Tag: "sub/relay"}, nbInt.Detour)
	require.Equal(t, "en0", nbInt.BindInterface)
	require.True(t, nbInt.OnDemand)
}
