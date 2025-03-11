package parser

import (
	"context"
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
			Detour: "upstream",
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
				Type:    C.TypeMASQUEServer,
				Tag:     "masque-srv",
				Options: &option.MASQUEServerEndpointOptions{},
			},
			{
				Type:    C.TypeIKEv2Server,
				Tag:     "ikev2-srv",
				Options: &option.IKEv2ServerEndpointOptions{},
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
		case *option.MASQUEClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenVPNClientEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.OpenConnectEndpointOptions:
			return opts.DialerOptions, opts.OnDemand
		case *option.IKEv2ClientEndpointOptions:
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
				[]string{"upstream", "wg", "ts", "masque", "ovpn", "oc", "ikev2", "masque-srv", "ikev2-srv"},
				"sub",
			)
			require.Len(t, eps, 8)
			for _, ep := range eps[:6] {
				dialerOpts, onDemand := extract(t, ep)
				require.Equal(t, tc.wantOnDemand, onDemand, ep.Type)
				require.Equal(t, "sub/upstream", dialerOpts.Detour, ep.Type)
				require.Equal(t, tc.wantBindIface, dialerOpts.BindInterface, ep.Type)
				require.True(t, dialerOpts.ReuseAddr, ep.Type)
			}
			require.Equal(t, &option.MASQUEServerEndpointOptions{}, eps[6].Options)
			require.Equal(t, &option.IKEv2ServerEndpointOptions{}, eps[7].Options)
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
		&option.OverrideDialerOptions{Detour: common.Ptr("fallback-egress")},
		nil,
		nil,
		&option.OverrideEndpointOptions{OnDemand: common.Ptr(true)},
		"sub",
	)
	require.NoError(t, err)
	require.Len(t, endpoints, 4)

	mq := endpoints[0].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "corp-egress", mq.Detour)
	require.True(t, mq.OnDemand)

	ovpn := endpoints[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, "corp-egress", ovpn.Detour)
	require.True(t, ovpn.OnDemand)

	oc := endpoints[2].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, "corp-egress", oc.Detour)
	require.True(t, oc.OnDemand)

	mqEmpty := endpoints[3].Options.(*option.MASQUEClientEndpointOptions)
	require.Equal(t, "fallback-egress", mqEmpty.Detour)
	require.True(t, mqEmpty.OnDemand)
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
