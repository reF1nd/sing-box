package parser

import (
	"context"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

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

func TestOverrideEndpointsRewritesOpenConnectAndOpenVPNDetour(t *testing.T) {
	t.Parallel()
	timeout := badoption.Duration(7 * time.Second)
	endpoints := []option.Endpoint{
		{
			Type: C.TypeOpenConnect,
			Tag:  "oc-ep",
			Options: &option.OpenConnectEndpointOptions{
				DialerOptions: option.DialerOptions{
					Detour: "hop",
				},
			},
		},
		{
			Type: C.TypeOpenVPNClient,
			Tag:  "ovpn-ep",
			Options: &option.OpenVPNClientEndpointOptions{
				DialerOptions: option.DialerOptions{
					Detour: "hop",
				},
			},
		},
	}
	overridden := overrideEndpoints(endpoints, &option.OverrideDialerOptions{
		ConnectTimeout: &timeout,
	}, []string{"hop", "oc-ep", "ovpn-ep"}, "sub")
	require.Len(t, overridden, 2)

	ocOpts := overridden[0].Options.(*option.OpenConnectEndpointOptions)
	require.Equal(t, "sub/hop", ocOpts.Detour)
	require.Equal(t, timeout, ocOpts.ConnectTimeout)

	ovpnOpts := overridden[1].Options.(*option.OpenVPNClientEndpointOptions)
	require.Equal(t, "sub/hop", ovpnOpts.Detour)
	require.Equal(t, timeout, ovpnOpts.ConnectTimeout)
}

func TestOverrideEndpointsPreservesExternalDetourForOpenVPNAndOpenConnect(t *testing.T) {
	t.Parallel()
	fallbackDetour := "provider-default"
	endpoints := []option.Endpoint{
		{
			Type: C.TypeOpenConnect,
			Tag:  "oc-ext",
			Options: &option.OpenConnectEndpointOptions{
				DialerOptions: option.DialerOptions{Detour: "local-proxy"},
			},
		},
		{
			Type: C.TypeOpenVPNClient,
			Tag:  "ovpn-ext",
			Options: &option.OpenVPNClientEndpointOptions{
				DialerOptions: option.DialerOptions{Detour: "local-proxy"},
			},
		},
		{
			Type: C.TypeOpenVPNClient,
			Tag:  "ovpn-qualified",
			Options: &option.OpenVPNClientEndpointOptions{
				DialerOptions: option.DialerOptions{Detour: "sub/hop"},
			},
		},
		{
			Type: C.TypeOpenVPNClient,
			Tag:  "ovpn-empty",
			Options: &option.OpenVPNClientEndpointOptions{},
		},
		{
			Type: C.TypeWireGuard,
			Tag:  "wg-ext",
			Options: &option.WireGuardEndpointOptions{
				DialerOptions: option.DialerOptions{Detour: "local-proxy"},
			},
		},
	}
	overridden := overrideEndpoints(endpoints, &option.OverrideDialerOptions{
		Detour: &fallbackDetour,
	}, []string{"hop", "oc-ext", "ovpn-ext", "ovpn-qualified", "ovpn-empty", "wg-ext"}, "sub")
	require.Len(t, overridden, 5)
	require.Equal(t, "local-proxy", overridden[0].Options.(*option.OpenConnectEndpointOptions).Detour)
	require.Equal(t, "local-proxy", overridden[1].Options.(*option.OpenVPNClientEndpointOptions).Detour)
	require.Equal(t, "sub/hop", overridden[2].Options.(*option.OpenVPNClientEndpointOptions).Detour)
	require.Equal(t, "provider-default", overridden[3].Options.(*option.OpenVPNClientEndpointOptions).Detour)
	require.Equal(t, "provider-default", overridden[4].Options.(*option.WireGuardEndpointOptions).Detour)
}

func TestOverrideTLSOptionFullFieldCoverageAndHandshakePinning(t *testing.T) {
	t.Parallel()
	privateKeyPEM, certificatePEM, err := tls.GenerateCertificate(nil, nil, time.Now, "pin.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	serverCert, err := stdtls.X509KeyPair(certificatePEM, privateKeyPEM)
	require.NoError(t, err)
	block, _ := pem.Decode(certificatePEM)
	require.NotNil(t, block)
	parsedCert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	spkiHash := sha256.Sum256(parsedCert.RawSubjectPublicKeyInfo)

	t.Run("nil_tls_created_only_when_enabled_true", func(t *testing.T) {
		out := overrideTLSOption(nil, &option.OverrideTLSOptions{Insecure: common.Ptr(true)})
		require.Nil(t, out)

		out = overrideTLSOption(nil, &option.OverrideTLSOptions{
			Enabled:        common.Ptr(true),
			Fragment:       common.Ptr(true),
			RecordFragment: common.Ptr(true),
			ALPN:           common.Ptr(badoption.Listable[string]{"h2", "http/1.1"}),
			MinVersion:     common.Ptr("1.2"),
			MaxVersion:     common.Ptr("1.3"),
			CipherSuites:   common.Ptr(badoption.Listable[string]{"TLS_AES_128_GCM_SHA256"}),
			CurvePreferences: common.Ptr(badoption.Listable[option.CurvePreference]{
				option.CurvePreference(option.X25519),
			}),
			ECH: &option.OverrideECHOptions{
				Enabled: common.Ptr(true),
				Config:  common.Ptr(badoption.Listable[string]{"ech-config"}),
			},
			UTLS: &option.OverrideUTLSOptions{
				Enabled:     common.Ptr(true),
				Fingerprint: common.Ptr("chrome"),
			},
			Reality: &option.OverrideRealityOptions{
				Enabled:   common.Ptr(true),
				PublicKey: common.Ptr("pub"),
				ShortID:   common.Ptr("0102"),
			},
		})
		require.NotNil(t, out)
		require.True(t, out.Enabled)
		require.True(t, out.Fragment)
		require.True(t, out.RecordFragment)
		require.Equal(t, badoption.Listable[string]{"h2", "http/1.1"}, out.ALPN)
		require.Equal(t, "1.2", out.MinVersion)
		require.Equal(t, "1.3", out.MaxVersion)
		require.Equal(t, badoption.Listable[string]{"TLS_AES_128_GCM_SHA256"}, out.CipherSuites)
		require.Equal(t, badoption.Listable[option.CurvePreference]{option.CurvePreference(option.X25519)}, out.CurvePreferences)
		require.NotNil(t, out.ECH)
		require.True(t, out.ECH.Enabled)
		require.Equal(t, badoption.Listable[string]{"ech-config"}, out.ECH.Config)
		require.NotNil(t, out.UTLS)
		require.True(t, out.UTLS.Enabled)
		require.Equal(t, "chrome", out.UTLS.Fingerprint)
		require.NotNil(t, out.Reality)
		require.True(t, out.Reality.Enabled)
		require.Equal(t, "pub", out.Reality.PublicKey)
		require.Equal(t, "0102", out.Reality.ShortID)
	})

	t.Run("spki_override_replaces_pin_and_enforces_handshake", func(t *testing.T) {
		wrongSPKI := make([]byte, 32)
		wrongSPKI[0] = 0xff
		nodes := overrideOutbounds([]option.Outbound{{
			Type: C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:              true,
						ServerName:           "pin.example",
						CertificatePinSHA256: strings.Repeat("aa", 32),
					},
				},
			},
		}}, nil, &option.OverrideTLSOptions{
			CertificatePublicKeySHA256: common.Ptr(badoption.Listable[[]byte]{wrongSPKI}),
		}, nil, nil, "")
		mergedTLS := nodes[0].Options.(*option.TrojanOutboundOptions).TLS
		require.Empty(t, mergedTLS.CertificatePinSHA256)
		tlsCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *mergedTLS)
		require.NoError(t, err)

		runHandshake := func(cfg tls.Config) error {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			deadline := time.Now().Add(5 * time.Second)
			require.NoError(t, clientConn.SetDeadline(deadline))
			require.NoError(t, serverConn.SetDeadline(deadline))
			serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCert}})
			serverDone := make(chan error, 1)
			go func() { serverDone <- serverTLS.Handshake() }()
			clientTLS, err := cfg.Client(clientConn)
			require.NoError(t, err)
			handshakeErr := clientTLS.HandshakeContext(context.Background())
			_ = clientConn.Close()
			<-serverDone
			return handshakeErr
		}
		require.ErrorContains(t, runHandshake(tlsCfg), "unrecognized remote public key")

		goodNodes := overrideOutbounds([]option.Outbound{{
			Type: C.TypeTrojan,
			Options: &option.TrojanOutboundOptions{
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{Enabled: true, ServerName: "pin.example"},
				},
			},
		}}, nil, &option.OverrideTLSOptions{
			CertificatePublicKeySHA256: common.Ptr(badoption.Listable[[]byte]{spkiHash[:]}),
		}, nil, nil, "")
		goodCfg, err := tls.NewClient(context.Background(), logger.NOP(), "pin.example", *goodNodes[0].Options.(*option.TrojanOutboundOptions).TLS)
		require.NoError(t, err)
		require.NoError(t, runHandshake(goodCfg))
	})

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
