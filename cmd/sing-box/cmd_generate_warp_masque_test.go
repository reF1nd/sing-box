package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func generatePeerPublicKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type mockWARPRegServer struct {
	server           *httptest.Server
	mu               sync.Mutex
	postCount        int
	patchCount       int
	postJWT          string
	patchJWT         string
	patchAuth        string
	enrolledPubKey   string
	enrolledDevice   string
	peerPubPEM       string
	postStatus       int
	patchStatus      int
	postBodyOverride  string
	patchBodyOverride string
	redirectTo        string
	endpointV4        string
	endpointV6        string
}

func newMockWARPRegServer(t *testing.T) *mockWARPRegServer {
	t.Helper()
	m := &mockWARPRegServer{
		peerPubPEM:  generatePeerPublicKeyPEM(t),
		postStatus:  http.StatusOK,
		patchStatus: http.StatusOK,
		endpointV4:  "162.159.198.1:0",
		endpointV6:  "[2606:4700:103::1]:0",
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.redirectTo != "" {
			w.Header().Set("Location", m.redirectTo)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		require.Equal(t, warpAPIUserAgent, r.Header.Get("User-Agent"))
		require.Equal(t, warpAPIClientVersion, r.Header.Get("CF-Client-Version"))
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0a4471/reg":
			m.postCount++
			m.postJWT = r.Header.Get("CF-Access-Jwt-Assertion")
			require.Empty(t, r.Header.Get("Authorization"))
			var req warpRegistrationRequest
			require.NoError(t, json.Unmarshal(body, &req))
			require.Equal(t, "curve25519", req.KeyType)
			require.Equal(t, "wireguard", req.TunType)
			require.Len(t, req.Serial, 16)
			if m.postStatus != http.StatusOK {
				w.WriteHeader(m.postStatus)
				if m.postBodyOverride != "" {
					_, _ = w.Write([]byte(m.postBodyOverride))
					return
				}
				_, _ = w.Write([]byte(`{"errors":[{"code":1001,"message":"denied"}]}`))
				return
			}
			if m.postBodyOverride != "" {
				_, _ = w.Write([]byte(m.postBodyOverride))
				return
			}
			_, _ = w.Write([]byte(`{"id":"dev-12345","token":"secret-bearer-token-xyz"}`))

		case r.Method == http.MethodPatch && r.URL.Path == "/v0a4471/reg/dev-12345":
			m.patchCount++
			m.patchJWT = r.Header.Get("CF-Access-Jwt-Assertion")
			m.patchAuth = r.Header.Get("Authorization")
			var req warpDeviceUpdateRequest
			require.NoError(t, json.Unmarshal(body, &req))
			require.Equal(t, "secp256r1", req.KeyType)
			require.Equal(t, "masque", req.TunType)
			m.enrolledPubKey = req.Key
			m.enrolledDevice = req.Name
			if m.patchStatus != http.StatusOK {
				w.WriteHeader(m.patchStatus)
				if m.patchBodyOverride != "" {
					_, _ = w.Write([]byte(m.patchBodyOverride))
					return
				}
				_, _ = w.Write([]byte(`{"errors":[{"code":2002,"message":"enroll rejected"}]}`))
				return
			}
			if m.patchBodyOverride != "" {
				_, _ = w.Write([]byte(m.patchBodyOverride))
				return
			}
			resp := map[string]any{
				"id": "dev-12345",
				"config": map[string]any{
					"peers": []map[string]any{
						{
							"public_key": m.peerPubPEM,
							"endpoint": map[string]any{
								"v4": m.endpointV4,
								"v6": m.endpointV6,
							},
						},
					},
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.2",
							"v6": "2606:4700:110:8a00::2",
						},
					},
				},
			}
			encoded, err := json.Marshal(resp)
			require.NoError(t, err)
			_, _ = w.Write(encoded)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func TestGenerateWARPMASQUEConsumerAndZeroTrustFlows(t *testing.T) {
	ctx := include.Context(t.Context())
	fixedNow := func() time.Time { return time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC) }

	t.Run("consumer_h3_ipv4_roundtrip_decode", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		var stdout, stderr bytes.Buffer
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:    3,
			DeviceName: "MyLaptop",
			AcceptTOS:  true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Equal(t, 1, mock.postCount)
		require.Equal(t, 1, mock.patchCount)
		require.Empty(t, mock.postJWT)
		require.Equal(t, "Bearer secret-bearer-token-xyz", mock.patchAuth)
		require.Equal(t, "MyLaptop", mock.enrolledDevice)

		// Decode stdout via real endpoint registry and verify key/cert consistency.
		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		require.Equal(t, "masque-client", ep.Type)
		require.Equal(t, "warp", ep.Tag)
		opts := ep.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, "162.159.198.1", opts.Server)
		require.Equal(t, uint16(443), opts.ServerPort)
		require.Equal(t, 3, opts.Version)
		require.Empty(t, opts.Name, "registered device name must not populate system interface name")
		require.Nil(t, opts.TLS)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("172.16.0.2/32"),
			netip.MustParsePrefix("2606:4700:110:8a00::2/128"),
		}, []netip.Prefix(opts.Address))
		require.NotNil(t, opts.Warp)
		require.True(t, opts.Warp.Enabled)

		privKey, err := masque.ParseWARPPrivateKey(opts.Warp.PrivateKey)
		require.NoError(t, err)
		expectedPubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
		require.NoError(t, err)
		require.Equal(t, base64.StdEncoding.EncodeToString(expectedPubDER), mock.enrolledPubKey)

		_, err = masque.ParseWARPPublicKeySHA256(opts.Warp.PeerPublicKey)
		require.NoError(t, err)

		require.Contains(t, stderr.String(), "device_id=dev-12345")
		require.Contains(t, stderr.String(), "162.159.198.1:443")
		require.Contains(t, stderr.String(), "[2606:4700:103::1]:443")
		require.Contains(t, stderr.String(), "162.159.198.2:443")
		require.Contains(t, stderr.String(), "HTTP/2 IPv6: not provided")
		require.NotContains(t, stdout.String()+stderr.String(), "secret-bearer-token-xyz")
	})

	t.Run("zero_trust_h3_ipv6_sni_and_secret_redaction", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		var stdout, stderr bytes.Buffer
		jwtSecret := "eyJ.super-secret-zt-jwt.sig"
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   3,
			IPv6:      true,
			JWT:       jwtSecret,
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		require.Equal(t, jwtSecret, mock.postJWT)
		require.Empty(t, mock.patchJWT, "JWT must not be sent on PATCH")
		require.NotContains(t, stdout.String()+stderr.String(), jwtSecret)
		require.NotContains(t, stdout.String()+stderr.String(), "secret-bearer-token-xyz")

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, "2606:4700:103::1", opts.Server)
		require.Equal(t, uint16(443), opts.ServerPort)
		require.Len(t, opts.Address, 2, "--ipv6 selects outer endpoint while preserving dual-stack inner addresses")
		require.NotNil(t, opts.TLS)
		require.True(t, opts.TLS.Enabled)
		require.Equal(t, warpZeroTrustSNI, opts.TLS.ServerName)
	})

	t.Run("h2_ipv4_and_explicit_h2_ipv6_and_custom_sni", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		var stdout, stderr bytes.Buffer
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:      2,
			IPv6:         true,
			H2EndpointV6: "2606:4700:103::2",
			SNI:          "custom.sni.example",
			AcceptTOS:    true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)

		var ep option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep))
		opts := ep.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, 2, opts.Version)
		require.Equal(t, "2606:4700:103::2", opts.Server)
		require.Equal(t, uint16(443), opts.ServerPort)
		require.Equal(t, "custom.sni.example", opts.TLS.ServerName)
		require.Contains(t, stderr.String(), "HTTP/2 IPv6: [2606:4700:103::2]:443")

		// H2 IPv4 falls back to Consumer default 162.159.198.2:443 when API returns .1.
		stdout.Reset()
		stderr.Reset()
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   2,
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		var ep2 option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep2))
		opts2 := ep2.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, warpDefaultEndpointH2V4, opts2.Server)
		require.Equal(t, uint16(443), opts2.ServerPort)

		// Zero Trust H2 IPv4 falls back to 162.159.197.2:443 when API returns .1.
		stdout.Reset()
		stderr.Reset()
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   2,
			JWT:       "zt-jwt-token",
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		var ep3 option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep3))
		opts3 := ep3.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, warpDefaultEndpointZTH2V4, opts3.Server)
		require.Equal(t, uint16(443), opts3.ServerPort)
		require.Equal(t, warpZeroTrustSNI, opts3.TLS.ServerName)

		// When API returns H2-capable .2 / ::2 endpoints (as Cloudflare Zero Trust does),
		// both IPv4 and IPv6 H2 use the registration API endpoints automatically.
		mock.endpointV4 = "162.159.197.2:0"
		mock.endpointV6 = "[2606:4700:102::2]:0"
		stdout.Reset()
		stderr.Reset()
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   2,
			JWT:       "zt-jwt-token",
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		var ep4 option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep4))
		opts4 := ep4.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, "162.159.197.2", opts4.Server)
		require.Equal(t, uint16(443), opts4.ServerPort)
		require.Contains(t, stderr.String(), "HTTP/2 IPv4: 162.159.197.2:443 (from registration API)")

		stdout.Reset()
		stderr.Reset()
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   2,
			IPv6:      true,
			JWT:       "zt-jwt-token",
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Now:     fixedNow,
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.NoError(t, err)
		var ep5 option.Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, stdout.Bytes(), &ep5))
		opts5 := ep5.Options.(*option.MASQUEClientEndpointOptions)
		require.Equal(t, "2606:4700:102::2", opts5.Server)
		require.Equal(t, uint16(443), opts5.ServerPort)
		require.Contains(t, stderr.String(), "HTTP/2 IPv6: [2606:4700:102::2]:443 (from registration API)")
	})
}

func TestGenerateWARPMASQUEValidationAndErrorPaths(t *testing.T) {
	ctx := include.Context(t.Context())

	t.Run("preflight_errors_never_hit_api", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		for _, tc := range []struct {
			name   string
			params warpMASQUEGenerateParams
			stdin  string
			want   string
		}{
			{"invalid_version", warpMASQUEGenerateParams{Version: 1, AcceptTOS: true}, "", "unsupported --version"},
			{"h2_ipv6_given_ipv4", warpMASQUEGenerateParams{Version: 2, IPv6: true, H2EndpointV6: "162.159.198.2", AcceptTOS: true}, "", "expected IPv6"},
			{"tos_declined", warpMASQUEGenerateParams{Version: 3, AcceptTOS: false}, "n\n", "terms of service not accepted"},
			{"tos_eof", warpMASQUEGenerateParams{Version: 3, AcceptTOS: false}, "", "terms of service not accepted"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				err := generateWARPMASQUE(ctx, tc.params, warpMASQUEGenerateDeps{
					APIBase: srv.URL + "/v0a4471",
					Stdin:   strings.NewReader(tc.stdin),
					Stdout:  &stdout,
					Stderr:  &stderr,
				})
				require.ErrorContains(t, err, tc.want)
				require.Empty(t, stdout.String())
			})
		}
		require.Zero(t, hits.Load())
	})

	t.Run("post_401_and_partial_patch_failure_never_leak_echoed_secrets", func(t *testing.T) {
		const sentinelJWT = "sentinel-jwt-secret-999"
		const sentinelBearer = "secret-bearer-token-xyz"

		mock := newMockWARPRegServer(t)
		mock.postStatus = http.StatusUnauthorized
		mock.postBodyOverride = `{"errors":[{"code":1001,"message":"invalid assertion ` + sentinelJWT + `"}]}`
		var stdout, stderr bytes.Buffer
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{Version: 3, JWT: sentinelJWT, AcceptTOS: true}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "401")
		require.ErrorContains(t, err, "1001")
		require.NotContains(t, err.Error(), sentinelJWT)
		require.NotContains(t, stdout.String()+stderr.String(), sentinelJWT)
		require.Empty(t, stdout.String())

		mock.postStatus = http.StatusOK
		mock.postBodyOverride = ""
		mock.patchStatus = http.StatusForbidden
		mock.patchBodyOverride = `{"errors":[{"code":2002,"message":"bad bearer ` + sentinelBearer + `"}]}`
		stdout.Reset()
		stderr.Reset()
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{Version: 3, AcceptTOS: true}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "403")
		require.ErrorContains(t, err, "2002")
		require.NotContains(t, err.Error(), sentinelBearer)
		require.Empty(t, stdout.String())
		require.Contains(t, stderr.String(), "device_id=dev-12345")
		require.NotContains(t, stderr.String(), sentinelBearer)
	})

	t.Run("malformed_responses_and_redirect_blocked_without_leaking_location", func(t *testing.T) {
		const sentinelJWT = "sentinel-redirect-jwt-888"
		mock := newMockWARPRegServer(t)
		mock.patchBodyOverride = `{"id":"dev-12345","config":{"peers":[]}}`
		var stdout, stderr bytes.Buffer
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{Version: 3, AcceptTOS: true}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "missing peer")

		mock.patchBodyOverride = `not-json`
		err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{Version: 3, AcceptTOS: true}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "decode response")

		mock.patchBodyOverride = ""
		for _, loc := range []string{
			"https://evil.example.invalid/steal?jwt=" + sentinelJWT,
			"https://evil.example.invalid/%zz?jwt=" + sentinelJWT,
		} {
			mock.redirectTo = loc
			stdout.Reset()
			stderr.Reset()
			err = generateWARPMASQUE(ctx, warpMASQUEGenerateParams{Version: 3, JWT: sentinelJWT, AcceptTOS: true}, warpMASQUEGenerateDeps{
				APIBase: mock.server.URL + "/v0a4471",
				Stdout:  &stdout,
				Stderr:  &stderr,
			})
			require.ErrorContains(t, err, "redirect")
			require.ErrorContains(t, err, "307")
			require.NotContains(t, err.Error(), sentinelJWT)
			require.NotContains(t, err.Error(), "evil.example.invalid")
			require.NotContains(t, stdout.String()+stderr.String(), sentinelJWT)
			require.NotContains(t, stdout.String()+stderr.String(), "evil.example.invalid")
		}
	})

	t.Run("h2_ipv6_requires_flag_when_api_returns_h3_only_v6", func(t *testing.T) {
		mock := newMockWARPRegServer(t)
		var stdout, stderr bytes.Buffer
		err := generateWARPMASQUE(ctx, warpMASQUEGenerateParams{
			Version:   2,
			IPv6:      true,
			AcceptTOS: true,
		}, warpMASQUEGenerateDeps{
			APIBase: mock.server.URL + "/v0a4471",
			Stdout:  &stdout,
			Stderr:  &stderr,
		})
		require.ErrorContains(t, err, "requires --h2-endpoint-v6")
		require.Empty(t, stdout.String())
	})
}
