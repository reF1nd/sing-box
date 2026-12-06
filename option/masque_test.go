package option

import (
	"context"
	stdJSON "encoding/json"
	"net/netip"
	"reflect"
	"regexp"
	"testing"

	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testMASQUEEndpointRegistry struct{}

func (testMASQUEEndpointRegistry) OptionTypes() []string {
	return []string{"masque-client", "masque-server"}
}

func (testMASQUEEndpointRegistry) CreateOptions(endpointType string) (any, bool) {
	switch endpointType {
	case "masque-client":
		return new(MASQUEClientEndpointOptions), true
	case "masque-server":
		return new(MASQUEServerEndpointOptions), true
	default:
		return nil, false
	}
}

type testEmptyCertProviderRegistry struct{}

func (testEmptyCertProviderRegistry) OptionTypes() []string          { return nil }
func (testEmptyCertProviderRegistry) CreateOptions(string) (any, bool) { return nil, false }

func newTestMASQUEEndpointContext(ctx context.Context) context.Context {
	ctx = service.ContextWith[EndpointOptionsRegistry](ctx, testMASQUEEndpointRegistry{})
	return service.ContextWith[CertificateProviderOptionsRegistry](ctx, testEmptyCertProviderRegistry{})
}

func TestMASQUEInnerResolverJSON(t *testing.T) {
	for _, value := range []string{`"inner"`, `{"server":"inner","disable_cache":true,"timeout":"2s"}`} {
		for _, options := range []InnerDomainResolverOptionsWrapper{new(MASQUEClientEndpointOptions), new(MASQUEServerEndpointOptions)} {
			content := []byte(`{"inner_domain_resolver":` + value + `}`)
			require.NoError(t, json.UnmarshalContext(context.Background(), content, options))
			var expected DomainResolveOptions
			require.NoError(t, json.Unmarshal([]byte(value), &expected))
			require.Equal(t, &expected, options.TakeInnerDomainResolverOptions())
			encoded, err := json.Marshal(options)
			require.NoError(t, err)
			require.NoError(t, json.UnmarshalContext(context.Background(), encoded, options))
			require.Equal(t, &expected, options.TakeInnerDomainResolverOptions())
		}
	}
}

func TestMASQUEClientStaticAddressOptions(t *testing.T) {
	t.Run("omitted", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{}`), &options))
		require.Nil(t, options.Address)
		require.NoError(t, options.Validate())
	})

	t.Run("single_preserves_host_bits", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"address":"10.0.0.7/24"}`), &options))
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.7/24")}, []netip.Prefix(options.Address))
		require.NoError(t, options.Validate())
	})

	t.Run("dual_stack", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"address":["172.16.0.2/32","2606:4700:110::2/128"]}`), &options))
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("172.16.0.2/32"),
			netip.MustParsePrefix("2606:4700:110::2/128"),
		}, []netip.Prefix(options.Address))
		require.NoError(t, options.Validate())
	})

	t.Run("explicit_empty_treated_as_omitted_in_dynamic_mode", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"address":[]}`), &options))
		require.Empty(t, options.Address)
		require.NoError(t, options.Validate())

		// Verify identical behavior through real option.Endpoint registry dispatch.
		epCtx := newTestMASQUEEndpointContext(t.Context())
		for _, raw := range []string{
			`{"type":"masque-client","tag":"m","server":"127.0.0.1","server_port":443,"version":1}`,
			`{"type":"masque-client","tag":"m","server":"127.0.0.1","server_port":443,"version":1,"address":[]}`,
		} {
			var ep Endpoint
			require.NoError(t, json.UnmarshalContext(epCtx, []byte(raw), &ep), raw)
			opts := ep.Options.(*MASQUEClientEndpointOptions)
			require.Empty(t, opts.Address)
			require.NoError(t, opts.Validate())
		}
	})

	t.Run("unspecified_rejected", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		err := json.UnmarshalContext(t.Context(), []byte(`{"address":"0.0.0.0/32"}`), &options)
		require.ErrorContains(t, err, "invalid address")
	})

	t.Run("direct_go_struct_invalid_rejected", func(t *testing.T) {
		options := MASQUEClientEndpointOptions{
			Address: []netip.Prefix{{}},
		}
		require.ErrorContains(t, options.Validate(), "invalid address")
	})

	t.Run("static_mode_default_and_explicit_allows_multiple_prefixes_per_family", func(t *testing.T) {
		for _, cfg := range []string{
			`{"address":["10.80.1.8/24","10.80.1.9/24"]}`,
			`{"address":["fd00::8/64","fd00::9/64"],"address_mode":"static"}`,
		} {
			var options MASQUEClientEndpointOptions
			require.NoError(t, json.UnmarshalContext(t.Context(), []byte(cfg), &options), cfg)
			require.NoError(t, options.Validate(), cfg)
		}
	})

	t.Run("request_mode_rejects_duplicate_family_and_mapped_ipv6", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cfg  string
			want string
		}{
			{"duplicate_ipv4", `{"address":["10.80.1.8/24","10.80.1.9/24"],"address_mode":"request"}`, "multiple IPv4"},
			{"duplicate_ipv6", `{"address":["fd00::8/64","fd00::9/64"],"address_mode":"request"}`, "multiple IPv6"},
			{"ipv4_mapped_ipv6", `{"address":"::ffff:10.80.1.8/120","address_mode":"request"}`, "invalid address"},
			{"unknown_address_mode", `{"address":"10.80.1.8/24","address_mode":"auto"}`, "unknown address_mode"},
			{"address_mode_without_address", `{"address_mode":"request"}`, "address_mode requires address"},
			{"address_mode_with_empty_address", `{"address":[],"address_mode":"static"}`, "address_mode requires address"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var options MASQUEClientEndpointOptions
				err := json.UnmarshalContext(t.Context(), []byte(tc.cfg), &options)
				require.ErrorContains(t, err, tc.want)
			})
		}
	})
}

func TestMASQUEServerUserAddressOptions(t *testing.T) {
	epCtx := newTestMASQUEEndpointContext(t.Context())

	t.Run("legacy_and_reserved_users_roundtrip", func(t *testing.T) {
		raw := `{
			"type": "masque-server",
			"tag": "mq-hub",
			"address": ["10.80.1.1/24", "fd00::1/64"],
			"users": [
				{"username": "b", "password": "pb", "address": "10.80.1.8"},
				{"username": "c", "password": "pc", "address": ["10.80.1.9", "fd00::9"]},
				{"username": "d", "password": "pd", "address": []},
				{"username": "other", "password": "po"}
			]
		}`
		var ep Endpoint
		require.NoError(t, json.UnmarshalContext(epCtx, []byte(raw), &ep))
		opts := ep.Options.(*MASQUEServerEndpointOptions)
		require.Len(t, opts.Users, 4)
		require.Equal(t, []netip.Addr{netip.MustParseAddr("10.80.1.8")}, []netip.Addr(opts.Users[0].Address))
		require.Equal(t, []netip.Addr{netip.MustParseAddr("10.80.1.9"), netip.MustParseAddr("fd00::9")}, []netip.Addr(opts.Users[1].Address))
		require.Empty(t, opts.Users[2].Address)
		require.Nil(t, opts.Users[3].Address)

		encoded, err := json.Marshal(opts)
		require.NoError(t, err)
		var decoded MASQUEServerEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), encoded, &decoded))
		require.Equal(t, opts.Users[0], decoded.Users[0])
		require.Equal(t, opts.Users[1], decoded.Users[1])
		require.Empty(t, decoded.Users[2].Address)
		require.Nil(t, decoded.Users[3].Address)
	})

	t.Run("anonymous_without_users", func(t *testing.T) {
		var options MASQUEServerEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"address":"10.80.1.1/24"}`), &options))
		require.Nil(t, options.Users)
	})

	t.Run("cidr_in_user_address_rejected", func(t *testing.T) {
		var options MASQUEServerEndpointOptions
		err := json.UnmarshalContext(t.Context(), []byte(`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":"10.80.1.8/24"}]}`), &options)
		require.Error(t, err)
	})

	t.Run("unknown_user_field_rejected", func(t *testing.T) {
		for _, cfg := range []string{
			`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","addresses":"10.80.1.8"}]}`,
			`{"version":2,"address":"10.80.1.1/24","users":[{"username":"b","password":"p","addresses":"10.80.1.8"}]}`,
			`{"version":1,"address":"10.80.1.1/24","users":[{"username":"b","password":"p","addresses":"10.80.1.8"}]}`,
		} {
			var options MASQUEServerEndpointOptions
			err := json.UnmarshalContext(t.Context(), []byte(cfg), &options)
			require.ErrorContains(t, err, "unknown field", cfg)
		}
	})

	t.Run("null_and_object_user_address_rejected", func(t *testing.T) {
		for _, cfg := range []string{
			`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":null}]}`,
			`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","Address":null}]}`,
			`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":["10.80.1.8",null]}]}`,
			`{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":{"ip":"10.80.1.8"}}]}`,
		} {
			var options MASQUEServerEndpointOptions
			require.Error(t, json.UnmarshalContext(t.Context(), []byte(cfg), &options), cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-server","tag":"mq-hub",` + cfg[1:]
			require.Error(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), epJSON)
		}
	})
}

func TestMASQUEServerSchemaParity(t *testing.T) {
	epCtx := newTestMASQUEEndpointContext(t.Context())
	rawSchema, err := schema.Generate(epCtx, reflect.TypeFor[MASQUEServerEndpointOptions]())
	require.NoError(t, err)
	var root map[string]any
	require.NoError(t, stdJSON.Unmarshal(rawSchema, &root))

	validCases := []struct {
		name string
		cfg  string
	}{
		{"anonymous", `{"address":"10.80.1.1/24"}`},
		{"legacy_user", `{"address":"10.80.1.1/24","users":[{"username":"other","password":"p"}]}`},
		{"empty_address_list", `{"address":"10.80.1.1/24","users":[{"username":"other","password":"p","address":[]}]}`},
		{"single_ipv4", `{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":"10.80.1.8"}]}`},
		{"dual_stack_array", `{"address":["10.80.1.1/24","fd00::1/64"],"users":[{"username":"b","password":"p","address":["10.80.1.8","fd00::8"]}]}`},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			var doc any
			require.NoError(t, stdJSON.Unmarshal([]byte(tc.cfg), &doc))
			require.True(t, evalTestSchema(root, root, doc), "schema rejected valid config %s", tc.cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-server","tag":"mq-hub",` + tc.cfg[1:]
			require.NoError(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), "runtime rejected valid config %s", epJSON)
		})
	}

	invalidCases := []struct {
		name string
		cfg  string
	}{
		{"unknown_user_field", `{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","addresses":"10.80.1.8"}]}`},
		{"non_string_address", `{"address":"10.80.1.1/24","users":[{"username":"b","password":"p","address":123}]}`},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			var doc any
			require.NoError(t, stdJSON.Unmarshal([]byte(tc.cfg), &doc))
			require.False(t, evalTestSchema(root, root, doc), "schema accepted invalid config %s", tc.cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-server","tag":"mq-hub",` + tc.cfg[1:]
			require.Error(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), "runtime accepted invalid config %s", epJSON)
		})
	}
}

func TestMASQUEClientWARPOptionsValidation(t *testing.T) {
	t.Run("disabled_warp_no_restrictions", func(t *testing.T) {
		var options MASQUEClientEndpointOptions
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"warp":{"enabled":false}}`), &options))
		require.NoError(t, options.Validate())
	})

	t.Run("valid_h3_default_and_explicit", func(t *testing.T) {
		epCtx := newTestMASQUEEndpointContext(t.Context())
		for _, cfg := range []string{
			`{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"address":"172.16.0.2/32","disable_version_fallback":false,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"address":"172.16.0.2/32","disable_version_fallback":true,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"version":0,"address":"172.16.0.2/32","disable_version_fallback":false,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"version":0,"address":"172.16.0.2/32","disable_version_fallback":true,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"version":3,"address":["172.16.0.2/32","2606:4700:110::2/128"],"disable_version_fallback":false,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"version":3,"address":["172.16.0.2/32","2606:4700:110::2/128"],"disable_version_fallback":true,"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`,
			`{"version":2,"address":"172.16.0.2/32","advertise_routes":[],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true,"fingerprint":"chrome"}}}`,
			`{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"insecure":true}}`,
			`{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"insecure":true}}`,
			`{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`,
			`{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`,
		} {
			var options MASQUEClientEndpointOptions
			require.NoError(t, json.UnmarshalContext(t.Context(), []byte(cfg), &options), cfg)
			require.NoError(t, options.Validate(), cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-client","tag":"warp","server":"162.159.198.1","server_port":443,` + cfg[1:]
			require.NoError(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), epJSON)
		}
	})

	epCtx := newTestMASQUEEndpointContext(t.Context())
	for _, tc := range []struct {
		name string
		cfg  string
		want string
	}{
		{"missing_address", `{"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "warp requires address"},
		{"empty_address_array", `{"address":[],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "warp requires address"},
		{"missing_private_key", `{"address":"172.16.0.2/32","warp":{"enabled":true,"peer_public_key":"p"}}`, "warp requires private_key"},
		{"blank_private_key", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"   ","peer_public_key":"p"}}`, "warp requires private_key"},
		{"missing_peer_public_key", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"}}`, "warp requires peer_public_key"},
		{"empty_hash_pin", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":""}}`, "warp requires peer_public_key"},
		{"unknown_field_in_warp", `{"address":"172.16.0.2/32","tls":{"insecure":true},"warp":{"enabled":true,"private_key":"k","peer_publickey":"p"}}`, "unknown field"},
		{"version_1", `{"version":1,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "HTTP version 2 or 3"},
		{"username", `{"username":"u","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "username or password"},
		{"password", `{"password":"p","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "username or password"},
		{"protocol", `{"protocol":"cf-connect-ip","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "protocol"},
		{"http2_connect_mode_plain", `{"http2_connect_mode":"plain","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "http2_connect_mode"},
		{"http2_connect_mode_extended", `{"http2_connect_mode":"extended","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "http2_connect_mode"},
		{"capsule_include_context_id_false", `{"capsule_include_context_id":false,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "capsule_include_context_id"},
		{"capsule_include_context_id_true", `{"capsule_include_context_id":true,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "capsule_include_context_id"},
		{"address_mode_static", `{"address_mode":"static","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "address_mode"},
		{"address_mode_request", `{"address_mode":"request","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "address_mode"},
		{"h2_advertise_routes", `{"version":2,"address":"172.16.0.2/32","advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`, "advertise_routes"},
		{"apple_engine", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"engine":"apple"}}`, "go TLS engine"},
		{"windows_engine", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"engine":"windows"}}`, "go TLS engine"},
		{"reality", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"reality":{"enabled":true}}}`, "reality"},
		{"h3_default_utls", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true}}}`, "utls"},
		{"h3_utls", `{"version":3,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true}}}`, "utls"},
		{"client_cert_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"client_certificate":"c"}}`, "client_certificate or client_key"},
		{"client_key_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"client_key_path":"/tmp/k"}}`, "client_certificate or client_key"},
		{"peer_pub_cert_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate":"c"}}`, "peer_public_key conflicts"},
		{"peer_pub_pin_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate_pin_sha256":"abc"}}`, "peer_public_key conflicts"},
		{"peer_pub_hash_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`, "peer_public_key conflicts"},
		{"hash_pin_cert_path_conflict", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","certificate_path":"/tmp/ca.pem"}}`, "certificate hash pin conflicts"},
		{"hash_pin_cert_conflict_with_insecure", `{"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"insecure":true,"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","certificate":"c"}}`, "certificate hash pin conflicts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var options MASQUEClientEndpointOptions
			err := json.UnmarshalContext(t.Context(), []byte(tc.cfg), &options)
			require.ErrorContains(t, err, tc.want)

			var ep Endpoint
			epJSON := `{"type":"masque-client","tag":"warp","server":"162.159.198.1","server_port":443,` + tc.cfg[1:]
			err = json.UnmarshalContext(epCtx, []byte(epJSON), &ep)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestMASQUEClientWARPSchemaParity(t *testing.T) {
	rawSchema, err := schema.Generate(t.Context(), reflect.TypeFor[MASQUEClientEndpointOptions]())
	require.NoError(t, err)
	var root map[string]any
	require.NoError(t, stdJSON.Unmarshal(rawSchema, &root))
	epCtx := newTestMASQUEEndpointContext(t.Context())

	validCases := []struct {
		name string
		cfg  string
	}{
		{"rfc_default", `{"server":"127.0.0.1","server_port":443}`},
		{"rfc_empty_address", `{"server":"127.0.0.1","server_port":443,"address":[]}`},
		{"rfc_static_address", `{"server":"127.0.0.1","server_port":443,"address":"10.0.0.7/24"}`},
		{"rfc_static_address_explicit_static", `{"server":"127.0.0.1","server_port":443,"address":"10.0.0.7/24","address_mode":"static"}`},
		{"rfc_static_address_explicit_request", `{"server":"127.0.0.1","server_port":443,"address":"10.0.0.7/24","address_mode":"request"}`},
		{"warp_h3_peer_pub", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"warp_h3_explicit_go_engine", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"engine":"go"}}`},
		{"warp_h3_routes", `{"server":"162.159.198.1","server_port":443,"version":3,"address":["172.16.0.2/32","2606:4700:110::2/128"],"advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"warp_h2_utls", `{"server":"162.159.198.2","server_port":443,"version":2,"address":"172.16.0.2/32","advertise_routes":[],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true,"fingerprint":"chrome"}}}`},
		{"warp_insecure_only", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"insecure":true}}`},
		{"warp_insecure_and_peer_pub", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"insecure":true}}`},
		{"warp_cert_pub_sha256", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`},
		{"warp_cert_sha256_array", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}}`},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			var doc any
			require.NoError(t, stdJSON.Unmarshal([]byte(tc.cfg), &doc))
			require.True(t, evalTestSchema(root, root, doc), "schema rejected valid config %s", tc.cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-client","tag":"m",` + tc.cfg[1:]
			require.NoError(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), "runtime rejected valid config %s", epJSON)
		})
	}

	invalidCases := []struct {
		name string
		cfg  string
	}{
		{"missing_address", `{"server":"162.159.198.1","server_port":443,"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"empty_address_array", `{"server":"162.159.198.1","server_port":443,"address":[],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"missing_private_key", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"peer_public_key":"p"}}`},
		{"blank_private_key", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":" ","peer_public_key":"p"}}`},
		{"missing_server_identity", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"}}`},
		{"empty_hash_pin", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":""}}`},
		{"unknown_warp_field", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","tls":{"insecure":true},"warp":{"enabled":true,"private_key":"k","peer_publickey":"p"}}`},
		{"version_1", `{"server":"162.159.198.1","server_port":443,"version":1,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"username", `{"server":"162.159.198.1","server_port":443,"username":"u","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"protocol", `{"server":"162.159.198.1","server_port":443,"protocol":"cf-connect-ip","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"http2_connect_mode", `{"server":"162.159.198.1","server_port":443,"http2_connect_mode":"plain","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"capsule_include_context_id_false", `{"server":"162.159.198.1","server_port":443,"capsule_include_context_id":false,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"capsule_include_context_id_true", `{"server":"162.159.198.1","server_port":443,"capsule_include_context_id":true,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"warp_address_mode_static", `{"server":"162.159.198.1","server_port":443,"address_mode":"static","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"warp_address_mode_request", `{"server":"162.159.198.1","server_port":443,"address_mode":"request","address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"address_mode_without_address", `{"server":"127.0.0.1","server_port":443,"address_mode":"request"}`},
		{"address_mode_with_empty_address", `{"server":"127.0.0.1","server_port":443,"address":[],"address_mode":"static"}`},
		{"h2_advertise_routes", `{"server":"162.159.198.2","server_port":443,"version":2,"address":"172.16.0.2/32","advertise_routes":["10.0.0.0/8"],"warp":{"enabled":true,"private_key":"k","peer_public_key":"p"}}`},
		{"apple_engine", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"engine":"apple"}}`},
		{"reality", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"reality":{"enabled":true}}}`},
		{"h3_default_utls", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true}}}`},
		{"h3_utls", `{"server":"162.159.198.1","server_port":443,"version":3,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"utls":{"enabled":true}}}`},
		{"client_cert_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"client_certificate":"c"}}`},
		{"client_key_path_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"client_key_path":"/tmp/k"}}`},
		{"peer_pub_cert_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate":"c"}}`},
		{"peer_pub_pin_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate_pin_sha256":"abc"}}`},
		{"peer_pub_hash_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k","peer_public_key":"p"},"tls":{"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`},
		{"hash_pin_cert_path_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","certificate_path":"/tmp/ca.pem"}}`},
		{"hash_pin_cert_conflict_with_insecure", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"insecure":true,"certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","certificate":"c"}}`},
		{"hash_pin_pin_sha256_conflict", `{"server":"162.159.198.1","server_port":443,"address":"172.16.0.2/32","warp":{"enabled":true,"private_key":"k"},"tls":{"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","certificate_pin_sha256":"abc"}}`},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			var doc any
			require.NoError(t, stdJSON.Unmarshal([]byte(tc.cfg), &doc))
			require.False(t, evalTestSchema(root, root, doc), "schema accepted invalid config %s", tc.cfg)

			var ep Endpoint
			epJSON := `{"type":"masque-client","tag":"m",` + tc.cfg[1:]
			require.Error(t, json.UnmarshalContext(epCtx, []byte(epJSON), &ep), "runtime accepted invalid config %s", epJSON)
		})
	}
}

func evalTestSchema(root, node map[string]any, value any) bool {
	if ref, ok := node["$ref"].(string); ok {
		const prefix = "#/$defs/"
		if len(ref) > len(prefix) && ref[:len(prefix)] == prefix {
			defs, _ := root["$defs"].(map[string]any)
			if target, ok := defs[ref[len(prefix):]].(map[string]any); ok {
				if !evalTestSchema(root, target, value) {
					return false
				}
			}
		}
	}
	if typ, ok := node["type"].(string); ok {
		switch typ {
		case "object":
			if _, ok := value.(map[string]any); !ok {
				return false
			}
		case "array":
			if _, ok := value.([]any); !ok {
				return false
			}
		case "string":
			if _, ok := value.(string); !ok {
				return false
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				return false
			}
		case "integer":
			f, ok := value.(float64)
			if !ok || f != float64(int64(f)) {
				return false
			}
		case "null":
			if value != nil {
				return false
			}
		}
	}
	if c, hasConst := node["const"]; hasConst {
		if !reflect.DeepEqual(c, value) {
			return false
		}
	}
	if enumList, ok := node["enum"].([]any); ok {
		matched := false
		for _, candidate := range enumList {
			if reflect.DeepEqual(candidate, value) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if pat, ok := node["pattern"].(string); ok {
		s, ok := value.(string)
		if !ok || !regexp.MustCompile(pat).MatchString(s) {
			return false
		}
	}
	if obj, ok := value.(map[string]any); ok {
		if reqList, ok := node["required"].([]any); ok {
			for _, reqKey := range reqList {
				if _, exists := obj[reqKey.(string)]; !exists {
					return false
				}
			}
		}
		props, _ := node["properties"].(map[string]any)
		for k, v := range obj {
			if propSchema, exists := props[k].(map[string]any); exists {
				if !evalTestSchema(root, propSchema, v) {
					return false
				}
			} else if addProps, hasAdd := node["additionalProperties"].(bool); hasAdd && !addProps {
				return false
			}
		}
	}
	if arr, ok := value.([]any); ok {
		if itemSchema, ok := node["items"].(map[string]any); ok {
			for _, elem := range arr {
				if !evalTestSchema(root, itemSchema, elem) {
					return false
				}
			}
		}
		if containsSchema, ok := node["contains"].(map[string]any); ok {
			matched := false
			for _, elem := range arr {
				if evalTestSchema(root, containsSchema, elem) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}
	if allOf, ok := node["allOf"].([]any); ok {
		for _, sub := range allOf {
			if !evalTestSchema(root, sub.(map[string]any), value) {
				return false
			}
		}
	}
	if anyOf, ok := node["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if evalTestSchema(root, sub.(map[string]any), value) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if oneOf, ok := node["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range oneOf {
			if evalTestSchema(root, sub.(map[string]any), value) {
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	if ifSchema, ok := node["if"].(map[string]any); ok {
		if evalTestSchema(root, ifSchema, value) {
			if thenSchema, ok := node["then"].(map[string]any); ok {
				if !evalTestSchema(root, thenSchema, value) {
					return false
				}
			}
		}
	}
	return true
}
