package option

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestProviderRemotePathConflict(t *testing.T) {
	var options ProviderRemoteOptions
	err := json.Unmarshal([]byte(`{
		"url": "https://example.com/provider.json",
		"path": "provider.json",
		"initial_path": "initial-provider.json"
	}`), &options)
	require.ErrorContains(t, err, "path and initial_path are mutually exclusive")
}

func TestProviderRemoteSinglePath(t *testing.T) {
	for _, content := range []string{
		`{"url":"https://example.com/provider.json","path":"provider.json"}`,
		`{"url":"https://example.com/provider.json","initial_path":"initial-provider.json"}`,
	} {
		var options ProviderRemoteOptions
		require.NoError(t, json.Unmarshal([]byte(content), &options))
	}
}

func TestProviderOverrideEndpointJSON(t *testing.T) {
	testCases := []struct {
		name     string
		override string
		wantNil  bool
		wantVal  *bool
	}{
		{name: "absent", wantNil: true},
		{name: "empty", override: `,"override_endpoint":{}`},
		{name: "true", override: `,"override_endpoint":{"on_demand":true}`, wantVal: common.Ptr(true)},
		{name: "false", override: `,"override_endpoint":{"on_demand":false}`, wantVal: common.Ptr(false)},
	}
	for _, tc := range testCases {
		t.Run("local/"+tc.name, func(t *testing.T) {
			var options ProviderLocalOptions
			require.NoError(t, json.Unmarshal([]byte(`{"path":"sub.json"`+tc.override+`}`), &options))
			if tc.wantNil {
				require.Nil(t, options.OverrideEndpoint)
				return
			}
			require.NotNil(t, options.OverrideEndpoint)
			require.Equal(t, tc.wantVal, options.OverrideEndpoint.OnDemand)
			encoded, err := json.Marshal(options)
			require.NoError(t, err)
			var roundTrip ProviderLocalOptions
			require.NoError(t, json.Unmarshal(encoded, &roundTrip))
			require.NotNil(t, roundTrip.OverrideEndpoint)
			require.Equal(t, tc.wantVal, roundTrip.OverrideEndpoint.OnDemand)
		})
		t.Run("remote/"+tc.name, func(t *testing.T) {
			var options ProviderRemoteOptions
			require.NoError(t, json.Unmarshal([]byte(`{"url":"https://example.com/sub.json"`+tc.override+`}`), &options))
			if tc.wantNil {
				require.Nil(t, options.OverrideEndpoint)
				return
			}
			require.NotNil(t, options.OverrideEndpoint)
			require.Equal(t, tc.wantVal, options.OverrideEndpoint.OnDemand)
			encoded, err := json.Marshal(options)
			require.NoError(t, err)
			var roundTrip ProviderRemoteOptions
			require.NoError(t, json.Unmarshal(encoded, &roundTrip))
			require.NotNil(t, roundTrip.OverrideEndpoint)
			require.Equal(t, tc.wantVal, roundTrip.OverrideEndpoint.OnDemand)
		})
	}
}

type emptyOptionsRegistry struct{}

func (emptyOptionsRegistry) OptionTypes() []string { return nil }

func (emptyOptionsRegistry) CreateOptions(string) (any, bool) { return nil, false }

func TestProviderOverrideEndpointSchema(t *testing.T) {
	ctx := context.Background()
	ctx = service.ContextWith[OutboundOptionsRegistry](ctx, emptyOptionsRegistry{})
	ctx = service.ContextWith[EndpointOptionsRegistry](ctx, emptyOptionsRegistry{})
	unmarshalSchema := func(t *testing.T, typ reflect.Type) map[string]any {
		t.Helper()
		raw, err := schema.Generate(ctx, typ)
		require.NoError(t, err)
		var doc map[string]any
		require.NoError(t, json.Unmarshal(raw, &doc))
		return doc
	}
	resolveRoot := func(t *testing.T, doc map[string]any) map[string]any {
		t.Helper()
		if ref, ok := doc["$ref"].(string); ok {
			const prefix = "#/$defs/"
			require.True(t, len(ref) > len(prefix) && ref[:len(prefix)] == prefix, "unexpected $ref: %s", ref)
			defs := doc["$defs"].(map[string]any)
			return defs[ref[len(prefix):]].(map[string]any)
		}
		return doc
	}

	localDoc := unmarshalSchema(t, reflect.TypeFor[ProviderLocalOptions]())
	localRoot := resolveRoot(t, localDoc)
	localProps := localRoot["properties"].(map[string]any)
	localProp := localProps["override_endpoint"].(map[string]any)
	require.Equal(t, "#/$defs/OverrideEndpointOptions", localProp["$ref"])

	defs := localDoc["$defs"].(map[string]any)
	def := defs["OverrideEndpointOptions"].(map[string]any)
	defProps := def["properties"].(map[string]any)
	onDemandProp := defProps["on_demand"].(map[string]any)
	require.Equal(t, "boolean", onDemandProp["type"])
	require.Equal(t, false, def["additionalProperties"])

	remoteDoc := unmarshalSchema(t, reflect.TypeFor[ProviderRemoteOptions]())
	remoteRoot := resolveRoot(t, remoteDoc)
	variants := remoteRoot["oneOf"].([]any)
	require.Len(t, variants, 3)
	for _, rawVariant := range variants {
		variant := rawVariant.(map[string]any)
		props := variant["properties"].(map[string]any)
		prop := props["override_endpoint"].(map[string]any)
		require.Equal(t, "#/$defs/OverrideEndpointOptions", prop["$ref"])
	}

	inlineDoc := unmarshalSchema(t, reflect.TypeFor[ProviderInlineOptions]())
	inlineRoot := resolveRoot(t, inlineDoc)
	inlineProps := inlineRoot["properties"].(map[string]any)
	_, exists := inlineProps["override_endpoint"]
	require.False(t, exists)
}

type providerTestRegistry struct{}

func (providerTestRegistry) OptionTypes() []string { return []string{"local", "remote"} }

func (providerTestRegistry) CreateOptions(providerType string) (any, bool) {
	switch providerType {
	case "local":
		return new(ProviderLocalOptions), true
	case "remote":
		return new(ProviderRemoteOptions), true
	default:
		return nil, false
	}
}

func TestProviderOverrideEndpointRejectsUnknownFields(t *testing.T) {
	ctx := service.ContextWith[ProviderOptionsRegistry](context.Background(), providerTestRegistry{})
	for _, tc := range []struct {
		name    string
		payload string
		wantErr string
	}{
		{
			name:    "local_override_endpoint",
			payload: `{"type":"local","tag":"p","path":"sub.json","override_endpoint":{"on_deman":true}}`,
			wantErr: `unknown field "on_deman"`,
		},
		{
			name:    "remote_override_endpoint",
			payload: `{"type":"remote","tag":"p","url":"https://example.com/sub.json","override_endpoint":{"on_deman":true}}`,
			wantErr: `unknown field "on_deman"`,
		},
		{
			name:    "remote_top_level_unknown_field",
			payload: `{"type":"remote","tag":"p","url":"https://example.com/sub.json","update_interva":"1h"}`,
			wantErr: `unknown field "update_interva"`,
		},
		{
			name:    "remote_override_dialer_unknown_field",
			payload: `{"type":"remote","tag":"p","url":"https://example.com/sub.json","override_dialer":{"detou":"direct"}}`,
			wantErr: `unknown field "detou"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p Provider
			err := json.UnmarshalContext(ctx, []byte(tc.payload), &p)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestProviderOverrideDialerBindAddressCIDR(t *testing.T) {
	testCases := []struct {
		name      string
		payload   string
		want4     *BindAddress
		want6     *BindAddress
		wantJSON4 string
		wantJSON6 string
		wantErr   bool
	}{
		{
			name:    "absent",
			payload: `{}`,
		},
		{
			name:      "single ip",
			payload:   `{"inet4_bind_address":"192.0.2.1","inet6_bind_address":"2001:db8::1"}`,
			want4:     &BindAddress{Addr: netip.MustParseAddr("192.0.2.1")},
			want6:     &BindAddress{Addr: netip.MustParseAddr("2001:db8::1")},
			wantJSON4: "192.0.2.1",
			wantJSON6: "2001:db8::1",
		},
		{
			name:      "single host prefix normalized",
			payload:   `{"inet4_bind_address":"192.0.2.1/32","inet6_bind_address":"2001:db8::1/128"}`,
			want4:     &BindAddress{Addr: netip.MustParseAddr("192.0.2.1")},
			want6:     &BindAddress{Addr: netip.MustParseAddr("2001:db8::1")},
			wantJSON4: "192.0.2.1",
			wantJSON6: "2001:db8::1",
		},
		{
			name:      "cidr prefix masked",
			payload:   `{"inet4_bind_address":"192.0.2.123/24","inet6_bind_address":"2001:db8::123/64"}`,
			want4:     &BindAddress{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
			want6:     &BindAddress{Prefix: netip.MustParsePrefix("2001:db8::/64")},
			wantJSON4: "192.0.2.0/24",
			wantJSON6: "2001:db8::/64",
		},
		{
			name:    "invalid address",
			payload: `{"inet4_bind_address":"not-an-ip"}`,
			wantErr: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var opts OverrideDialerOptions
			err := json.Unmarshal([]byte(tc.payload), &opts)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want4, opts.Inet4BindAddress)
			require.Equal(t, tc.want6, opts.Inet6BindAddress)
			encoded, err := json.Marshal(opts)
			require.NoError(t, err)
			var roundTrip OverrideDialerOptions
			require.NoError(t, json.Unmarshal(encoded, &roundTrip))
			require.Equal(t, tc.want4, roundTrip.Inet4BindAddress)
			require.Equal(t, tc.want6, roundTrip.Inet6BindAddress)
			if tc.wantJSON4 != "" {
				var raw map[string]string
				require.NoError(t, json.Unmarshal(encoded, &raw))
				require.Equal(t, tc.wantJSON4, raw["inet4_bind_address"])
				require.Equal(t, tc.wantJSON6, raw["inet6_bind_address"])
			}
		})
	}
}

func TestProviderOverrideTLSFragment(t *testing.T) {
	baseCtx := service.ContextWith[ProviderOptionsRegistry](context.Background(), providerTestRegistry{})
	testCases := []struct {
		name           string
		overrideJSON   string
		wantFragment   *TLSFragment
		wantDelay      *badoption.Duration
		wantDeprecated bool
		wantErr        string
	}{
		{
			name:         "absent",
			overrideJSON: `{"insecure":false}`,
		},
		{
			name:         "segment with fallback delay",
			overrideJSON: `{"fragment":"segment","fragment_fallback_delay":"500ms"}`,
			wantFragment: common.Ptr(TLSFragment(C.TLSFragmentSegment)),
			wantDelay:    common.Ptr(badoption.Duration(500 * time.Millisecond)),
		},
		{
			name:         "disorder",
			overrideJSON: `{"fragment":"disorder"}`,
			wantFragment: common.Ptr(TLSFragment(C.TLSFragmentDisorder)),
		},
		{
			name:         "record",
			overrideJSON: `{"fragment":"record"}`,
			wantFragment: common.Ptr(TLSFragment(C.TLSFragmentRecord)),
		},
		{
			name:         "explicit empty disables",
			overrideJSON: `{"fragment":""}`,
			wantFragment: common.Ptr(TLSFragment("")),
		},
		{
			name:         "legacy bool false disables without deprecation",
			overrideJSON: `{"fragment":false}`,
			wantFragment: common.Ptr(TLSFragment("")),
		},
		{
			name:           "legacy bool true maps to segment with deprecation",
			overrideJSON:   `{"fragment":true}`,
			wantFragment:   common.Ptr(TLSFragment(C.TLSFragmentSegment)),
			wantDeprecated: true,
		},
		{
			name:           "legacy record_fragment true maps to record with deprecation",
			overrideJSON:   `{"record_fragment":true}`,
			wantFragment:   common.Ptr(TLSFragment(C.TLSFragmentRecord)),
			wantDeprecated: true,
		},
		{
			name:         "legacy record_fragment false disables",
			overrideJSON: `{"record_fragment":false}`,
			wantFragment: common.Ptr(TLSFragment("")),
		},
		{
			name:         "fragment and record_fragment conflict",
			overrideJSON: `{"fragment":"segment","record_fragment":true}`,
			wantErr:      "mutually exclusive",
		},
		{
			name:         "unknown fragment method",
			overrideJSON: `{"fragment":"invalid"}`,
			wantErr:      "unknown TLS fragment method",
		},
		{
			name:         "unknown field rejected",
			overrideJSON: `{"unknown_field":true}`,
			wantErr:      `unknown field "unknown_field"`,
		},
	}
	for _, providerType := range []string{"local", "remote"} {
		for _, tc := range testCases {
			t.Run(providerType+"/"+tc.name, func(t *testing.T) {
				ctx := deprecated.ContextWithCollector(baseCtx)
				var payload string
				if providerType == "local" {
					payload = `{"type":"local","tag":"p","path":"sub.json","override_tls":` + tc.overrideJSON + `}`
				} else {
					payload = `{"type":"remote","tag":"p","url":"https://example.com/sub.json","override_tls":` + tc.overrideJSON + `}`
				}
				var p Provider
				err := json.UnmarshalContext(ctx, []byte(payload), &p)
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
					return
				}
				require.NoError(t, err)
				var overrideTLS *OverrideTLSOptions
				if providerType == "local" {
					overrideTLS = p.Options.(*ProviderLocalOptions).OverrideTLS
				} else {
					overrideTLS = p.Options.(*ProviderRemoteOptions).OverrideTLS
				}
				require.NotNil(t, overrideTLS)
				require.Equal(t, tc.wantFragment, overrideTLS.Fragment)
				require.Equal(t, tc.wantDelay, overrideTLS.FragmentFallbackDelay)
				notes := deprecated.Take(ctx)
				if tc.wantDeprecated {
					require.Contains(t, notes, deprecated.OptionLegacyTLSFragment)
				} else {
					require.Empty(t, notes)
				}
			})
		}
	}
}
