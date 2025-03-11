package option

import (
	"context"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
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
	}{
		{
			name:    "local",
			payload: `{"type":"local","tag":"p","path":"sub.json","override_endpoint":{"on_deman":true}}`,
		},
		{
			name:    "remote",
			payload: `{"type":"remote","tag":"p","url":"https://example.com/sub.json","override_endpoint":{"on_deman":true}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p Provider
			err := json.UnmarshalContext(ctx, []byte(tc.payload), &p)
			require.ErrorContains(t, err, `unknown field "on_deman"`)
		})
	}
}
