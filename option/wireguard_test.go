package option

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type testWireGuardEndpointRegistry struct{}

func (testWireGuardEndpointRegistry) OptionTypes() []string {
	return []string{"wireguard"}
}

func (testWireGuardEndpointRegistry) CreateOptions(endpointType string) (any, bool) {
	if endpointType == "wireguard" {
		return new(WireGuardEndpointOptions), true
	}
	return nil, false
}

func newTestWireGuardEndpointContext(ctx context.Context) context.Context {
	return service.ContextWith[EndpointOptionsRegistry](ctx, testWireGuardEndpointRegistry{})
}

func TestWireGuardPeerFieldsJSON(t *testing.T) {
	ctx := newTestWireGuardEndpointContext(t.Context())

	t.Run("mixed_allowed_ips_and_tag", func(t *testing.T) {
		raw := `{
			"type": "wireguard",
			"tag": "wg-ep",
			"address": ["10.77.0.1/24", "fd77::1/64"],
			"private_key": "priv",
			"peers": [
				{
					"tag": "b",
					"address": "192.0.2.2",
					"port": 51820,
					"public_key": "pub-b",
					"allowed_ips": "10.77.0.2/32"
				},
				{
					"tag": "c",
					"address": "192.0.2.3",
					"port": 51820,
					"public_key": "pub-c",
					"allowed_ips": ["10.77.0.3/32", "fd77::3/128"]
				},
				{
					"tag": "exit",
					"address": "192.0.2.4",
					"port": 51820,
					"public_key": "pub-exit"
				}
			]
		}`
		var ep Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, []byte(raw), &ep))
		opts := ep.Options.(*WireGuardEndpointOptions)
		require.Len(t, opts.Peers, 3)
		require.Equal(t, "b", opts.Peers[0].Tag)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}, []netip.Prefix(opts.Peers[0].AllowedIPs))
		require.Equal(t, "c", opts.Peers[1].Tag)
		require.Equal(t, []netip.Prefix{
			netip.MustParsePrefix("10.77.0.3/32"),
			netip.MustParsePrefix("fd77::3/128"),
		}, []netip.Prefix(opts.Peers[1].AllowedIPs))
		require.Equal(t, "exit", opts.Peers[2].Tag)
		require.Nil(t, opts.Peers[2].AllowedIPs)
	})

	t.Run("all_omitted_allowed_ips", func(t *testing.T) {
		raw := `{
			"type": "wireguard",
			"tag": "wg-ep",
			"address": ["10.77.0.1/24"],
			"private_key": "priv",
			"peers": [
				{"public_key": "pub-a"},
				{"tag": "b", "public_key": "pub-b"}
			]
		}`
		var ep Endpoint
		require.NoError(t, json.UnmarshalContext(ctx, []byte(raw), &ep))
		opts := ep.Options.(*WireGuardEndpointOptions)
		require.Len(t, opts.Peers, 2)
		require.Nil(t, opts.Peers[0].AllowedIPs)
		require.Nil(t, opts.Peers[1].AllowedIPs)
	})

	invalidCases := []struct {
		name      string
		raw       string
		errSubstr string
	}{
		{
			name: "explicit_empty_allowed_ips",
			raw: `{
				"type": "wireguard",
				"tag": "wg-ep",
				"address": ["10.77.0.1/24"],
				"private_key": "priv",
				"peers": [{"tag": "a", "public_key": "pub", "allowed_ips": []}]
			}`,
			errSubstr: "missing allowed ips for peer 0",
		},
		{
			name: "explicit_null_allowed_ips",
			raw: `{
				"type": "wireguard",
				"tag": "wg-ep",
				"address": ["10.77.0.1/24"],
				"private_key": "priv",
				"peers": [{"tag": "a", "public_key": "pub", "allowed_ips": null}]
			}`,
			errSubstr: "missing allowed ips for peer 0",
		},
		{
			name: "explicit_empty_tag",
			raw: `{
				"type": "wireguard",
				"tag": "wg-ep",
				"address": ["10.77.0.1/24"],
				"private_key": "priv",
				"peers": [{"tag": "", "public_key": "pub"}]
			}`,
			errSubstr: "empty tag for peer 0",
		},
		{
			name: "explicit_null_tag",
			raw: `{
				"type": "wireguard",
				"tag": "wg-ep",
				"address": ["10.77.0.1/24"],
				"private_key": "priv",
				"peers": [{"tag": null, "public_key": "pub"}]
			}`,
			errSubstr: "empty tag for peer 0",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var ep Endpoint
			err := json.UnmarshalContext(ctx, []byte(tc.raw), &ep)
			require.Error(t, err)
			require.ErrorContains(t, err, tc.errSubstr)
		})
	}
}
