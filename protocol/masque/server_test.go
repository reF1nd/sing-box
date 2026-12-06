package masque

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func newTestServerEndpointOptions(addresses []netip.Prefix, users []option.VPNServerUser) option.MASQUEServerEndpointOptions {
	return option.MASQUEServerEndpointOptions{
		Version: []int{1},
		Address: addresses,
		Users: common.Map(users, func(user option.VPNServerUser) option.MASQUEServerUser {
			return option.MASQUEServerUser{VPNServerUser: user}
		}),
	}
}

func TestNewServerEndpointReservedAddressValidation(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	logger := log.NewNOPFactory().Logger()

	t.Run("valid_configs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts option.MASQUEServerEndpointOptions
		}{
			{
				name: "anonymous_dynamic",
				opts: newTestServerEndpointOptions([]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")}, nil),
			},
			{
				name: "pure_dynamic_duplicate_and_empty_username_preserved",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{
						{Username: "", Password: "p0"},
						{Username: "dup", Password: "p1"},
						{Username: "dup", Password: "p2"},
						{Username: "empty_list", Password: "p3", Address: []netip.Prefix{}},
					},
				),
			},
			{
				name: "reserved_ipv4_and_dual_stack_with_dynamic_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24"), netip.MustParsePrefix("fd00::1/64")},
					[]option.VPNServerUser{
						{Username: "b", Password: "pb", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")}},
						{Username: "c", Password: "pc", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.16/28"), netip.MustParsePrefix("fd00::9/128")}},
						{Username: "other", Password: "po"},
					},
				),
			},
			{
				name: "pool_with_only_reserved_address_no_dynamic_slots",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/30")},
					[]option.VPNServerUser{
						{Username: "b", Password: "pb", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.2/32")}},
					},
				),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ep, err := NewServerEndpoint(ctx, nil, logger, "mq-hub", tc.opts)
				require.NoError(t, err)
				require.NotNil(t, ep)
			})
		}
	})

	t.Run("invalid_configs", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts option.MASQUEServerEndpointOptions
			want string
		}{
			{
				name: "empty_username_with_reserved_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")}}},
				),
				want: "requires a username",
			},
			{
				name: "conflicting_duplicate_username",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{
						{Username: "b", Password: "p1", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")}},
						{Username: "b", Password: "p2", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.9/32")}},
					},
				),
				want: "conflicts with another entry",
			},
			{
				name: "unmasked_prefix",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/28")}}},
				),
				want: "expected a network prefix",
			},
			{
				name: "outside_pool",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.2.8/32")}}},
				),
				want: "outside the server address pools",
			},
			{
				name: "server_self_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.1/32")}}},
				),
				want: "has no usable addresses",
			},
			{
				name: "ipv4_network_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.0/32")}}},
				),
				want: "has no usable addresses",
			},
			{
				name: "ipv4_broadcast_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.255/32")}}},
				),
				want: "has no usable addresses",
			},
			{
				name: "ipv6_network_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
					[]option.VPNServerUser{{Username: "b", Password: "p", Address: []netip.Prefix{netip.MustParsePrefix("fd00::/128")}}},
				),
				want: "has no usable addresses",
			},
			{
				name: "cross_user_overlap",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.VPNServerUser{
						{Username: "b", Password: "pb", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/30")}},
						{Username: "c", Password: "pc", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.9/32")}},
					},
				),
				want: "overlapping user address pools",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := NewServerEndpoint(ctx, nil, logger, "mq-hub", tc.opts)
				require.ErrorContains(t, err, tc.want)
			})
		}
	})
}

func TestServerEndpointPreferredAddressReservedOwnership(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	ep, err := NewServerEndpoint(ctx, nil, log.NewNOPFactory().Logger(), "mq-hub", newTestServerEndpointOptions(
		[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
		[]option.VPNServerUser{
			{Username: "b", Password: "pb", Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.8/32")}},
		},
	))
	require.NoError(t, err)
	serverEp := ep.(*ServerEndpoint)
	serverEp.started.Store(true)
	// Reserved address is not reachable while owner is offline.
	require.False(t, serverEp.PreferredAddress(nil, netip.MustParseAddr("10.80.1.8")))
}
