package masque

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func newTestServerEndpointOptions(addresses []netip.Prefix, users []option.MASQUEServerUser) option.MASQUEServerEndpointOptions {
	return option.MASQUEServerEndpointOptions{
		Version: []int{1},
		Address: addresses,
		Users:   users,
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
					[]option.MASQUEServerUser{
						{Username: "", Password: "p0"},
						{Username: "dup", Password: "p1"},
						{Username: "dup", Password: "p2"},
						{Username: "empty_list", Password: "p3", Address: []netip.Addr{}},
					},
				),
			},
			{
				name: "reserved_ipv4_and_dual_stack_with_dynamic_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24"), netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "pb", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
						{Username: "c", Password: "pc", Address: []netip.Addr{netip.MustParseAddr("10.80.1.9"), netip.MustParseAddr("fd00::9")}},
						{Username: "other", Password: "po"},
					},
				),
			},
			{
				name: "pool_with_only_reserved_address_no_dynamic_slots",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/30")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "pb", Address: []netip.Addr{netip.MustParseAddr("10.80.1.2")}},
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
					[]option.MASQUEServerUser{{Username: "", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}}},
				),
				want: "non-empty username",
			},
			{
				name: "duplicate_reserved_username",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "p1", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
						{Username: "b", Password: "p2", Address: []netip.Addr{netip.MustParseAddr("10.80.1.9")}},
					},
				),
				want: "duplicate username",
			},
			{
				name: "reserved_user_collides_with_later_dynamic_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "p1", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
						{Username: "b", Password: "p2"},
					},
				),
				want: "duplicate username",
			},
			{
				name: "reserved_user_collides_with_earlier_dynamic_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "p2"},
						{Username: "b", Password: "p1", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
					},
				),
				want: "duplicate username",
			},
			{
				name: "zero_addr",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{{}}}},
				),
				want: "invalid reserved address",
			},
			{
				name: "unspecified_ipv4",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.IPv4Unspecified()}}},
				),
				want: "invalid reserved address",
			},
			{
				name: "unspecified_ipv6",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.IPv6Unspecified()}}},
				),
				want: "invalid reserved address",
			},
			{
				name: "zoned_ipv6",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fe80::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("fe80::8%eth0")}}},
				),
				want: "invalid reserved address",
			},
			{
				name: "ipv4_mapped_ipv6",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24"), netip.MustParsePrefix("::ffff:10.80.1.1/120")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("::ffff:10.80.1.8")}}},
				),
				want: "invalid",
			},
			{
				name: "ipv4_mapped_ipv6_with_normal_dual_stack",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24"), netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("::ffff:10.80.1.8")}}},
				),
				want: "invalid reserved address",
			},
			{
				name: "missing_ipv6_pool",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("fd00::8")}}},
				),
				want: "requires an IPv6 pool",
			},
			{
				name: "missing_ipv4_pool",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}}},
				),
				want: "requires an IPv4 pool",
			},
			{
				name: "outside_pool",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.2.8")}}},
				),
				want: "outside pool",
			},
			{
				name: "server_self_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.1")}}},
				),
				want: "not assignable",
			},
			{
				name: "ipv4_network_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.0")}}},
				),
				want: "not assignable",
			},
			{
				name: "ipv4_broadcast_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.255")}}},
				),
				want: "not assignable",
			},
			{
				name: "ipv6_network_address",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("fd00::")}}},
				),
				want: "not assignable",
			},
			{
				name: "multiple_ipv4_same_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8"), netip.MustParseAddr("10.80.1.9")}}},
				),
				want: "multiple reserved IPv4",
			},
			{
				name: "multiple_ipv6_same_user",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("fd00::1/64")},
					[]option.MASQUEServerUser{{Username: "b", Password: "p", Address: []netip.Addr{netip.MustParseAddr("fd00::8"), netip.MustParseAddr("fd00::9")}}},
				),
				want: "multiple reserved IPv6",
			},
			{
				name: "cross_user_conflict",
				opts: newTestServerEndpointOptions(
					[]netip.Prefix{netip.MustParsePrefix("10.80.1.1/24")},
					[]option.MASQUEServerUser{
						{Username: "b", Password: "pb", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
						{Username: "c", Password: "pc", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
					},
				),
				want: "conflicts with user",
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
		[]option.MASQUEServerUser{
			{Username: "b", Password: "pb", Address: []netip.Addr{netip.MustParseAddr("10.80.1.8")}},
		},
	))
	require.NoError(t, err)
	serverEp := ep.(*ServerEndpoint)
	serverEp.started.Store(true)
	// Reserved address is not reachable while owner is offline.
	require.False(t, serverEp.PreferredAddress(nil, netip.MustParseAddr("10.80.1.8")))
}
