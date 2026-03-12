package route

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type routeOnlyTestDNS struct {
	adapter.DNSRouter
	addresses []netip.Addr
}

func (d *routeOnlyTestDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return d.addresses, nil
}

type routeOnlyTestOutbound struct {
	adapter.Outbound
	tag      string
	networks []string
}

func (o *routeOnlyTestOutbound) Type() string      { return "wireguard" }
func (o *routeOnlyTestOutbound) Tag() string       { return o.tag }
func (o *routeOnlyTestOutbound) Network() []string { return o.networks }

type routeOnlyTestFlowOutbound struct {
	adapter.FlowOutbound
	tag      string
	networks []string
}

func (o *routeOnlyTestFlowOutbound) Tag() string       { return o.tag }
func (o *routeOnlyTestFlowOutbound) Network() []string { return o.networks }

type routeOnlyTestIPOnlyOutbound struct {
	adapter.Outbound
	tag      string
	networks []string
	ipOnly   func(*adapter.InboundContext) bool
}

func (o *routeOnlyTestIPOnlyOutbound) Tag() string       { return o.tag }
func (o *routeOnlyTestIPOnlyOutbound) Network() []string { return o.networks }
func (o *routeOnlyTestIPOnlyOutbound) IPOnly(metadata *adapter.InboundContext) bool {
	return o.ipOnly(metadata)
}

func mustCIDRItem(t *testing.T, cidr string) *R.IPCIDRItem {
	t.Helper()
	prefix := badoption.Prefixable(netip.MustParsePrefix(cidr))
	item, err := R.NewIPCIDRItem(false, []*badoption.Prefixable{&prefix})
	require.NoError(t, err)
	return item
}

func TestResolveRouteOnlySequentialAndDialRestore(t *testing.T) {
	addrA := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	addrB := []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	addrC := []netip.Addr{netip.MustParseAddr("10.0.0.1")}

	cidrA := mustCIDRItem(t, "192.0.2.0/24")
	cidrB := mustCIDRItem(t, "2001:db8::/32")
	cidrC := mustCIDRItem(t, "10.0.0.0/8")
	ipv4Item := R.NewIPVersionItem(false)
	ipv6Item := R.NewIPVersionItem(true)
	privateItem := R.NewIPIsPrivateItem(false)

	proxyOut := &routeOnlyTestOutbound{tag: "proxy", networks: []string{N.NetworkTCP, N.NetworkUDP}}
	flowOut := &routeOnlyTestFlowOutbound{tag: "direct", networks: []string{N.NetworkTCP, N.NetworkUDP}}
	packetAddrOut := &routeOnlyTestIPOnlyOutbound{
		tag:      "vless-packetaddr",
		networks: []string{N.NetworkTCP, N.NetworkUDP},
		ipOnly:   func(m *adapter.InboundContext) bool { return m.Network == N.NetworkUDP },
	}

	t.Run("normal_then_route_only_matches_latest_and_restores_dial", func(t *testing.T) {
		dns := &routeOnlyTestDNS{addresses: addrA}
		router := &Router{dns: dns, logger: logger.NOP()}
		metadata := adapter.InboundContext{
			Network:     N.NetworkTCP,
			Destination: M.ParseSocksaddr("example.com:443"),
		}
		require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: false}))
		require.Equal(t, addrA, metadata.DestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Nil(t, metadata.DialDestinationAddresses)
		require.Equal(t, uint8(4), metadata.IPVersion)

		// Second resolve (route_only) exclusively drives matching without unioning addrA.
		dns.addresses = addrB
		require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: true}))
		require.Equal(t, addrB, metadata.DestinationAddresses)
		require.True(t, metadata.DestinationAddressesRouteOnly)
		require.Equal(t, addrA, metadata.DialDestinationAddresses)
		require.Equal(t, uint8(6), metadata.IPVersion)
		require.False(t, cidrA.Match(&metadata))
		require.True(t, cidrB.Match(&metadata))
		require.False(t, ipv4Item.Match(&metadata))
		require.True(t, ipv6Item.Match(&metadata))

		// Third resolve (route_only) replaces matching set without overwriting saved addrA.
		dns.addresses = addrC
		require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: true}))
		require.Equal(t, addrC, metadata.DestinationAddresses)
		require.Equal(t, addrA, metadata.DialDestinationAddresses)
		require.Equal(t, uint8(4), metadata.IPVersion)
		require.False(t, cidrB.Match(&metadata))
		require.True(t, cidrC.Match(&metadata))
		require.True(t, privateItem.Match(&metadata))

		// Finalizing restores addrA even for a regular domain-capable proxy outbound.
		_, err := resolveOutbound(proxyOut, &metadata)
		require.NoError(t, err)
		require.Equal(t, addrA, metadata.DestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Nil(t, metadata.DialDestinationAddresses)
		require.Equal(t, uint8(4), metadata.IPVersion)
	})

	t.Run("route_only_then_normal_clears_stale_match_and_dials_normal", func(t *testing.T) {
		dns := &routeOnlyTestDNS{addresses: addrC}
		router := &Router{dns: dns, logger: logger.NOP()}
		metadata := adapter.InboundContext{
			Network:     N.NetworkTCP,
			Destination: M.ParseSocksaddr("example.com:443"),
		}
		require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: true}))
		require.True(t, cidrC.Match(&metadata))
		require.True(t, privateItem.Match(&metadata))

		dns.addresses = addrB
		require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: false}))
		require.Equal(t, addrB, metadata.DestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Nil(t, metadata.DialDestinationAddresses)
		require.Equal(t, uint8(6), metadata.IPVersion)
		require.False(t, cidrC.Match(&metadata))
		require.False(t, privateItem.Match(&metadata))
		require.True(t, cidrB.Match(&metadata))

		_, err := resolveOutbound(proxyOut, &metadata)
		require.NoError(t, err)
		require.Equal(t, addrB, metadata.DestinationAddresses)
		require.Equal(t, uint8(6), metadata.IPVersion)
	})

	t.Run("route_only_cleared_for_proxy_and_flow_outbounds_kept_only_for_ip_only", func(t *testing.T) {
		dns := &routeOnlyTestDNS{addresses: addrB}
		router := &Router{dns: dns, logger: logger.NOP()}

		for _, tc := range []struct {
			name        string
			network     string
			outbound    adapter.Outbound
			expectAddrs []netip.Addr
			expectIPVer uint8
		}{
			{name: "proxy_tcp", network: N.NetworkTCP, outbound: proxyOut, expectAddrs: nil, expectIPVer: 0},
			{name: "flow_outbound_tcp", network: N.NetworkTCP, outbound: flowOut, expectAddrs: nil, expectIPVer: 0},
			{name: "flow_outbound_udp", network: N.NetworkUDP, outbound: flowOut, expectAddrs: nil, expectIPVer: 0},
			{name: "ip_only_tcp_clears", network: N.NetworkTCP, outbound: packetAddrOut, expectAddrs: nil, expectIPVer: 0},
			{name: "ip_only_udp_keeps", network: N.NetworkUDP, outbound: packetAddrOut, expectAddrs: addrB, expectIPVer: 6},
		} {
			t.Run(tc.name, func(t *testing.T) {
				metadata := adapter.InboundContext{
					Network:     tc.network,
					Destination: M.ParseSocksaddr("example.com:443"),
				}
				require.NoError(t, router.actionResolve(context.Background(), &metadata, &R.RuleActionResolve{RouteOnly: true}))
				require.Equal(t, uint8(6), metadata.IPVersion)
				_, err := resolveOutbound(tc.outbound, &metadata)
				require.NoError(t, err)
				require.Equal(t, tc.expectAddrs, metadata.DestinationAddresses)
				require.False(t, metadata.DestinationAddressesRouteOnly)
				require.Nil(t, metadata.DialDestinationAddresses)
				require.Equal(t, tc.expectIPVer, metadata.IPVersion)
			})
		}
	})

	t.Run("ip_version_unmaps_v4_in_v6_and_resets_on_mixed_or_empty", func(t *testing.T) {
		require.Equal(t, uint8(4), resolvedIPVersion([]netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}))
		require.Equal(t, uint8(6), resolvedIPVersion([]netip.Addr{netip.MustParseAddr("2001:db8::1")}))
		require.Equal(t, uint8(0), resolvedIPVersion([]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}))
		require.Equal(t, uint8(0), resolvedIPVersion([]netip.Addr{netip.Addr{}}))
		require.Equal(t, uint8(0), resolvedIPVersion(nil))
	})

	t.Run("override_address_clears_all_resolve_state_and_updates_ip_version", func(t *testing.T) {
		metadata := adapter.InboundContext{
			Destination:                   M.ParseSocksaddr("a.example:443"),
			DestinationAddresses:          addrB,
			DialDestinationAddresses:      addrA,
			DestinationAddressesRouteOnly: true,
			IPVersion:                     6,
		}
		applyRouteOptionsOverride(&metadata, &R.RuleActionRouteOptions{
			OverrideAddress: M.Socksaddr{Fqdn: "b.example"},
		})
		require.Nil(t, metadata.DestinationAddresses)
		require.Nil(t, metadata.DialDestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Zero(t, metadata.IPVersion)
		require.Equal(t, "b.example", metadata.Destination.Fqdn)

		metadata.DestinationAddresses = addrB
		metadata.DialDestinationAddresses = addrA
		metadata.DestinationAddressesRouteOnly = true
		metadata.IPVersion = 6
		applyRouteOptionsOverride(&metadata, &R.RuleActionRouteOptions{
			OverrideAddress: M.SocksaddrFrom(netip.MustParseAddr("::ffff:172.16.3.2"), 0),
		})
		require.Nil(t, metadata.DestinationAddresses)
		require.Nil(t, metadata.DialDestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Equal(t, uint8(4), metadata.IPVersion)
		require.True(t, metadata.Destination.Addr.Is4())
	})

	t.Run("strict_json_rejects_removed_match_only_option", func(t *testing.T) {
		var action option.RuleAction
		err := json.UnmarshalDisallowUnknownFields([]byte(`{"action":"resolve","match_only":true}`), &action)
		require.Error(t, err)

		var valid option.RuleAction
		err = json.UnmarshalDisallowUnknownFields([]byte(`{"action":"resolve","route_only":true}`), &valid)
		require.NoError(t, err)
		require.True(t, valid.ResolveOptions.RouteOnly)
	})

	t.Run("sniff_override_destination_clears_ip_version_for_tcp_udp_and_prematch", func(t *testing.T) {
		router := &Router{logger: logger.NOP()}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		tcpMeta := adapter.InboundContext{
			Network:     N.NetworkTCP,
			Destination: M.ParseSocksaddr("192.0.2.1:443"),
			SniffHost:   "example.com",
			IPVersion:   4,
		}
		router.actionSniffOverrideDestination(context.Background(), &tcpMeta, c1, nil, false)
		require.Equal(t, "example.com", tcpMeta.Destination.Fqdn)
		require.Zero(t, tcpMeta.IPVersion)

		udpMeta := adapter.InboundContext{
			Network:     N.NetworkUDP,
			Destination: M.ParseSocksaddr("192.0.2.1:443"),
			SniffHost:   "example.com",
			IPVersion:   4,
		}
		router.actionSniffOverrideDestination(context.Background(), &udpMeta, nil, bufio.NewUnbindPacketConn(c1), false)
		require.Equal(t, "example.com", udpMeta.Destination.Fqdn)
		require.True(t, udpMeta.DestOverride)
		require.Zero(t, udpMeta.IPVersion)

		preMatchMeta := adapter.InboundContext{
			Network:     N.NetworkUDP,
			Destination: M.ParseSocksaddr("192.0.2.1:443"),
			SniffHost:   "example.com",
			IPVersion:   4,
		}
		router.actionSniffOverrideDestination(context.Background(), &preMatchMeta, nil, nil, true)
		require.Equal(t, "example.com", preMatchMeta.Destination.Fqdn)
		require.True(t, preMatchMeta.DestOverride)
		require.Zero(t, preMatchMeta.IPVersion)
	})

	t.Run("mapped_ipv4_in_ipv6_normalized_for_cidr_and_ip_version_without_mutating_dns_slice", func(t *testing.T) {
		mapped := netip.MustParseAddr("::ffff:192.0.2.1")
		rawDNS := []netip.Addr{mapped}
		metadata := adapter.InboundContext{
			Network:     N.NetworkTCP,
			Destination: M.ParseSocksaddr("example.com:443"),
		}
		applyResolvedAddresses(&metadata, rawDNS, true)
		require.True(t, rawDNS[0].Is4In6(), "DNS-owned slice must not be mutated in place")
		require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, metadata.DestinationAddresses)
		require.True(t, metadata.DestinationAddresses[0].Is4())
		require.Equal(t, uint8(4), metadata.IPVersion)

		prefix := badoption.Prefixable(netip.MustParsePrefix("192.0.2.0/24"))
		cidrItem, err := R.NewIPCIDRItem(false, []*badoption.Prefixable{&prefix})
		require.NoError(t, err)
		require.True(t, cidrItem.Match(&metadata))
	})

	t.Run("derived_peer_outbound_discards_route_only_addresses", func(t *testing.T) {
		ctx := service.ContextWith[log.Factory](t.Context(), log.NewNOPFactory())
		base := &routeOnlyTestOutbound{tag: "wg", networks: []string{N.NetworkTCP, N.NetworkUDP}}
		peerOut := device.NewPeerOutbound(ctx, base, "wg[peer=second]", adapter.DNSQueryOptions{}, nil)
		metadata := adapter.InboundContext{
			Network:     N.NetworkUDP,
			Destination: M.ParseSocksaddr("example.com:443"),
		}
		applyResolvedAddresses(&metadata, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, true)
		finalizeResolvedAddresses(&metadata, peerOut)
		require.Empty(t, metadata.DestinationAddresses)
		require.False(t, metadata.DestinationAddressesRouteOnly)
		require.Zero(t, metadata.IPVersion)
	})
}
