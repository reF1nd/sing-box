package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestPrepareExchangeClearsOuterResolvedAddressesAndIPVersion(t *testing.T) {
	router := &Router{logger: logger.NOP()}
	outer := &adapter.InboundContext{
		DestinationAddresses:          []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		DialDestinationAddresses:      []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		DestinationAddressesRouteOnly: true,
		IPVersion:                     4,
	}
	ctx := adapter.WithContext(context.Background(), outer)

	t.Run("https_query_does_not_inherit_outer_ipv4", func(t *testing.T) {
		msg := new(mDNS.Msg)
		msg.SetQuestion("example.com.", mDNS.TypeHTTPS)
		exchangeCtx, earlyResp, err := router.prepareExchange(ctx, msg)
		require.NoError(t, err)
		require.Nil(t, earlyResp)
		require.Nil(t, exchangeCtx.metadata.DestinationAddresses)
		require.Nil(t, exchangeCtx.metadata.DialDestinationAddresses)
		require.False(t, exchangeCtx.metadata.DestinationAddressesRouteOnly)
		require.Zero(t, exchangeCtx.metadata.IPVersion)
	})

	t.Run("aaaa_query_sets_ipv6_and_clears_outer_addresses", func(t *testing.T) {
		msg := new(mDNS.Msg)
		msg.SetQuestion("example.com.", mDNS.TypeAAAA)
		exchangeCtx, earlyResp, err := router.prepareExchange(ctx, msg)
		require.NoError(t, err)
		require.Nil(t, earlyResp)
		require.Nil(t, exchangeCtx.metadata.DestinationAddresses)
		require.Nil(t, exchangeCtx.metadata.DialDestinationAddresses)
		require.False(t, exchangeCtx.metadata.DestinationAddressesRouteOnly)
		require.Equal(t, uint8(6), exchangeCtx.metadata.IPVersion)
	})

	// Outer metadata must remain intact.
	require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, outer.DestinationAddresses)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, outer.DialDestinationAddresses)
	require.True(t, outer.DestinationAddressesRouteOnly)
	require.Equal(t, uint8(4), outer.IPVersion)
}

func TestLookupClearsOuterResolvedAddressesAndIPVersion(t *testing.T) {
	wrong := &fakeDNSTransport{tag: "wrong", address: netip.MustParseAddr("2001:db8::9")}
	fallback := &fakeDNSTransport{tag: "final", address: netip.MustParseAddr("2001:db8::7")}
	router := raceTestRouter(t, wrong, fallback)

	prefix := badoption.Prefixable(netip.MustParsePrefix("192.0.2.0/24"))
	ipRule := routeRule("wrong", false)
	ipRule.DefaultOptions.RawDefaultDNSRule = option.RawDefaultDNSRule{
		IPCIDR: badoption.Listable[*badoption.Prefixable]{&prefix},
	}
	ipv4Rule := routeRule("wrong", false)
	ipv4Rule.DefaultOptions.RawDefaultDNSRule = option.RawDefaultDNSRule{
		IPVersion: 4,
	}
	router.rules = raceTestRules(t, []option.DNSRule{ipRule, ipv4Rule})

	outer := &adapter.InboundContext{
		DestinationAddresses:          []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		DialDestinationAddresses:      []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		DestinationAddressesRouteOnly: true,
		IPVersion:                     4,
	}
	addresses, err := router.Lookup(adapter.WithContext(context.Background(), outer), "query.example", adapter.DNSQueryOptions{
		Strategy: C.DomainStrategyIPv6Only,
	})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{fallback.address}, addresses)
	require.Zero(t, wrong.queryCount.Load())
	require.Positive(t, fallback.queryCount.Load())
	require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, outer.DestinationAddresses)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, outer.DialDestinationAddresses)
	require.True(t, outer.DestinationAddressesRouteOnly)
	require.Equal(t, uint8(4), outer.IPVersion)
}
