package route

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestPreMatchFlowUsesSelectedOutboundDomainResolver(t *testing.T) {
	queryOptions := adapter.DNSQueryOptions{Strategy: C.DomainStrategyPreferIPv4}
	selectedOutbound := &testResolvingFlowOutbound{
		testFlowOutbound: &testFlowOutbound{outboundType: "wireguard", tag: "wg"},
		queryOptions:     queryOptions,
	}
	selector := &testOutboundGroup{now: selectedOutbound.Tag(), selected: selectedOutbound}
	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")}}
	router := &Router{
		logger: log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{
			defaultOutbound: selector,
			outbounds:       map[string]adapter.Outbound{selectedOutbound.Tag(): selectedOutbound},
		},
		dns: dnsRouter,
	}
	metadata := &adapter.InboundContext{
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("192.0.2.1:1234"),
		Destination: M.ParseSocksaddr("example.com:443"),
		FakeIP:      true,
	}

	result := router.preMatchFlow(context.Background(), metadata, M.ParseSocksaddr("198.18.0.1:443"), nil, "")

	require.Equal(t, adapter.PreMatchFlow, result.Action)
	require.Same(t, selectedOutbound, result.Outbound)
	require.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), result.Destination)
	require.Equal(t, "example.com", dnsRouter.domain)
	require.Equal(t, queryOptions, dnsRouter.options)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.1")}, metadata.DestinationAddresses)
}

func TestPreMatchFlowRequiresExplicitResolveForOutboundWithoutDomainResolver(t *testing.T) {
	selectedOutbound := &testFlowOutbound{outboundType: "custom", tag: "custom"}
	dnsRouter := new(testL3DNSRouter)
	router := &Router{
		logger:   log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{defaultOutbound: selectedOutbound},
		dns:      dnsRouter,
	}
	metadata := &adapter.InboundContext{
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("192.0.2.1:1234"),
		Destination: M.ParseSocksaddr("example.com:443"),
		FakeIP:      true,
	}

	result := router.preMatchFlow(context.Background(), metadata, M.ParseSocksaddr("198.18.0.1:443"), nil, "")

	require.Equal(t, adapter.PreMatchReject, result.Action)
	require.Zero(t, dnsRouter.lookupCount)
}

func TestPreMatchFlowKeepsExplicitResolveForResolvingOutbound(t *testing.T) {
	selectedOutbound := &testResolvingFlowOutbound{
		testFlowOutbound: &testFlowOutbound{outboundType: "wireguard", tag: "wg"},
		queryOptions:     adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only},
	}
	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("2001:db8::1")}}
	router := &Router{
		logger:   log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{defaultOutbound: selectedOutbound},
		dns:      dnsRouter,
	}
	metadata := &adapter.InboundContext{
		Network:              N.NetworkTCP,
		Source:               M.ParseSocksaddr("192.0.2.1:1234"),
		Destination:          M.ParseSocksaddr("example.com:443"),
		DestinationAddresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")},
		FakeIP:               true,
	}

	result := router.preMatchFlow(context.Background(), metadata, M.ParseSocksaddr("198.18.0.1:443"), nil, "")

	require.Equal(t, adapter.PreMatchFlow, result.Action)
	require.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), result.Destination)
	require.Zero(t, dnsRouter.lookupCount)
}

func TestPreMatchFlowResolvesUDPFakeIPWithSelectedOutbound(t *testing.T) {
	selectedOutbound := &testResolvingFlowOutbound{
		testFlowOutbound: &testFlowOutbound{outboundType: "wireguard", tag: "wg"},
		queryOptions:     adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only},
	}
	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")}}
	router := &Router{
		logger:   log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{defaultOutbound: selectedOutbound},
		dns:      dnsRouter,
	}
	metadata := &adapter.InboundContext{
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddr("192.0.2.1:1234"),
		Destination: M.ParseSocksaddr("example.com:443"),
		FakeIP:      true,
	}

	result := router.preMatchFlow(context.Background(), metadata, M.ParseSocksaddr("198.18.0.1:443"), nil, "")

	require.Equal(t, adapter.PreMatchFlow, result.Action)
	require.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), result.Destination)
	require.Equal(t, selectedOutbound.queryOptions, dnsRouter.options)
	require.Equal(t, 1, dnsRouter.lookupCount)
}

func TestPreMatchFlowResolvesSniffOverrideDestination(t *testing.T) {
	selectedOutbound := &testResolvingFlowOutbound{
		testFlowOutbound: &testFlowOutbound{outboundType: "wireguard", tag: "wg"},
		queryOptions:     adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only},
	}
	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")}}
	router := &Router{
		ctx:          context.Background(),
		logger:       log.NewNOPFactory().NewLogger("router"),
		outbound:     &testL3OutboundManager{defaultOutbound: selectedOutbound},
		dns:          dnsRouter,
		dnsTransport: new(testL3DNSTransportManager),
		rules: []adapter.Rule{
			&testL3Rule{action: new(R.RuleActionSniffOverrideDestination)},
		},
	}
	originalDestination := M.ParseSocksaddr("192.0.2.2:443")
	metadata := adapter.InboundContext{
		Network:     N.NetworkUDP,
		Source:      M.ParseSocksaddr("192.0.2.1:1234"),
		Destination: originalDestination,
		SniffHost:   "example.com",
	}

	result := router.PreMatch(metadata, nil)

	require.Equal(t, adapter.PreMatchFlow, result.Action)
	require.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), result.Destination)
	require.Equal(t, 1, dnsRouter.lookupCount)
}

func TestPreMatchResolvedFlowKeepsNestedGroupInterruptAndQUICCache(t *testing.T) {
	for _, interruptOuter := range []bool{true, false} {
		name := "inner group"
		if interruptOuter {
			name = "outer group"
		}
		t.Run(name, func(t *testing.T) {
			leaf := &testResolvingFlowOutbound{
				testFlowOutbound: &testFlowOutbound{outboundType: "masque", tag: "vpn"},
				queryOptions:     adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only},
			}
			inner := &testOutboundGroup{selected: leaf, interrupts: &quicCloseGroup{group: interrupt.NewGroup()}}
			outer := &testOutboundGroup{selected: inner, interrupts: &quicCloseGroup{group: interrupt.NewGroup()}}
			router, metadata := newPreMatchQUICRouter(t, 30*time.Millisecond)
			originalDestination := metadata.Destination
			router.outbound = &testL3OutboundManager{defaultOutbound: outer}
			dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1")}}
			router.dns = dnsRouter
			metadata.Protocol = C.ProtocolQUIC
			metadata.SniffHost = "example.com"
			metadata.SniffDestination = originalDestination
			metadata.Destination = M.ParseSocksaddr("example.com:443")
			metadata.DestOverride = true
			// A route-only resolve result must not replace the selected endpoint's resolver.
			applyResolvedAddresses(&metadata, []netip.Addr{netip.MustParseAddr("192.0.2.99")}, true)

			result := router.preMatchFlow(context.Background(), &metadata, originalDestination, nil, "")
			require.Equal(t, adapter.PreMatchFlow, result.Action)
			require.Same(t, leaf, result.Outbound)
			require.Equal(t, netip.MustParseAddrPort("203.0.113.1:443"), result.Destination)
			require.Equal(t, leaf.queryOptions, dnsRouter.options)
			require.Equal(t, []adapter.Outbound{outer, inner, leaf}, metadata.OutboundChain)
			tracker := result.NewTracker()
			handle := &preMatchQUICHandle{tracker: tracker}
			tracker.AttachFlow(handle)
			if interruptOuter {
				outer.interrupts.group.Interrupt(true)
			} else {
				inner.interrupts.group.Interrupt(true)
			}
			require.Equal(t, 1, handle.closes)
			require.Equal(t, 1, outer.interrupts.removals)
			require.Equal(t, 1, inner.interrupts.removals)
			host, loaded := router.lookupQUICSniff(metadata.Inbound, metadata.User, metadata.Source, originalDestination)
			require.True(t, loaded)
			require.Equal(t, "example.com", host)
			_, wrongKey := router.lookupQUICSniff(metadata.Inbound, metadata.User, metadata.Source, M.SocksaddrFrom(result.Destination.Addr(), result.Destination.Port()))
			require.False(t, wrongKey)
			outer.interrupts.group.Interrupt(true)
			inner.interrupts.group.Interrupt(true)
			require.Equal(t, 1, handle.closes)
			require.Eventually(t, func() bool { return router.quicSniffCache.Len() == 0 }, time.Second, time.Millisecond)
			tracker.CloseFlow(tun.FlowCloseFinished)
			require.Zero(t, router.quicSniffCache.Len())
		})
	}
}

func TestPreMatchRouteOnlyRestoresPriorDialAddressesAndAppliesAddressFilter(t *testing.T) {
	t.Run("prior_normal_resolve_restored_across_route_only", func(t *testing.T) {
		leaf := &testResolvingFlowOutbound{
			testFlowOutbound: &testFlowOutbound{outboundType: "wireguard", tag: "wg"},
			queryOptions:     adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only},
		}
		dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("198.51.100.9")}}
		router := &Router{
			outbound: &testL3OutboundManager{defaultOutbound: leaf},
			dns:      dnsRouter,
			logger:   log.NewNOPFactory().NewLogger("router"),
		}
		packetDest := M.ParseSocksaddr("198.18.0.1:443")
		metadata := adapter.InboundContext{
			Network:           N.NetworkUDP,
			Source:            M.ParseSocksaddr("10.0.0.2:12345"),
			OriginDestination: packetDest,
			Destination:       M.ParseSocksaddr("example.com:443"),
			FakeIP:            true,
		}
		applyResolvedAddresses(&metadata, []netip.Addr{netip.MustParseAddr("203.0.113.5")}, false)
		applyResolvedAddresses(&metadata, []netip.Addr{netip.MustParseAddr("192.0.2.99")}, true)

		result := router.preMatchFlow(context.Background(), &metadata, packetDest, nil, "")
		require.Equal(t, adapter.PreMatchFlow, result.Action)
		require.Equal(t, netip.MustParseAddrPort("203.0.113.5:443"), result.Destination)
		require.Zero(t, dnsRouter.lookupCount)
	})

	t.Run("flow_outbound_address_filter_rejects_disallowed_family", func(t *testing.T) {
		leaf := &testFilteringFlowOutbound{
			testResolvingFlowOutbound: &testResolvingFlowOutbound{
				testFlowOutbound: &testFlowOutbound{outboundType: "direct", tag: "direct"},
			},
			filter: func(_ M.Socksaddr, addrs []netip.Addr) ([]netip.Addr, error) {
				var v6 []netip.Addr
				for _, addr := range addrs {
					if addr.Is6() {
						v6 = append(v6, addr)
					}
				}
				return v6, nil
			},
		}
		dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8::1")}}
		router := &Router{
			outbound: &testL3OutboundManager{defaultOutbound: leaf},
			dns:      dnsRouter,
			logger:   log.NewNOPFactory().NewLogger("router"),
		}
		packetDest := M.ParseSocksaddr("198.18.0.1:0")
		metadata := adapter.InboundContext{
			Network:           N.NetworkICMP,
			Source:            M.ParseSocksaddr("10.0.0.2:0"),
			OriginDestination: packetDest,
			Destination:       M.ParseSocksaddr("example.com:0"),
			FakeIP:            true,
		}
		applyResolvedAddresses(&metadata, []netip.Addr{netip.MustParseAddr("192.0.2.99")}, true)

		result := router.preMatchFlow(context.Background(), &metadata, packetDest, nil, "")
		require.Equal(t, adapter.PreMatchReject, result.Action)
		require.Equal(t, 1, dnsRouter.lookupCount)
	})
}

type testFilteringFlowOutbound struct {
	*testResolvingFlowOutbound
	filter func(M.Socksaddr, []netip.Addr) ([]netip.Addr, error)
}

func (o *testFilteringFlowOutbound) FilterFlowDestinationAddresses(destination M.Socksaddr, addresses []netip.Addr) ([]netip.Addr, error) {
	return o.filter(destination, addresses)
}

type testL3DNSRouter struct {
	adapter.DNSRouter
	addresses   []netip.Addr
	domain      string
	options     adapter.DNSQueryOptions
	lookupCount int
}

type testL3DNSTransportManager struct {
	adapter.DNSTransportManager
}

func (m *testL3DNSTransportManager) FakeIP() adapter.FakeIPTransport {
	return nil
}

type testL3Rule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r *testL3Rule) Match(*adapter.InboundContext) bool {
	return true
}

func (r *testL3Rule) Disabled() bool {
	return false
}

func (r *testL3Rule) String() string {
	return ""
}

func (r *testL3Rule) Action() adapter.RuleAction {
	return r.action
}

func (r *testL3DNSRouter) Lookup(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.lookupCount++
	r.domain = domain
	r.options = options
	return r.addresses, nil
}

func (r *testL3DNSRouter) LookupReverseMapping(netip.Addr) (string, bool) {
	return "", false
}

type testL3OutboundManager struct {
	adapter.OutboundManager
	defaultOutbound adapter.Outbound
	outbounds       map[string]adapter.Outbound
}

func (m *testL3OutboundManager) Default() adapter.Outbound {
	return m.defaultOutbound
}

func (m *testL3OutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

type testOutboundGroup struct {
	adapter.Outbound
	now        string
	selected   adapter.Outbound
	interrupts *quicCloseGroup
}

func (g *testOutboundGroup) Now() string {
	return g.now
}

func (g *testOutboundGroup) Selected(string) adapter.Outbound {
	return g.selected
}

func (g *testOutboundGroup) AttachConnection(closer io.Closer) func() {
	if g.interrupts != nil {
		return g.interrupts.AttachConnection(closer)
	}
	return func() {}
}

func (g *testOutboundGroup) All() []string {
	return []string{g.now}
}

func (g *testOutboundGroup) SelectPreMatchOutbound(_ *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
	return selectOutbound(g.selected)
}

type testFlowOutbound struct {
	outboundType string
	tag          string
}

func (o *testFlowOutbound) Type() string {
	return o.outboundType
}

func (o *testFlowOutbound) Tag() string {
	return o.tag
}

func (o *testFlowOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}
}

func (o *testFlowOutbound) Dependencies() []string {
	return nil
}

func (o *testFlowOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	panic("not implemented")
}

func (o *testFlowOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("not implemented")
}

func (o *testFlowOutbound) PreMatchFlow(string, netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (o *testFlowOutbound) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.Addr{}, netip.Addr{}
}

func (o *testFlowOutbound) PortMTU() uint32 {
	return 0
}

func (o *testFlowOutbound) AttachReturn(tun.Return) error {
	return nil
}

func (o *testFlowOutbound) DetachReturn(tun.Return) error {
	return nil
}

func (o *testFlowOutbound) WritePackets([][]byte) error {
	return nil
}

type testResolvingFlowOutbound struct {
	*testFlowOutbound
	queryOptions adapter.DNSQueryOptions
}

func (o *testResolvingFlowOutbound) FlowDomainResolveOptions() adapter.DNSQueryOptions {
	return o.queryOptions
}

type testNativeLookupFlowOutbound struct {
	*testFlowOutbound
	lookup func(ctx context.Context, domain string) ([]netip.Addr, error)
}

func (o *testNativeLookupFlowOutbound) LookupFlowDomain(ctx context.Context, domain string) ([]netip.Addr, error) {
	return o.lookup(ctx, domain)
}

func TestPreMatchFlowUsesNativeFlowOutboundDomainLookup(t *testing.T) {
	var calledDomain string
	selectedOutbound := &testNativeLookupFlowOutbound{
		testFlowOutbound: &testFlowOutbound{outboundType: C.TypeNetBird, tag: "nb"},
		lookup: func(_ context.Context, domain string) ([]netip.Addr, error) {
			calledDomain = domain
			return []netip.Addr{netip.MustParseAddr("100.64.0.9")}, nil
		},
	}
	dnsRouter := &testL3DNSRouter{addresses: []netip.Addr{netip.MustParseAddr("203.0.113.99")}}
	router := &Router{
		logger: log.NewNOPFactory().NewLogger("router"),
		outbound: &testL3OutboundManager{
			defaultOutbound: selectedOutbound,
			outbounds:       map[string]adapter.Outbound{selectedOutbound.Tag(): selectedOutbound},
		},
		dns: dnsRouter,
	}
	metadata := &adapter.InboundContext{
		Network:                  N.NetworkTCP,
		Source:                   M.ParseSocksaddr("192.0.2.1:1234"),
		Destination:              M.ParseSocksaddr("dynamic.corp.internal:443"),
		DestinationAddresses:          []netip.Addr{netip.MustParseAddr("198.51.100.1")},
		DestinationAddressesRouteOnly: true,
		FakeIP:                   true,
	}
	result := router.preMatchFlow(t.Context(), metadata, M.ParseSocksaddr("198.18.0.1:443"), nil, "")
	require.Equal(t, adapter.PreMatchFlow, result.Action)
	require.Equal(t, netip.MustParseAddrPort("100.64.0.9:443"), result.Destination)
	require.Equal(t, "dynamic.corp.internal", calledDomain)
	require.Zero(t, dnsRouter.lookupCount, "native FlowOutboundDomainLookup must not bypass via r.dns.Lookup")

	// Lookup error must reject the flow.
	selectedOutbound.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("netbird not ready")
	}
	errMeta := &adapter.InboundContext{
		Network:     N.NetworkTCP,
		Source:      M.ParseSocksaddr("192.0.2.1:1234"),
		Destination: M.ParseSocksaddr("dynamic.corp.internal:443"),
		FakeIP:      true,
	}
	errResult := router.preMatchFlow(t.Context(), errMeta, M.ParseSocksaddr("198.18.0.1:443"), nil, "")
	require.Equal(t, adapter.PreMatchReject, errResult.Action)
}
