//go:build with_netbird

package netbird

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type gsoTestNetworkManager struct {
	adapter.NetworkManager
}

func (gsoTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func TestNetBirdGSOConfiguration(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		config string
		system bool
		gso    bool
	}{
		{"internal_default", `{}`, false, false},
		{"system_default", `{"system":true}`, true, true},
		{"system_disabled", `{"system":true,"gso":false}`, true, false},
		{"system_enabled", `{"system":true,"gso":true}`, true, true},
		{"internal_explicit", `{"system":false,"gso":true}`, false, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
			var options option.NetBirdEndpointOptions
			require.NoError(t, json.UnmarshalContext(ctx, []byte(testCase.config), &options))
			encoded, err := json.Marshal(options)
			require.NoError(t, err)
			var input, output map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(testCase.config), &input))
			require.NoError(t, json.Unmarshal(encoded, &output))
			require.Equal(t, input["gso"], output["gso"], "preserve omitted and explicit false values")
			deviceOptions := newDeviceOptions(ctx, log.NewNOPFactory().Logger(), nil, nil, gsoTestNetworkManager{}, options, 1280)
			require.Equal(t, testCase.system, deviceOptions.System, "GSO must not enable a system interface")
			require.Equal(t, testCase.gso, deviceOptions.GSO)
		})
	}
}

type fakePreferredDomainSnapshot struct {
	preferred string
	routed    string
}

func (f fakePreferredDomainSnapshot) PreferredDomain(name string, _ bool) bool {
	return name == f.preferred
}

func (f fakePreferredDomainSnapshot) RoutesDomain(name string) bool {
	return adapter.NormalizeDomainForMatch(name) == f.routed
}

func TestNetBirdPreferredDomainStrategyAndNilGuard(t *testing.T) {
	// Real netbird client must not panic when metadata is nil.
	ep := &Endpoint{client: netbird.NewClient(netbird.Options{Hostname: "test", AppName: "sing-box", AppVersion: "test"})}
	require.False(t, ep.PreferredDomain(nil, "example.com"))
	require.False(t, ep.PreferredDomainWithStrategy(nil, "example.com", C.DomainMatchStrategySniffHostOnly))

	snap := fakePreferredDomainSnapshot{
		preferred: "peer.netbird.cloud",
		routed:    "corp.example.com",
	}
	meta := &adapter.InboundContext{
		SniffHost:   "Other.Example.COM.",
		Destination: M.ParseSocksaddrHostPort("Corp.Example.COM.", 443),
	}
	// Default strategy preserves upstream dynamic domain routing on unresolved Destination.Fqdn.
	require.True(t, matchNetBirdPreferredDomain(snap, meta, "other.example.com", C.DomainMatchStrategyAsIS))
	// Strict sniff_host_only must NOT allow raw Destination.Fqdn to bypass mismatched SniffHost.
	require.False(t, matchNetBirdPreferredDomain(snap, meta, "other.example.com", C.DomainMatchStrategySniffHostOnly))
	// Strict sniff_host_only still matches when SniffHost equals the unresolved dynamic-route domain.
	sameMeta := &adapter.InboundContext{
		SniffHost:   "CORP.Example.COM.",
		Destination: M.ParseSocksaddrHostPort("corp.example.com.", 443),
	}
	require.True(t, matchNetBirdPreferredDomain(snap, sameMeta, "corp.example.com", C.DomainMatchStrategySniffHostOnly))
	// Direct DNS preferred match always works under any strategy, even with nil metadata.
	require.True(t, matchNetBirdPreferredDomain(snap, nil, "peer.netbird.cloud", C.DomainMatchStrategySniffHostOnly))
}

type recordingNetBirdDNSRouter struct {
	adapter.DNSRouter
	lastLookupOpts   adapter.DNSQueryOptions
	lastExchangeOpts adapter.DNSQueryOptions
}

func (r *recordingNetBirdDNSRouter) Lookup(_ context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.lastLookupOpts = options
	return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
}

func (r *recordingNetBirdDNSRouter) Exchange(_ context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
	r.lastExchangeOpts = options
	return new(mDNS.Msg).SetReply(message), nil
}

func TestNetBirdInnerDomainResolver(t *testing.T) {
	var options option.NetBirdEndpointOptions
	require.NoError(t, json.Unmarshal([]byte(`{"domain_resolver":"underlay-dns","inner_domain_resolver":{"server":"inner-dns","strategy":"ipv4_only"}}`), &options))
	var wrapper option.InnerDomainResolverOptionsWrapper = &options
	require.NotNil(t, wrapper.TakeInnerDomainResolverOptions())
	require.Equal(t, "inner-dns", wrapper.TakeInnerDomainResolverOptions().Server)

	dnsRouter := &recordingNetBirdDNSRouter{}
	expectedOpts := adapter.DNSQueryOptions{
		Strategy:     C.DomainStrategyIPv4Only,
		DisableCache: true,
		RewriteTTL:   new(uint32(42)),
	}
	ep := &Endpoint{
		dnsRouter:            dnsRouter,
		domainResolver:       options.DomainResolver,
		innerDomainResolver:  options.InnerDomainResolver,
		innerDNSQueryOptions: expectedOpts,
	}

	_, dnsRefs := ep.References()
	require.Contains(t, dnsRefs, "underlay-dns")
	require.Contains(t, dnsRefs, "inner-dns")

	// StartOptions.Lookup (e.lookup) must use innerDNSQueryOptions.
	addrs, err := ep.lookup(t.Context(), "service.corp.internal")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.7")}, addrs)
	require.Equal(t, expectedOpts, dnsRouter.lastLookupOpts)

	// exchangePeerDNS must stay independent of innerDNSQueryOptions.
	_, err = ep.exchangePeerDNS(t.Context(), new(mDNS.Msg).SetQuestion("peer.example.", mDNS.TypeA))
	require.NoError(t, err)
	require.Equal(t, adapter.DNSQueryOptions{}, dnsRouter.lastExchangeOpts)
}

func TestNetBirdLookupFlowDomainGuards(t *testing.T) {
	client := netbird.NewClient(netbird.Options{Hostname: "test", AppName: "sing-box", AppVersion: "test"})
	ep := &Endpoint{client: client}
	var _ adapter.FlowOutboundDomainLookup = ep

	// Unstarted endpoint must return ErrNotReady without touching DNS.
	_, err := ep.LookupFlowDomain(t.Context(), "service.corp.internal")
	require.ErrorIs(t, err, netbird.ErrNotReady)

	// Started but suspended endpoint must return ErrSuspended.
	ep.started.Store(true)
	client.SetSuspended(true)
	_, err = ep.LookupFlowDomain(t.Context(), "service.corp.internal")
	require.ErrorIs(t, err, endpoint.ErrSuspended)
}
