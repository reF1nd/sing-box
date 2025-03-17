package rule

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type preferredDomainStub struct {
	adapter.Outbound
	matched string
}

func (s *preferredDomainStub) PreferredDomain(_ *adapter.InboundContext, domain string) bool {
	return domain == s.matched
}

func (s *preferredDomainStub) PreferredAddress(_ *adapter.InboundContext, _ netip.Addr) bool {
	return false
}

func TestRouteDomainRuleItemsNormalizeTrailingDotAndCase(t *testing.T) {
	domainItem, err := NewDomainItem([]string{"example.com"}, nil)
	require.NoError(t, err)
	adguardItem := NewAdGuardDomainItem([]string{"||example.com^"})
	keywordItem := NewDomainKeywordItem([]string{"example.com"})
	regexItem, err := NewDomainRegexItem([]string{`^example\.com$`})
	require.NoError(t, err)
	preferredItem := &PreferredByItem{
		outbounds: []adapter.OutboundWithPreferredRoutes{
			&preferredDomainStub{matched: "example.com"},
		},
	}

	items := []struct {
		name string
		item RuleItem
	}{
		{"domain", domainItem},
		{"adguard", adguardItem},
		{"keyword", keywordItem},
		{"regex", regexItem},
		{"preferred_by", preferredItem},
	}

	for _, tc := range []struct {
		name     string
		metadata adapter.InboundContext
		want     bool
	}{
		{
			name: "sniff_host_trailing_dot_uppercase",
			metadata: adapter.InboundContext{
				SniffHost:   "Example.COM.",
				Destination: M.ParseSocksaddrHostPort("other.invalid", 443),
				Domain:      "fallback.invalid",
			},
			want: true,
		},
		{
			name: "sniff_host_takes_priority_over_fqdn",
			metadata: adapter.InboundContext{
				SniffHost:   "other.invalid.",
				Destination: M.ParseSocksaddrHostPort("Example.COM.", 443),
			},
			want: false,
		},
		{
			name: "fqdn_trailing_dot_uppercase",
			metadata: adapter.InboundContext{
				Destination: M.ParseSocksaddrHostPort("EXAMPLE.COM.", 443),
				Domain:      "fallback.invalid",
			},
			want: true,
		},
		{
			name: "domain_fallback_trailing_dot_uppercase",
			metadata: adapter.InboundContext{
				Domain: "EXAMPLE.COM.",
			},
			want: true,
		},
		{
			name: "double_trailing_dot_only_strips_one",
			metadata: adapter.InboundContext{
				SniffHost: "example.com..",
			},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, it := range items {
				t.Run(it.name, func(t *testing.T) {
					want := tc.want
					if tc.name == "double_trailing_dot_only_strips_one" && it.name == "keyword" {
						// Substring match still finds "example.com" inside "example.com.".
						want = true
					}
					require.Equal(t, want, it.item.Match(&tc.metadata))
				})
			}
		})
	}
	singleDot := adapter.InboundContext{SniffHost: "Example.COM."}
	require.Equal(t, "example.com", singleDot.DomainForRouteMatch())
	doubleDot := adapter.InboundContext{SniffHost: "Example.COM.."}
	require.Equal(t, "example.com.", doubleDot.DomainForRouteMatch())
	dnsMeta := adapter.InboundContext{Domain: "DNS.Example.COM.", SniffHost: "sniff.invalid", Destination: M.ParseSocksaddrHostPort("fqdn.invalid", 53)}
	require.Equal(t, "dns.example.com", dnsMeta.DomainForMatch())
}
