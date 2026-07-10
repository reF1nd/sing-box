package rule

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/domain"
)

var _ RuleItem = (*AdGuardDomainItem)(nil)

type AdGuardDomainItem struct {
	matcher             *domain.AdGuardMatcher
	domainMatchStrategy C.DomainMatchStrategy
}

func NewAdGuardDomainItem(ruleLines []string, domainMatchStrategy C.DomainMatchStrategy) *AdGuardDomainItem {
	return &AdGuardDomainItem{
		domain.NewAdGuardMatcher(ruleLines),
		domainMatchStrategy,
	}
}

func NewRawAdGuardDomainItem(matcher *domain.AdGuardMatcher, domainMatchStrategy C.DomainMatchStrategy) *AdGuardDomainItem {
	return &AdGuardDomainItem{
		matcher,
		domainMatchStrategy,
	}
}

func (r *AdGuardDomainItem) Match(metadata *adapter.InboundContext) bool {
	domainHost := metadata.DomainForMatchWithStrategy(r.domainMatchStrategy)
	if domainHost == "" {
		return false
	}
	return r.matcher.Match(domainHost)
}

func (r *AdGuardDomainItem) String() string {
	return "!adguard_domain_rules=<binary>"
}
