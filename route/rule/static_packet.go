//go:build with_ebpf && (linux || android)

package rule

import (
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

// StaticPacketMatch describes a single group of alternatives after restricting
// a rule to one inbound. Independent groups are conjunctions, and must never be
// flattened into independent pass decisions.
type StaticPacketMatch struct {
	TCP, UDP    bool
	Ports       [][2]uint16
	Destination []netip.Prefix
	Private     bool
	Source      []netip.Prefix
	SourceMAC   []string
	RuleSets    []adapter.RuleSet
}

// StaticPacketConditions inspects the actual compiled rule. A false result
// means the rule may match and requires normal routing. A known result with
// neither network selected cannot affect TCP or UDP on this inbound.
func StaticPacketConditions(raw adapter.Rule, inbound string) (StaticPacketMatch, bool) {
	r, ok := raw.(*DefaultRule)
	if !ok || r.invert {
		return StaticPacketMatch{}, false
	}
	m := StaticPacketMatch{TCP: true, UDP: true}
	for _, item := range r.items {
		switch it := item.(type) {
		case *InboundItem:
			if !it.inboundMap[inbound] {
				return StaticPacketMatch{}, true
			}
		case *NetworkItem:
			m.TCP, m.UDP = it.networkMap[N.NetworkTCP], it.networkMap[N.NetworkUDP]
		}
	}
	if !m.TCP && !m.UDP {
		return m, true
	}
	for _, item := range r.allItems {
		switch it := item.(type) {
		case *InboundItem, *NetworkItem:
		case *PortItem:
			if it.isSource {
				return m, false
			}
			for _, port := range it.ports {
				m.Ports = append(m.Ports, [2]uint16{port, port})
			}
		case *PortRangeItem:
			if it.isSource {
				return m, false
			}
			for _, interval := range it.portRangeList {
				m.Ports = append(m.Ports, [2]uint16{interval.start, interval.end})
			}
		case *IPCIDRItem:
			if it.isSource {
				m.Source = it.ipSet.Prefixes()
			} else {
				m.Destination = it.ipSet.Prefixes()
			}
		case *IPIsPrivateItem:
			if it.isSource {
				return m, false
			}
			m.Private = true
		case *SourceMACAddressItem:
			m.SourceMAC = it.addresses
		case *RuleSetItem:
			if it.ipCidrMatchSource || len(it.setList) == 0 {
				return m, false
			}
			m.RuleSets = it.setList
		default:
			return m, false
		}
	}
	groups := 0
	for _, present := range []bool{len(m.Ports) > 0, len(m.Source) > 0, len(m.SourceMAC) > 0, len(m.Destination) > 0 || m.Private, len(m.RuleSets) > 0} {
		if present {
			groups++
		}
	}
	return m, groups == 1
}

// StaticDestinationPrefixes validates and extracts the same immutable snapshot.
// ExtractIPSet alone loses inversion, logical operators and other conditions.
func StaticDestinationPrefixes(set adapter.RuleSet) ([]netip.Prefix, bool) {
	provider, ok := set.(ruleSetContentProvider)
	if !ok {
		return nil, false
	}
	content := provider.loadContent()
	if content == nil || len(content.rules) == 0 {
		return nil, false
	}
	var prefixes []netip.Prefix
	for _, raw := range content.rules {
		r, ok := raw.(*DefaultHeadlessRule)
		if !ok || r.invert || len(r.allItems) != 1 {
			return nil, false
		}
		item, ok := r.allItems[0].(*IPCIDRItem)
		if !ok || item.isSource {
			return nil, false
		}
		prefixes = append(prefixes, item.ipSet.Prefixes()...)
	}
	return prefixes, true
}
