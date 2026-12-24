//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"slices"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	N "github.com/sagernet/sing/common/network"
)

type packetPolicy struct {
	ports        []commonEBPF.PortDecision
	portEnds     []int
	destinations []netip.Prefix
	sources      []netip.Prefix
	sourceMAC    []commonEBPF.MACAddress
	sets         []adapter.RuleSet
}

// Compile only an ordered prefix. An unresolved predicate (including sniff),
// a destination override or any other action can change every later verdict.
func compilePacketPolicy(rules []adapter.Rule, tag string, tcp, udp bool) packetPolicy {
	var p packetPolicy
	var hasDrop bool
	for _, rule := range rules {
		if rule.Disabled() {
			continue
		}
		match, ok := R.StaticPacketConditions(rule, tag)
		if !ok {
			break
		}
		if !(tcp && match.TCP || udp && match.UDP) {
			continue
		}
		drop := false
		switch action := rule.Action().(type) {
		case *R.RuleActionBypass:
			if action.Outbound != "" || action.OverrideAddress.IsValid() || action.OverridePort != 0 {
				return p
			}
		case *R.RuleActionReject:
			// Default reject is stateful and can send a reset. Only an explicit
			// silent drop has the same effect as TC_ACT_SHOT. Source conditions
			// and mutable sets may not be representable on every active path.
			if action.Method != C.RuleActionRejectMethodDrop || len(match.Ports) == 0 ||
				len(p.sets)+len(p.sources)+len(p.sourceMAC) != 0 {
				return p
			}
			drop = true
			hasDrop = true
		default:
			return p
		}
		if len(match.Ports) > 0 {
			if !p.addPorts(match, tcp, udp, drop) {
				break
			}
			continue
		}
		// Destination pass prefixes precede selected port drops in the
		// kernel. A later prefix must never override an earlier drop.
		if hasDrop {
			break
		}
		// The prefix maps have no protocol dimension.
		if tcp && !match.TCP || udp && !match.UDP {
			break
		}
		p.destinations = append(p.destinations, match.Destination...)
		if match.Private {
			// The inbound's private list is broader than ip_is_private
			// (notably 100.64.0.0/10 and 0.0.0.0/8).
			for _, prefix := range eBPFPrivateDestinationPrefixes {
				if !N.IsPublicAddr(prefix.Addr()) && prefix.Addr() != netip.IPv4Unspecified() {
					p.destinations = append(p.destinations, prefix)
				}
			}
		}
		p.sources = append(p.sources, match.Source...)
		if len(match.SourceMAC) > 0 {
			addresses, err := parseSharedMACAddresses("source_mac_address", match.SourceMAC)
			if err != nil {
				break
			}
			p.sourceMAC = append(p.sourceMAC, addresses...)
		}
		p.sets = append(p.sets, match.RuleSets...)
	}
	return p
}

func (p *packetPolicy) addPorts(match R.StaticPacketMatch, tcp, udp, drop bool) bool {
	start := len(p.ports)
	action := commonEBPF.DecisionPass
	if drop {
		action = commonEBPF.DecisionIntercept
	}
	for _, interval := range match.Ports {
		for n := max(1, int(interval[0])); n <= int(interval[1]); n++ {
			// Inbound DNS policy owns port 53 on both transports.
			if n == 53 {
				continue
			}
			if tcp && match.TCP {
				p.ports = append(p.ports, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: uint16(n), Action: action, DropIfSelected: drop})
			}
			if udp && match.UDP {
				p.ports = append(p.ports, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: uint16(n), Action: action, DropIfSelected: drop})
			}
			if len(p.ports) > commonEBPF.TCPolicyPortCapacity {
				p.ports = p.ports[:start]
				return false
			}
		}
	}
	if len(p.ports) != start {
		p.portEnds = append(p.portEnds, len(p.ports))
	}
	return true
}

func (p packetPolicy) apply(scope *commonEBPF.ActionScope, shared, tc bool) {
	for _, prefix := range p.destinations {
		scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
	}
	if shared {
		for _, mac := range p.sourceMAC {
			scope.SourceMAC = append(scope.SourceMAC, commonEBPF.MACDecision{Address: mac, Action: commonEBPF.DecisionPass})
		}
		for _, prefix := range p.sources {
			scope.SourceCIDR = append(scope.SourceCIDR, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
		}
	}
	if len(p.ports) == 0 {
		return
	}
	type key struct {
		protocol uint8
		port     uint16
	}
	seen := make(map[key]bool, len(scope.DestinationPort)+len(p.ports))
	for _, entry := range scope.DestinationPort {
		seen[key{entry.Protocol, entry.Port}] = true
	}
	start := 0
	for _, end := range p.portEnds {
		before := len(scope.DestinationPort)
		for _, entry := range p.ports[start:end] {
			k := key{entry.Protocol, entry.Port}
			if seen[k] {
				continue
			}
			// A skipped drop on cgroup must still shadow later bypasses.
			seen[k] = true
			if !tc && entry.DropIfSelected {
				continue
			}
			// Inbound selectors consume capacity too. Keep earlier rules
			// intact and never split a range or a TCP/UDP pair.
			if len(scope.DestinationPort) >= commonEBPF.TCPolicyPortCapacity {
				scope.DestinationPort = scope.DestinationPort[:before]
				return
			}
			scope.DestinationPort = append(scope.DestinationPort, entry)
		}
		start = end
	}
}

func (s *bypassRuleSetState) addRouteSets(sets []adapter.RuleSet) {
	for _, set := range sets {
		if slices.ContainsFunc(s.ruleSets, func(existing adapter.RuleSet) bool { return existing.Name() == set.Name() }) {
			continue
		}
		s.ruleSets = append(s.ruleSets, set)
		s.routeSets = append(s.routeSets, set.Name())
	}
}
