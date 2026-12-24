//go:build with_ebpf && (linux || android)

package ebpf

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"go4.org/netipx"
)

// compileProcessUIDPolicy converts sing-box's include/exclude/package result
// into final UID actions for sing-ebpf. The library receives no selector
// semantics: unmatched sockets use the returned default action, while each
// decision is the exceptional action to apply to its UID range.
func (i *Inbound) compileProcessUIDPolicy() ([]commonEBPF.UIDDecision, commonEBPF.Decision) {
	if i.localPolicy.IncludeUIDConfigured {
		include := subtractUIDRanges(i.localPolicy.IncludeUID, i.localPolicy.ExcludeUID)
		decisions := make([]commonEBPF.UIDDecision, 0, len(include))
		for _, uid := range include {
			decisions = append(decisions, commonEBPF.UIDDecision{
				Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionIntercept,
			})
		}
		return decisions, commonEBPF.DecisionPass
	}
	decisions := make([]commonEBPF.UIDDecision, 0, len(i.localPolicy.ExcludeUID))
	for _, uid := range i.localPolicy.ExcludeUID {
		decisions = append(decisions, commonEBPF.UIDDecision{
			Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionPass,
		})
	}
	return decisions, commonEBPF.DecisionIntercept
}

func subtractUIDRanges(include, exclude []uidRange) []uidRange {
	if len(include) == 0 {
		return nil
	}
	include = normalizeUIDRanges(include)
	exclude = normalizeUIDRanges(exclude)
	result := make([]uidRange, 0, len(include))
	excludeIndex := 0
	for _, current := range include {
		start, end := uint64(current.Start), uint64(current.End)
		for excludeIndex < len(exclude) && uint64(exclude[excludeIndex].End) < start {
			excludeIndex++
		}
		for index := excludeIndex; index < len(exclude); index++ {
			blocked := exclude[index]
			if uint64(blocked.Start) > end {
				break
			}
			if uint64(blocked.Start) > start {
				result = append(result, uidRange{Start: uint32(start), End: blocked.Start - 1})
			}
			if uint64(blocked.End) >= end {
				start = end + 1
				break
			}
			start = uint64(blocked.End) + 1
		}
		if start <= end {
			result = append(result, uidRange{Start: uint32(start), End: uint32(end)})
		}
	}
	return result
}

func normalizeUIDRanges(ranges []uidRange) []uidRange {
	if len(ranges) == 0 {
		return nil
	}
	normalized := append([]uidRange(nil), ranges...)
	slices.SortFunc(normalized, func(a, b uidRange) int {
		if a.Start != b.Start {
			return cmp.Compare(a.Start, b.Start)
		}
		return cmp.Compare(a.End, b.End)
	})
	merged := normalized[:0]
	for _, current := range normalized {
		if len(merged) == 0 {
			merged = append(merged, current)
			continue
		}
		last := &merged[len(merged)-1]
		if current.Start <= last.End || (last.End != ^uint32(0) && current.Start == last.End+1) {
			if current.End > last.End {
				last.End = current.End
			}
			continue
		}
		merged = append(merged, current)
	}
	return merged
}

// eBPFPrivateDestinationPrefixes mirrors the data-plane safety/private ranges
// as final pass decisions. The eBPF library receives only these decisions; it
// does not interpret them as a private-address policy.
var eBPFPrivateDestinationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

type scopePolicyFingerprint struct {
	destinations  []commonEBPF.CIDRDecision
	force         []netip.Prefix
	ports         []commonEBPF.PortDecision
	includeSource []netip.Prefix
	excludeSource []netip.Prefix
	includeMAC    []commonEBPF.MACAddress
	excludeMAC    []commonEBPF.MACAddress
}

type compiledPolicyCandidate struct {
	preMatch                  packetPolicy
	compiled                  commonEBPF.CompiledPolicy
	localInitialDestinations  []commonEBPF.CIDRDecision
	sharedInitialDestinations []commonEBPF.CIDRDecision
	localDestinations         []commonEBPF.CIDRDecision
	sharedDestinations        []commonEBPF.CIDRDecision
	localFingerprint          scopePolicyFingerprint
	sharedFingerprint         scopePolicyFingerprint
}

func (i *Inbound) supportsSharedSourceMACPolicy() bool {
	return i.sharedRewriteEnabled() || len(i.sharedIncludeMAC)+len(i.sharedExcludeMAC) > 0
}

func (i *Inbound) compileCurrentPreMatch() packetPolicy {
	if i.router == nil {
		preMatch := i.preMatch
		if !i.supportsSharedSourceMACPolicy() {
			preMatch.sourceMAC = nil
		}
		return preMatch
	}
	preMatch := compilePacketPolicy(i.router.Rules(), i.Tag(), i.enableTCP, i.enableUDP)
	// Only use source MAC when the inbound already guarantees Ethernet.
	// Introducing a MAC selector on a raw-IP interface would disable selection.
	if !i.supportsSharedSourceMACPolicy() {
		preMatch.sourceMAC = nil
	}
	return preMatch
}

func (i *Inbound) compileActionPolicy() (commonEBPF.CompiledPolicy, error) {
	candidate, err := i.buildCandidatePolicy(
		i.preMatch,
		nil,
		nil,
		i.localBypassRules.hasRuleSets(),
		i.sharedBypassRules.hasRuleSets(),
	)
	if err != nil {
		return commonEBPF.CompiledPolicy{}, err
	}
	i.localInitialDestinations = candidate.localInitialDestinations
	i.sharedInitialDestinations = candidate.sharedInitialDestinations
	return candidate.compiled, nil
}

func (i *Inbound) buildCandidatePolicy(
	preMatch packetPolicy,
	localDynamic, sharedDynamic []commonEBPF.CIDRDecision,
	localHasRuleSets, sharedHasRuleSets bool,
) (compiledPolicyCandidate, error) {
	if !i.supportsSharedSourceMACPolicy() {
		preMatch.sourceMAC = nil
	}
	policy := commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{
			Default: commonEBPF.DecisionIntercept,
		},
		Shared: commonEBPF.ActionScope{
			Default: commonEBPF.DecisionIntercept,
		},
	}
	if i.localPolicy.IncludeUIDConfigured {
		policy.Local.Default = commonEBPF.DecisionPass
		for _, uid := range i.localPolicy.IncludeUID {
			policy.Local.UID = append(policy.Local.UID, commonEBPF.UIDDecision{
				Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionIntercept,
			})
		}
	}
	for _, uid := range i.localPolicy.ExcludeUID {
		policy.Local.UID = append(policy.Local.UID, commonEBPF.UIDDecision{
			Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionPass,
		})
	}
	localFakeIPv4, localFakeIPv6 := i.fakeIPPrefixesForScopeCandidate(false, preMatch, localHasRuleSets)
	appendDestinationPolicy(&policy.Local, i.localPolicy.BypassPrivateAddress, i.localBypassPort, i.localDNSMode,
		localFakeIPv4, localFakeIPv6, i.localBypassExclude, i.enableTCP, i.enableUDP)

	policy.Shared.Default = sharedSourceDefault(len(i.sharedOptions.IncludeSourceCIDR), len(i.sharedIncludeMAC))
	for _, prefix := range i.sharedOptions.IncludeSourceCIDR {
		policy.Shared.SourceCIDR = append(policy.Shared.SourceCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	for _, prefix := range i.sharedOptions.ExcludeSourceCIDR {
		policy.Shared.SourceCIDR = append(policy.Shared.SourceCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionPass,
		})
	}
	for _, address := range i.sharedIncludeMAC {
		policy.Shared.SourceMAC = append(policy.Shared.SourceMAC, commonEBPF.MACDecision{
			Address: address, Action: commonEBPF.DecisionIntercept,
		})
	}
	for _, address := range i.sharedExcludeMAC {
		policy.Shared.SourceMAC = append(policy.Shared.SourceMAC, commonEBPF.MACDecision{
			Address: address, Action: commonEBPF.DecisionPass,
		})
	}
	sharedFakeIPv4, sharedFakeIPv6 := i.fakeIPPrefixesForScopeCandidate(true, preMatch, sharedHasRuleSets)
	appendDestinationPolicy(&policy.Shared, i.sharedBypassPrivate, i.sharedBypassPort, i.sharedDNSMode,
		sharedFakeIPv4, sharedFakeIPv6, i.sharedBypassExclude, i.enableTCP, i.enableUDP)
	if i.dataPlanes.localEnabled() {
		preMatch.apply(&policy.Local, false, i.localSocketAssignEnabled())
	}
	if i.dataPlanes.sharedEnabled() {
		preMatch.apply(&policy.Shared, true, true)
	}
	localInitial := destinationPassDecisions(policy.Local.DestinationCIDR)
	sharedInitial := destinationPassDecisions(policy.Shared.DestinationCIDR)
	localCombined, err := i.combineDestinationDecisions(localInitial, localDynamic)
	if err != nil {
		return compiledPolicyCandidate{}, err
	}
	sharedCombined, err := i.combineDestinationDecisions(sharedInitial, sharedDynamic)
	if err != nil {
		return compiledPolicyCandidate{}, err
	}
	policy.Local.DestinationCIDR = append(policy.Local.DestinationCIDR, localDynamic...)
	policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, sharedDynamic...)
	compiled, err := commonEBPF.CompileActionPolicy(policy)
	if err != nil {
		return compiledPolicyCandidate{}, err
	}
	return compiledPolicyCandidate{
		preMatch:                  preMatch,
		compiled:                  compiled,
		localInitialDestinations:  localInitial,
		sharedInitialDestinations: sharedInitial,
		localDestinations:         localCombined,
		sharedDestinations:        sharedCombined,
		localFingerprint:          buildScopePolicyFingerprint(policy.Local, localCombined),
		sharedFingerprint:         buildScopePolicyFingerprint(policy.Shared, sharedCombined),
	}, nil
}

func buildScopePolicyFingerprint(scope commonEBPF.ActionScope, canonicalDestinations []commonEBPF.CIDRDecision) scopePolicyFingerprint {
	canonicalPrefixes := func(decisions []commonEBPF.CIDRDecision, action commonEBPF.Decision) []netip.Prefix {
		var builder netipx.IPSetBuilder
		for _, d := range decisions {
			if d.Action == action && d.Prefix.IsValid() {
				builder.AddPrefix(d.Prefix.Masked())
			}
		}
		set, err := builder.IPSet()
		if err != nil {
			return nil
		}
		return set.Prefixes()
	}
	canonicalMACs := func(decisions []commonEBPF.MACDecision, action commonEBPF.Decision) []commonEBPF.MACAddress {
		var result []commonEBPF.MACAddress
		for _, d := range decisions {
			if d.Action == action {
				result = append(result, d.Address)
			}
		}
		slices.SortFunc(result, func(a, b commonEBPF.MACAddress) int {
			return bytes.Compare(a[:], b[:])
		})
		return slices.Compact(result)
	}
	ports := slices.Clone(scope.DestinationPort)
	slices.SortFunc(ports, func(a, b commonEBPF.PortDecision) int {
		if a.Protocol != b.Protocol {
			return cmp.Compare(a.Protocol, b.Protocol)
		}
		if a.Port != b.Port {
			return cmp.Compare(a.Port, b.Port)
		}
		if a.Action != b.Action {
			return cmp.Compare(a.Action, b.Action)
		}
		if a.DropIfSelected != b.DropIfSelected {
			if a.DropIfSelected {
				return 1
			}
			return -1
		}
		if a.AfterSelectors != b.AfterSelectors {
			if a.AfterSelectors {
				return 1
			}
			return -1
		}
		return 0
	})
	ports = slices.Compact(ports)
	return scopePolicyFingerprint{
		destinations:  slices.Clone(canonicalDestinations),
		force:         canonicalPrefixes(scope.DestinationCIDR, commonEBPF.DecisionIntercept),
		ports:         ports,
		includeSource: canonicalPrefixes(scope.SourceCIDR, commonEBPF.DecisionIntercept),
		excludeSource: canonicalPrefixes(scope.SourceCIDR, commonEBPF.DecisionPass),
		includeMAC:    canonicalMACs(scope.SourceMAC, commonEBPF.DecisionIntercept),
		excludeMAC:    canonicalMACs(scope.SourceMAC, commonEBPF.DecisionPass),
	}
}

// fakeIPPrefixesForScope keeps FakeIP force-intercept entries only when a
// lower-priority pass policy could otherwise let them through. A default
// intercept decision already handles FakeIP without touching an LPM trie.
// Configured eBPF bypass rule-sets are included even while empty because they
// may publish pass CIDRs after a runtime refresh.
func (i *Inbound) fakeIPPrefixesForScope(shared bool) (netip.Prefix, netip.Prefix) {
	hasRuleSets := i.localBypassRules.hasRuleSets()
	if shared {
		hasRuleSets = i.sharedBypassRules.hasRuleSets()
	}
	return i.fakeIPPrefixesForScopeCandidate(shared, i.preMatch, hasRuleSets)
}

func (i *Inbound) fakeIPPrefixesForScopeCandidate(shared bool, preMatch packetPolicy, hasRuleSets bool) (netip.Prefix, netip.Prefix) {
	if (shared && !i.dataPlanes.sharedEnabled()) || (!shared && !i.dataPlanes.localEnabled()) ||
		(!i.fakeIPIPv4Prefix.IsValid() && !i.fakeIPIPv6Prefix.IsValid()) ||
		!i.fakeIPForceInterceptRequiredFor(shared, preMatch, hasRuleSets) {
		return netip.Prefix{}, netip.Prefix{}
	}
	return i.fakeIPIPv4Prefix, i.fakeIPIPv6Prefix
}

func (i *Inbound) fakeIPForceInterceptRequired(shared bool) bool {
	hasRuleSets := i.localBypassRules.hasRuleSets()
	if shared {
		hasRuleSets = i.sharedBypassRules.hasRuleSets()
	}
	return i.fakeIPForceInterceptRequiredFor(shared, i.preMatch, hasRuleSets)
}

func (i *Inbound) fakeIPForceInterceptRequiredFor(shared bool, preMatch packetPolicy, hasRuleSets bool) bool {
	if !i.fakeIPIPv4Prefix.IsValid() && !i.fakeIPIPv6Prefix.IsValid() {
		return false
	}
	if i.fakeIPICMPReply || len(preMatch.destinations) > 0 || len(preMatch.ports) > 0 || shared && (len(preMatch.sources) > 0 || len(preMatch.sourceMAC) > 0) {
		return true
	}
	if shared {
		return i.sharedBypassPrivate ||
			len(i.sharedOptions.IncludeSourceCIDR) > 0 ||
			len(i.sharedOptions.ExcludeSourceCIDR) > 0 ||
			len(i.sharedIncludeMAC) > 0 ||
			len(i.sharedExcludeMAC) > 0 ||
			len(i.sharedBypassPort) > 0 ||
			i.sharedDNSMode == dnsModeOff ||
			hasRuleSets
	}
	return i.localPolicy.BypassPrivateAddress ||
		i.localPolicy.IncludeUIDConfigured ||
		len(i.localPolicy.ExcludeUID) > 0 ||
		len(i.localBypassPort) > 0 ||
		i.localDNSMode == dnsModeOff ||
		hasRuleSets
}

func sharedSourceDefault(includeCIDRs, includeMACs int) commonEBPF.Decision {
	if includeCIDRs > 0 || includeMACs > 0 {
		return commonEBPF.DecisionPass
	}
	return commonEBPF.DecisionIntercept
}

func destinationPassDecisions(decisions []commonEBPF.CIDRDecision) []commonEBPF.CIDRDecision {
	result := make([]commonEBPF.CIDRDecision, 0, len(decisions))
	for _, decision := range decisions {
		if decision.Action == commonEBPF.DecisionPass {
			result = append(result, decision)
		}
	}
	return result
}

// appendDestinationPolicy is deliberately shared by local and shared data
// planes. Their steering selectors differ, but private-address, FakeIP,
// bypass_exclude, and destination-port semantics must remain identical when
// the corresponding options are the same.
func appendDestinationPolicy(
	scope *commonEBPF.ActionScope,
	bypassPrivate bool,
	bypassPorts []portRange,
	dnsMode string,
	fakeIPv4, fakeIPv6 netip.Prefix,
	bypassExclude []netip.Prefix,
	enableTCP, enableUDP bool,
) {
	if bypassPrivate {
		for _, prefix := range eBPFPrivateDestinationPrefixes {
			scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{
				Prefix: prefix, Action: commonEBPF.DecisionPass,
			})
		}
	}
	for _, prefix := range bypassExclude {
		scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	if fakeIPv4.IsValid() {
		scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: fakeIPv4, Action: commonEBPF.DecisionIntercept,
		})
	}
	if fakeIPv6.IsValid() {
		scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: fakeIPv6, Action: commonEBPF.DecisionIntercept,
		})
	}
	appendPortDecisions(scope, bypassPorts, dnsMode, enableTCP, enableUDP)
}

func appendPortDecisions(scope *commonEBPF.ActionScope, bypass []portRange, dnsMode string, enableTCP, enableUDP bool) {
	for _, portRange := range bypass {
		for port := portRange.Start; port <= portRange.End; port++ {
			if port == 53 && dnsMode != dnsModeOff {
				continue
			}
			if enableTCP {
				scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{
					Protocol: commonEBPF.ProtocolTCP, Port: port, Action: commonEBPF.DecisionPass,
				})
			}
			if enableUDP {
				scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{
					Protocol: commonEBPF.ProtocolUDP, Port: port, Action: commonEBPF.DecisionPass,
				})
			}
			if port == portRange.End {
				break
			}
		}
	}
	if dnsMode == dnsModeHijack || dnsMode == dnsModeRespectPolicy {
		if enableTCP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: 53, Action: commonEBPF.DecisionIntercept, AfterSelectors: dnsMode == dnsModeRespectPolicy})
		}
		if enableUDP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: 53, Action: commonEBPF.DecisionIntercept, AfterSelectors: dnsMode == dnsModeRespectPolicy})
		}
	} else if dnsMode == dnsModeOff {
		if enableTCP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: 53, Action: commonEBPF.DecisionPass})
		}
		if enableUDP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: 53, Action: commonEBPF.DecisionPass})
		}
	}
}
