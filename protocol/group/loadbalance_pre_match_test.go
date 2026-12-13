package group

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	U "github.com/sagernet/sing-box/common/urltest"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestLoadBalanceSelectPreMatchOutboundWithMetadata(t *testing.T) {
	selectedOutbound := new(preMatchTestOutbound)
	metadata := &adapter.InboundContext{Network: N.NetworkUDP}
	var receivedMetadata *adapter.InboundContext
	var receivedTouch bool
	loadBalance := &LoadBalance{
		group: &LoadBalanceGroup{
			strategyFn: func(metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound {
				receivedMetadata = metadata
				receivedTouch = touch
				if matcher != nil && !matcher(selectedOutbound) {
					return nil
				}
				return selectedOutbound
			},
		},
	}

	outbound, action := loadBalance.SelectPreMatchOutbound(metadata, selectPreMatchFlow)
	require.Same(t, selectedOutbound, outbound)
	require.Equal(t, adapter.PreMatchFlow, action)
	require.Same(t, metadata, receivedMetadata)
	require.True(t, receivedTouch)
}

func TestLoadBalancePreMatchDoesNotConsumeIneligibleRoundRobinSelection(t *testing.T) {
	firstOutbound := &preMatchTestOutbound{tag: "first"}
	secondOutbound := &preMatchTestOutbound{tag: "second"}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(firstOutbound.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(secondOutbound.Tag(), new(adapter.URLTestHistory))
	loadBalanceGroup := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{firstOutbound, secondOutbound},
		history:   history,
	}
	loadBalanceGroup.strategyFn = strategyRoundRobin(loadBalanceGroup, "")
	loadBalance := &LoadBalance{group: loadBalanceGroup}
	metadata := new(adapter.InboundContext)

	selectedOutbound, action := loadBalance.SelectPreMatchOutbound(metadata, func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return nil, adapter.PreMatchContinue
	})
	require.Nil(t, selectedOutbound)
	require.Equal(t, adapter.PreMatchContinue, action)
	require.Same(t, firstOutbound, loadBalanceGroup.Unwrap(metadata, true))
}

func TestLoadBalancePreMatchAdvancesAcceptedRoundRobinSelection(t *testing.T) {
	firstOutbound := &preMatchTestOutbound{tag: "first"}
	secondOutbound := &preMatchTestOutbound{tag: "second"}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(firstOutbound.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(secondOutbound.Tag(), new(adapter.URLTestHistory))
	loadBalanceGroup := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{firstOutbound, secondOutbound},
		history:   history,
	}
	loadBalanceGroup.strategyFn = strategyRoundRobin(loadBalanceGroup, "")
	loadBalance := &LoadBalance{group: loadBalanceGroup}
	metadata := new(adapter.InboundContext)

	selectedOutbound, action := loadBalance.SelectPreMatchOutbound(metadata, selectPreMatchFlow)
	require.Same(t, firstOutbound, selectedOutbound)
	require.Equal(t, adapter.PreMatchFlow, action)
	selectedOutbound, action = loadBalance.SelectPreMatchOutbound(metadata, selectPreMatchFlow)
	require.Same(t, secondOutbound, selectedOutbound)
	require.Equal(t, adapter.PreMatchFlow, action)
}

func TestLoadBalanceStickyPreMatchReusesIneligibleSelectionForL4(t *testing.T) {
	nonL3Outbound := &preMatchTestOutbound{tag: "non-l3"}
	l3Outbound := &preMatchTestOutbound{tag: "l3"}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(nonL3Outbound.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(l3Outbound.Tag(), new(adapter.URLTestHistory))
	loadBalanceGroup := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{nonL3Outbound, l3Outbound},
		history:   history,
		ttl:       time.Minute,
	}
	var selectIndexCount int
	loadBalanceGroup.strategyFn = strategyStickySessionsWithIndex(loadBalanceGroup, func(_ uint64, length int) int {
		index := selectIndexCount % length
		selectIndexCount++
		return index
	})
	loadBalance := &LoadBalance{group: loadBalanceGroup}
	metadata := new(adapter.InboundContext)
	var preMatchCandidate adapter.Outbound

	selectedOutbound, action := loadBalance.SelectPreMatchOutbound(metadata, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		preMatchCandidate = outbound
		if outbound == nonL3Outbound {
			return nil, adapter.PreMatchContinue
		}
		return outbound, adapter.PreMatchFlow
	})
	require.Nil(t, selectedOutbound)
	require.Equal(t, adapter.PreMatchContinue, action)
	require.Same(t, nonL3Outbound, preMatchCandidate)
	require.Same(t, nonL3Outbound, loadBalanceGroup.Unwrap(metadata, true))
	require.Equal(t, 1, selectIndexCount)
}

type icmpPreMatchTestOutbound struct {
	preMatchTestOutbound
}

func (o *icmpPreMatchTestOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}
}

func TestLoadBalancePreMatchLocalDoesNotConsumeRoundRobinOrFallback(t *testing.T) {
	firstOutbound := &icmpPreMatchTestOutbound{preMatchTestOutbound: preMatchTestOutbound{tag: "first"}}
	secondOutbound := &icmpPreMatchTestOutbound{preMatchTestOutbound: preMatchTestOutbound{tag: "second"}}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(firstOutbound.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(secondOutbound.Tag(), new(adapter.URLTestHistory))
	loadBalanceGroup := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{firstOutbound, secondOutbound},
		history:   history,
	}
	loadBalanceGroup.strategyFn = strategyRoundRobin(loadBalanceGroup, "")
	loadBalance := &LoadBalance{group: loadBalanceGroup}

	// Non-ICMP PreMatchLocal must NOT advance round-robin so L4 picks the same member.
	tcpMeta := &adapter.InboundContext{Network: N.NetworkTCP}
	selectedOutbound, action := loadBalance.SelectPreMatchOutbound(tcpMeta, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchLocal
	})
	require.Same(t, firstOutbound, selectedOutbound)
	require.Equal(t, adapter.PreMatchLocal, action)
	require.Same(t, firstOutbound, loadBalanceGroup.Unwrap(tcpMeta, true))

	// PeekPreMatchOutbound must NOT advance round-robin even for PreMatchFlow.
	peeked, action := loadBalance.PeekPreMatchOutbound(tcpMeta, selectPreMatchFlow)
	require.Same(t, secondOutbound, peeked)
	require.Equal(t, adapter.PreMatchFlow, action)
	require.Same(t, secondOutbound, loadBalanceGroup.Unwrap(tcpMeta, true))

	// ICMP PreMatchLocal finishes in L3 without entering L4, so advancing is expected.
	icmpMeta := &adapter.InboundContext{Network: N.NetworkICMP}
	selectedOutbound, action = loadBalance.SelectPreMatchOutbound(icmpMeta, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchLocal
	})
	require.Same(t, firstOutbound, selectedOutbound)
	require.Equal(t, adapter.PreMatchLocal, action)
	require.Same(t, secondOutbound, loadBalanceGroup.Unwrap(tcpMeta, true))

	// Empty history (nextFallback path) must also avoid advancing on non-ICMP PreMatchLocal and Peek.
	fallbackGroup := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{firstOutbound, secondOutbound},
		history:   U.NewHistoryStorage(),
	}
	fallbackGroup.strategyFn = strategyRoundRobin(fallbackGroup, "")
	fallbackLB := &LoadBalance{group: fallbackGroup}

	peekedFallback, action := fallbackLB.PeekPreMatchOutbound(tcpMeta, selectPreMatchFlow)
	require.Same(t, secondOutbound, peekedFallback) // nextIndex starts at fallbackIdx(0)+1 = 1 -> secondOutbound
	require.Equal(t, adapter.PreMatchFlow, action)

	localFallback, action := fallbackLB.SelectPreMatchOutbound(tcpMeta, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchLocal
	})
	require.Same(t, secondOutbound, localFallback)
	require.Equal(t, adapter.PreMatchLocal, action)
	require.Same(t, secondOutbound, fallbackGroup.Unwrap(tcpMeta, true))
}

func TestLoadBalanceStickyPeekDoesNotMutateCache(t *testing.T) {
	first := &preMatchTestOutbound{tag: "first"}
	second := &preMatchTestOutbound{tag: "second"}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(first.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(second.Tag(), new(adapter.URLTestHistory))
	g := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{first, second},
		history:   history,
		ttl:       time.Minute,
	}
	var selectCount int
	g.strategyFn = strategyStickySessionsWithIndex(g, func(_ uint64, length int) int {
		idx := selectCount % length
		selectCount++
		return idx
	})
	lb := &LoadBalance{group: g}
	meta := &adapter.InboundContext{Network: N.NetworkTCP}

	// Peek must NOT write a sticky cache entry when touch=false.
	peeked, action := lb.PeekPreMatchOutbound(meta, selectPreMatchFlow)
	require.Same(t, first, peeked)
	require.Equal(t, adapter.PreMatchFlow, action)
	require.Equal(t, 1, selectCount)

	// A real selection still invokes selectIndex (proving peek did not populate LRU),
	// and subsequent selections hit the newly pinned cache entry.
	selected := g.Unwrap(meta, true)
	require.Same(t, second, selected)
	require.Equal(t, 2, selectCount)
	require.Same(t, second, g.Unwrap(meta, true))
	require.Equal(t, 2, selectCount)
}

func TestLoadBalanceStickyCommitPreMatchDeterministicWithoutPollution(t *testing.T) {
	first := &icmpPreMatchTestOutbound{preMatchTestOutbound: preMatchTestOutbound{tag: "first"}}
	second := &icmpPreMatchTestOutbound{preMatchTestOutbound: preMatchTestOutbound{tag: "second"}}
	history := U.NewHistoryStorage()
	history.StoreURLTestHistory(first.Tag(), new(adapter.URLTestHistory))
	history.StoreURLTestHistory(second.Tag(), new(adapter.URLTestHistory))
	g := &LoadBalanceGroup{
		outbounds: []adapter.Outbound{first, second},
		history:   history,
		ttl:       time.Minute,
	}
	var selectCount int
	g.strategyFn = strategyStickySessionsWithIndex(g, func(_ uint64, length int) int {
		idx := selectCount % length
		selectCount++
		return idx
	})
	lb := &LoadBalance{group: g}
	icmpMeta := &adapter.InboundContext{Network: N.NetworkICMP, Source: M.ParseSocksaddr("10.0.0.1:0"), Destination: M.ParseSocksaddr("172.16.3.1:0")}
	tcpMeta := &adapter.InboundContext{Network: N.NetworkTCP, Source: M.ParseSocksaddr("10.0.0.2:12345"), Destination: M.ParseSocksaddr("172.16.3.2:80")}

	// Peek picks first without populating LRU; CommitPreMatchOutbound deterministically
	// commits first instead of re-rolling selectIndex to second.
	peeked, action := lb.PeekPreMatchOutbound(icmpMeta, selectPreMatchFlow)
	require.Same(t, first, peeked)
	require.Equal(t, adapter.PreMatchFlow, action)
	require.Equal(t, 1, selectCount)

	// Rejected commit must NOT pollute LRU (verify with a distinct sticky key and different candidate).
	rejectMeta := &adapter.InboundContext{Network: N.NetworkICMP, Source: M.ParseSocksaddr("10.0.0.9:0"), Destination: M.ParseSocksaddr("172.16.3.9:0")}
	rejected, action := lb.CommitPreMatchOutbound(rejectMeta, first, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchReject
	})
	require.Same(t, first, rejected)
	require.Equal(t, adapter.PreMatchReject, action)
	// Because Reject did not write first to LRU, committing second for rejectMeta must succeed!
	committedSecond, action := lb.CommitPreMatchOutbound(rejectMeta, second, selectPreMatchFlow)
	require.Same(t, second, committedSecond)
	require.Equal(t, adapter.PreMatchFlow, action)

	// Non-ICMP PreMatchLocal must NOT pollute LRU either (on both CommitPreMatchOutbound and normal SelectPreMatchOutbound).
	localOut, action := lb.CommitPreMatchOutbound(tcpMeta, first, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchLocal
	})
	require.Same(t, first, localOut)
	require.Equal(t, adapter.PreMatchLocal, action)
	// Normal SelectPreMatchOutbound returning PreMatchReject or TCP PreMatchLocal must NOT populate LRU.
	localDirect, action := lb.SelectPreMatchOutbound(tcpMeta, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchLocal
	})
	require.Same(t, second, localDirect)
	require.Equal(t, adapter.PreMatchLocal, action)
	rejectDirect, action := lb.SelectPreMatchOutbound(tcpMeta, func(outbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
		return outbound, adapter.PreMatchReject
	})
	require.Same(t, first, rejectDirect)
	require.Equal(t, adapter.PreMatchReject, action)
	// Because none of the above wrote LRU, CommitPreMatchOutbound for second still succeeds!
	require.Same(t, second, func() adapter.Outbound {
		out, act := lb.CommitPreMatchOutbound(tcpMeta, second, selectPreMatchFlow)
		require.Equal(t, adapter.PreMatchFlow, act)
		return out
	}())

	// Flow commit pins first deterministically without invoking selectIndex again.
	beforeCommitCount := selectCount
	committed, action := lb.CommitPreMatchOutbound(icmpMeta, first, selectPreMatchFlow)
	require.Same(t, first, committed)
	require.Equal(t, adapter.PreMatchFlow, action)
	require.Equal(t, beforeCommitCount, selectCount)
	require.Same(t, first, g.Unwrap(icmpMeta, true))

	// Committing a different candidate once sticky cache points to first must detect drift.
	drifted, action := lb.CommitPreMatchOutbound(icmpMeta, second, selectPreMatchFlow)
	require.Nil(t, drifted)
	require.Equal(t, adapter.PreMatchContinue, action)
}
