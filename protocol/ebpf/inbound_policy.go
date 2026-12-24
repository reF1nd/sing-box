//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"go4.org/netipx"
)

const maxPolicyCoalescePasses = 4

type ruleSetSubscription struct {
	set      adapter.RuleSet
	callback *list.Element[adapter.RuleSetUpdateCallback]
	explicit bool
	routed   bool
	active   atomic.Bool
}

// Each scope owns its callbacks, expected generation, confirmed generation and
// retry state. A failed apply never advances the confirmed policy.
type bypassRuleSetState struct {
	explicitRuleSets                           []adapter.RuleSet
	subscriptions                              map[string]*ruleSetSubscription
	routeSets                                  []string
	ruleSets                                   []adapter.RuleSet
	callbacks                                  []*list.Element[adapter.RuleSetUpdateCallback]
	started                                    bool
	policy, expectedPolicy                     []commonEBPF.CIDRDecision
	confirmedFingerprint, expectedFingerprint  scopePolicyFingerprint
	policyVersion, expectedVersion, retryCount uint64
	generation, appliedGeneration              uint64
	dirty                                      bool
	needsRetry, inconsistent                   bool
	tc, cgroup, shared                         bypassRuleSetBackendVersion
}

func (s *bypassRuleSetState) hasRuleSets() bool {
	return len(s.explicitRuleSets) > 0 || len(s.subscriptions) > 0 || len(s.ruleSets) > 0
}

type bypassRuleSetBackendVersion struct {
	version uint64
	known   bool
}

type destinationDecisionApply func([]commonEBPF.CIDRDecision) (bool, error)
type bypassPolicyBackend struct {
	name            string
	apply           destinationDecisionApply
	requiresRebuild func() bool
	state           *bypassRuleSetBackendVersion
}
type bypassCIDRAppliedBackend struct {
	name   string
	revert func() error
}

type compiledPolicyBackend struct {
	name            string
	local           bool
	shared          bool
	apply           func(commonEBPF.CompiledPolicy) (bool, error)
	requiresRebuild func() bool
	localState      *bypassRuleSetBackendVersion
	sharedState     *bypassRuleSetBackendVersion
}

type desiredRuleSet struct {
	set      adapter.RuleSet
	explicit bool
	routed   bool
}

type scopeSubscriptionPlan struct {
	shared          bool
	enabled         bool
	name            string
	desiredOrder    []string
	desired         map[string]desiredRuleSet
	added           []*ruleSetSubscription
	dynamic         []commonEBPF.CIDRDecision
	hasRuleSets     bool
	legacyTestRules bool
}

type preparedPolicyPlan struct {
	candidate      compiledPolicyCandidate
	local          scopeSubscriptionPlan
	shared         scopeSubscriptionPlan
	targetLocalGen uint64
	targetShared   uint64
}

func (i *Inbound) currentCompiledPolicy() commonEBPF.CompiledPolicy {
	if policy := i.confirmedPolicy.Load(); policy != nil {
		return *policy
	}
	return i.compiledPolicy
}

func (i *Inbound) storeConfirmedPolicyLocked(policy commonEBPF.CompiledPolicy) {
	i.compiledPolicy = policy
	i.confirmedPolicy.Store(new(policy))
}

func (i *Inbound) policyBackends(shared bool) []bypassPolicyBackend {
	var targets []bypassPolicyBackend
	if shared {
		if backend := i.tcBackend(); i.sharedSocketAssignEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"TC", backend.UpdateSharedDestinationDecisions, backend.RequiresRebuild, &i.sharedBypassRules.tc})
		}
		if runtime := i.sharedRewriteInstance(); i.sharedRewriteEnabled() && runtime != nil {
			if backend := runtime.sharedBackendInstance(); backend != nil {
				targets = append(targets, bypassPolicyBackend{"packet_rewrite", backend.UpdateDestinationDecisions, backend.RequiresRebuild, &i.sharedBypassRules.shared})
			}
		}
	} else {
		if backend := i.tcBackend(); i.localSocketAssignEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"TC", backend.UpdateLocalDestinationDecisions, backend.RequiresRebuild, &i.localBypassRules.tc})
		}
		if backend := i.cgroupBackendInstance(); i.localCgroupEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"cgroup", backend.UpdateDestinationDecisions, backend.RequiresRebuild, &i.localBypassRules.cgroup})
		}
	}
	return targets
}

func (i *Inbound) compiledPolicyBackends() []compiledPolicyBackend {
	var targets []compiledPolicyBackend
	if backend := i.tcBackend(); backend != nil && (i.localSocketAssignEnabled() || i.sharedSocketAssignEnabled()) {
		target := compiledPolicyBackend{
			name:            "TC",
			local:           i.localSocketAssignEnabled(),
			shared:          i.sharedSocketAssignEnabled(),
			apply:           backend.UpdatePolicy,
			requiresRebuild: backend.RequiresRebuild,
		}
		if target.local {
			target.localState = &i.localBypassRules.tc
		}
		if target.shared {
			target.sharedState = &i.sharedBypassRules.tc
		}
		targets = append(targets, target)
	}
	if backend := i.cgroupBackendInstance(); i.localCgroupEnabled() && backend != nil {
		targets = append(targets, compiledPolicyBackend{
			name:            "cgroup",
			local:           true,
			apply:           backend.UpdatePolicy,
			requiresRebuild: backend.RequiresRebuild,
			localState:      &i.localBypassRules.cgroup,
		})
	}
	if shared := i.sharedRewriteInstance(); i.sharedRewriteEnabled() && shared != nil {
		if backend := shared.sharedBackendInstance(); backend != nil {
			targets = append(targets, compiledPolicyBackend{
				name:            "packet_rewrite",
				shared:          true,
				apply:           backend.UpdatePolicy,
				requiresRebuild: backend.RequiresRebuild,
				sharedState:     &i.sharedBypassRules.shared,
			})
		}
	}
	return targets
}

func (i *Inbound) ruleSetScope(shared bool) (*bypassRuleSetState, string, []commonEBPF.CIDRDecision) {
	if shared {
		return &i.sharedBypassRules, "shared.bypass_rule_set", i.sharedInitialDestinations
	}
	return &i.localBypassRules, "local.bypass_rule_set", i.localInitialDestinations
}

func (i *Inbound) wakePolicyUpdate() {
	if i.policyWake == nil {
		return
	}
	select {
	case i.policyWake <- struct{}{}:
	default:
	}
}

func (i *Inbound) wakePolicyUpdateIfDirty() {
	i.bypassRuleSetAccess.Lock()
	dirty := (i.localBypassRules.started && (i.localBypassRules.dirty || i.localBypassRules.generation != i.localBypassRules.appliedGeneration)) ||
		(i.sharedBypassRules.started && (i.sharedBypassRules.dirty || i.sharedBypassRules.generation != i.sharedBypassRules.appliedGeneration))
	i.bypassRuleSetAccess.Unlock()
	if dirty {
		i.wakePolicyUpdate()
	}
}

// startPolicySubscriptions registers the route rule-status callback before
// compiling the initial policy so any toggle during startup marks the inbound
// dirty and is reconciled immediately once the monitor loop starts.
func (i *Inbound) startPolicySubscriptions() {
	i.bypassRuleSetAccess.Lock()
	i.policySession++
	session := i.policySession
	previousUnregister := i.ruleStatusUnregister
	i.ruleStatusUnregister = nil
	i.localBypassRules.started = true
	i.sharedBypassRules.started = true
	i.bypassRuleSetAccess.Unlock()
	if previousUnregister != nil {
		previousUnregister()
	}
	if source, ok := i.router.(adapter.RouteRuleStatusSource); ok {
		unregister := source.RegisterRuleStatusCallback(func() {
			i.onRouteRuleStatusChanged(session)
		})
		i.bypassRuleSetAccess.Lock()
		if i.policySession == session {
			i.ruleStatusUnregister = unregister
			unregister = nil
		}
		i.bypassRuleSetAccess.Unlock()
		if unregister != nil {
			unregister()
		}
	}
}

func (i *Inbound) stopPolicySubscriptions() {
	i.bypassRuleSetAccess.Lock()
	i.policySession++
	unregister := i.ruleStatusUnregister
	i.ruleStatusUnregister = nil
	removed := i.drainBypassRuleSetsLocked()
	i.bypassRuleSetAccess.Unlock()
	if unregister != nil {
		unregister()
	}
	releaseRuleSetSubscriptions(removed)
}

func (i *Inbound) stopBypassRuleSets() {
	i.stopPolicySubscriptions()
}

func (i *Inbound) drainBypassRuleSetsLocked() []*ruleSetSubscription {
	var removed []*ruleSetSubscription
	for _, state := range []*bypassRuleSetState{&i.localBypassRules, &i.sharedBypassRules} {
		for _, sub := range state.subscriptions {
			sub.active.Store(false)
			removed = append(removed, sub)
		}
		clear(state.subscriptions)
		for index, ruleSet := range state.ruleSets {
			if index < len(state.callbacks) && state.callbacks[index] != nil {
				removed = append(removed, &ruleSetSubscription{
					set:      ruleSet,
					callback: state.callbacks[index],
				})
			}
		}
		state.callbacks = nil
		state.routeSets = nil
		state.ruleSets = slices.Clone(state.explicitRuleSets)
		state.started = false
		state.dirty = false
	}
	return removed
}

func releaseRuleSetSubscriptions(subscriptions []*ruleSetSubscription) {
	for _, sub := range subscriptions {
		if sub == nil || sub.set == nil {
			continue
		}
		sub.active.Store(false)
		if sub.callback != nil {
			sub.set.UnregisterCallback(sub.callback)
		}
		sub.set.DecRef()
	}
}

func (i *Inbound) onRouteRuleStatusChanged(session uint64) {
	i.bypassRuleSetAccess.Lock()
	if i.policySession != session || (!i.localBypassRules.started && !i.sharedBypassRules.started) {
		i.bypassRuleSetAccess.Unlock()
		return
	}
	woke := false
	if i.dataPlanes.localEnabled() && i.localBypassRules.started {
		i.localBypassRules.generation++
		i.localBypassRules.dirty = true
		woke = true
	}
	if i.dataPlanes.sharedEnabled() && i.sharedBypassRules.started {
		i.sharedBypassRules.generation++
		i.sharedBypassRules.dirty = true
		woke = true
	}
	i.bypassRuleSetAccess.Unlock()
	if woke {
		i.wakePolicyUpdate()
	}
}

func (i *Inbound) updateBypassRuleSet(adapter.RuleSet)       { i.updateRuleSet(false) }
func (i *Inbound) updateSharedBypassRuleSet(adapter.RuleSet) { i.updateRuleSet(true) }

func (i *Inbound) updateRuleSet(shared bool) {
	i.bypassRuleSetAccess.Lock()
	state, _, _ := i.ruleSetScope(shared)
	if !state.started {
		i.bypassRuleSetAccess.Unlock()
		return
	}
	state.generation++
	state.dirty = true
	i.bypassRuleSetAccess.Unlock()
	i.wakePolicyUpdate()
}

func (i *Inbound) updateRuleSetSubscription(shared bool, session uint64, sub *ruleSetSubscription) {
	if !sub.active.Load() {
		return
	}
	i.bypassRuleSetAccess.Lock()
	state, _, _ := i.ruleSetScope(shared)
	if i.policySession != session || !state.started || !sub.active.Load() {
		i.bypassRuleSetAccess.Unlock()
		return
	}
	state.generation++
	state.dirty = true
	i.bypassRuleSetAccess.Unlock()
	i.wakePolicyUpdate()
}

func staticRouteRuleSetPrefixes(set adapter.RuleSet) ([]netip.Prefix, bool) {
	if provider, ok := set.(interface{ StaticDestinationPrefixes() ([]netip.Prefix, bool) }); ok {
		return provider.StaticDestinationPrefixes()
	}
	return R.StaticDestinationPrefixes(set)
}

func (i *Inbound) prepareScopeSubscriptionPlan(
	shared bool,
	enabled bool,
	startup bool,
	session uint64,
	preMatchSets []adapter.RuleSet,
	explicitRuleSets []adapter.RuleSet,
	existing map[string]*ruleSetSubscription,
	legacyRuleSets []adapter.RuleSet,
	legacyRouteSets []string,
) (scopeSubscriptionPlan, error) {
	_, name, _ := i.ruleSetScope(shared)
	plan := scopeSubscriptionPlan{
		shared:  shared,
		enabled: enabled,
		name:    name,
		desired: make(map[string]desiredRuleSet),
	}
	if !enabled {
		return plan, nil
	}
	// Bare-Inbound unit tests without a router or explicitRuleSets may populate
	// state.ruleSets / state.routeSets directly.
	if i.router == nil && len(explicitRuleSets) == 0 && len(existing) == 0 && len(legacyRuleSets) > 0 {
		plan.legacyTestRules = true
		plan.hasRuleSets = true
		var prefixes []netip.Prefix
		for _, ruleSet := range legacyRuleSets {
			if slices.Contains(legacyRouteSets, ruleSet.Name()) {
				if pure, ok := staticRouteRuleSetPrefixes(ruleSet); ok {
					prefixes = append(prefixes, pure...)
				} else if startup && i.logger != nil {
					i.logger.Debug("skip non-static route bypass rule-set: ", ruleSet.Name())
				}
				continue
			}
			ipSets := ruleSet.ExtractIPSet()
			if startup && len(ipSets) == 0 && i.logger != nil {
				i.logger.Warn(name, ": no destination IP CIDR rules found in rule-set: ", ruleSet.Name())
			}
			for _, ipSet := range ipSets {
				prefixes = append(prefixes, ipSet.Prefixes()...)
			}
		}
		dynamic, err := i.compileBypassCIDRDecisions(prefixes)
		if err != nil {
			return scopeSubscriptionPlan{}, err
		}
		plan.dynamic = dynamic
		return plan, nil
	}
	addDesired := func(set adapter.RuleSet, explicit, routed bool) {
		if set == nil {
			return
		}
		tag := set.Name()
		if current, exists := plan.desired[tag]; exists {
			current.explicit = current.explicit || explicit
			current.routed = current.routed || routed
			plan.desired[tag] = current
			return
		}
		plan.desiredOrder = append(plan.desiredOrder, tag)
		plan.desired[tag] = desiredRuleSet{
			set:      set,
			explicit: explicit,
			routed:   routed,
		}
	}
	for _, set := range explicitRuleSets {
		addDesired(set, true, false)
	}
	for _, set := range preMatchSets {
		addDesired(set, false, true)
	}
	plan.hasRuleSets = len(plan.desiredOrder) > 0

	// Subscribe newly added rule-sets BEFORE reading snapshots so any concurrent
	// rule-set update that arrives while building the candidate marks dirty.
	for _, tag := range plan.desiredOrder {
		if _, alreadySubscribed := existing[tag]; alreadySubscribed {
			continue
		}
		entry := plan.desired[tag]
		sub := &ruleSetSubscription{
			set:      entry.set,
			explicit: entry.explicit,
			routed:   entry.routed,
		}
		sub.active.Store(true)
		entry.set.IncRef()
		sub.callback = entry.set.RegisterCallback(func(adapter.RuleSet) {
			i.updateRuleSetSubscription(shared, session, sub)
		})
		plan.added = append(plan.added, sub)
	}

	var prefixes []netip.Prefix
	for _, tag := range plan.desiredOrder {
		entry := plan.desired[tag]
		if entry.explicit {
			ipSets := entry.set.ExtractIPSet()
			if startup && len(ipSets) == 0 && i.logger != nil {
				i.logger.Warn(name, ": no destination IP CIDR rules found in rule-set: ", tag)
			}
			for _, ipSet := range ipSets {
				prefixes = append(prefixes, ipSet.Prefixes()...)
			}
			continue
		}
		if pure, ok := staticRouteRuleSetPrefixes(entry.set); ok {
			prefixes = append(prefixes, pure...)
		} else if startup && i.logger != nil {
			i.logger.Debug("skip non-static route bypass rule-set: ", tag)
		}
	}
	dynamic, err := i.compileBypassCIDRDecisions(prefixes)
	if err != nil {
		releaseRuleSetSubscriptions(plan.added)
		return scopeSubscriptionPlan{}, err
	}
	plan.dynamic = dynamic
	return plan, nil
}

func (p *scopeSubscriptionPlan) commitLocked(state *bypassRuleSetState) []*ruleSetSubscription {
	if p.legacyTestRules {
		return nil
	}
	if state.subscriptions == nil && len(p.desiredOrder) > 0 {
		state.subscriptions = make(map[string]*ruleSetSubscription, len(p.desiredOrder))
	}
	addedByTag := make(map[string]*ruleSetSubscription, len(p.added))
	for _, sub := range p.added {
		addedByTag[sub.set.Name()] = sub
	}
	var removed []*ruleSetSubscription
	for tag, existing := range state.subscriptions {
		if _, keep := p.desired[tag]; !keep {
			existing.active.Store(false)
			removed = append(removed, existing)
			delete(state.subscriptions, tag)
		}
	}
	state.ruleSets = state.ruleSets[:0]
	state.routeSets = state.routeSets[:0]
	for _, tag := range p.desiredOrder {
		entry := p.desired[tag]
		sub := state.subscriptions[tag]
		if sub == nil {
			sub = addedByTag[tag]
			state.subscriptions[tag] = sub
		}
		sub.explicit = entry.explicit
		sub.routed = entry.routed
		state.ruleSets = append(state.ruleSets, entry.set)
		if !entry.explicit && entry.routed {
			state.routeSets = append(state.routeSets, tag)
		}
	}
	return removed
}

func (i *Inbound) preparePolicyPlanLocked(startup bool) (preparedPolicyPlan, error) {
	i.bypassRuleSetAccess.Lock()
	session := i.policySession
	targetLocalGen := i.localBypassRules.generation
	targetSharedGen := i.sharedBypassRules.generation
	localExplicit := slices.Clone(i.localBypassRules.explicitRuleSets)
	sharedExplicit := slices.Clone(i.sharedBypassRules.explicitRuleSets)
	localExisting := maps.Clone(i.localBypassRules.subscriptions)
	sharedExisting := maps.Clone(i.sharedBypassRules.subscriptions)
	localLegacySets := slices.Clone(i.localBypassRules.ruleSets)
	localLegacyRoutes := slices.Clone(i.localBypassRules.routeSets)
	sharedLegacySets := slices.Clone(i.sharedBypassRules.ruleSets)
	sharedLegacyRoutes := slices.Clone(i.sharedBypassRules.routeSets)
	i.bypassRuleSetAccess.Unlock()

	preMatch := i.compileCurrentPreMatch()
	localPlan, err := i.prepareScopeSubscriptionPlan(
		false,
		i.dataPlanes.localEnabled(),
		startup,
		session,
		preMatch.sets,
		localExplicit,
		localExisting,
		localLegacySets,
		localLegacyRoutes,
	)
	if err != nil {
		return preparedPolicyPlan{}, err
	}
	sharedPlan, err := i.prepareScopeSubscriptionPlan(
		true,
		i.dataPlanes.sharedEnabled(),
		startup,
		session,
		preMatch.sets,
		sharedExplicit,
		sharedExisting,
		sharedLegacySets,
		sharedLegacyRoutes,
	)
	if err != nil {
		releaseRuleSetSubscriptions(localPlan.added)
		return preparedPolicyPlan{}, err
	}
	candidate, err := i.buildCandidatePolicy(
		preMatch,
		localPlan.dynamic,
		sharedPlan.dynamic,
		localPlan.hasRuleSets,
		sharedPlan.hasRuleSets,
	)
	if err != nil {
		releaseRuleSetSubscriptions(localPlan.added)
		releaseRuleSetSubscriptions(sharedPlan.added)
		return preparedPolicyPlan{}, err
	}
	return preparedPolicyPlan{
		candidate:      candidate,
		local:          localPlan,
		shared:         sharedPlan,
		targetLocalGen: targetLocalGen,
		targetShared:   targetSharedGen,
	}, nil
}

func (i *Inbound) prepareInitialPolicyLocked() (preparedPolicyPlan, error) {
	return i.preparePolicyPlanLocked(true)
}

func (i *Inbound) commitInitialPolicyCandidateLocked(plan preparedPolicyPlan) {
	i.bypassRuleSetAccess.Lock()
	i.preMatch = plan.candidate.preMatch
	i.localInitialDestinations = plan.candidate.localInitialDestinations
	i.sharedInitialDestinations = plan.candidate.sharedInitialDestinations
	i.storeConfirmedPolicyLocked(plan.candidate.compiled)
	removedLocal := plan.local.commitLocked(&i.localBypassRules)
	removedShared := plan.shared.commitLocked(&i.sharedBypassRules)
	if i.dataPlanes.localEnabled() {
		i.localBypassRules.policy = plan.candidate.localDestinations
		i.localBypassRules.expectedPolicy = plan.candidate.localDestinations
		i.localBypassRules.confirmedFingerprint = plan.candidate.localFingerprint
		i.localBypassRules.expectedFingerprint = plan.candidate.localFingerprint
		i.localBypassRules.policyVersion = 1
		i.localBypassRules.expectedVersion = 1
		i.localBypassRules.appliedGeneration = plan.targetLocalGen
		i.localBypassRules.inconsistent = false
		i.localBypassRules.needsRetry = false
	}
	if i.dataPlanes.sharedEnabled() {
		i.sharedBypassRules.policy = plan.candidate.sharedDestinations
		i.sharedBypassRules.expectedPolicy = plan.candidate.sharedDestinations
		i.sharedBypassRules.confirmedFingerprint = plan.candidate.sharedFingerprint
		i.sharedBypassRules.expectedFingerprint = plan.candidate.sharedFingerprint
		i.sharedBypassRules.policyVersion = 1
		i.sharedBypassRules.expectedVersion = 1
		i.sharedBypassRules.appliedGeneration = plan.targetShared
		i.sharedBypassRules.inconsistent = false
		i.sharedBypassRules.needsRetry = false
	}
	i.bypassRuleSetAccess.Unlock()
	releaseRuleSetSubscriptions(removedLocal)
	releaseRuleSetSubscriptions(removedShared)
}

func (i *Inbound) recordInitialPolicyBackendsLocked() {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if i.localSocketAssignEnabled() && i.tcBackend() != nil {
		i.localBypassRules.tc = bypassRuleSetBackendVersion{version: i.localBypassRules.policyVersion, known: true}
	}
	if i.localCgroupEnabled() && i.cgroupBackendInstance() != nil {
		i.localBypassRules.cgroup = bypassRuleSetBackendVersion{version: i.localBypassRules.policyVersion, known: true}
	}
	if i.sharedSocketAssignEnabled() && i.tcBackend() != nil {
		i.sharedBypassRules.tc = bypassRuleSetBackendVersion{version: i.sharedBypassRules.policyVersion, known: true}
	}
	if shared := i.sharedRewriteInstance(); i.sharedRewriteEnabled() && shared != nil && shared.sharedBackendInstance() != nil {
		i.sharedBypassRules.shared = bypassRuleSetBackendVersion{version: i.sharedBypassRules.policyVersion, known: true}
	}
}

func (i *Inbound) syncPreparedSharedRewritePolicyVersionLocked() {
	shared := i.sharedRewriteInstance()
	if !i.sharedRewriteEnabled() || shared == nil {
		return
	}
	backend := shared.sharedBackendInstance()
	if backend == nil {
		return
	}
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if backend.RequiresRebuild() {
		i.sharedBypassRules.shared.known = false
		i.sharedBypassRules.inconsistent = true
		return
	}
	if !i.sharedBypassRules.shared.known && !i.sharedBypassRules.needsRetry && !i.sharedBypassRules.inconsistent {
		i.sharedBypassRules.shared = bypassRuleSetBackendVersion{
			version: i.sharedBypassRules.policyVersion,
			known:   true,
		}
	}
}

func (i *Inbound) reconcilePolicyUpdate(ctx context.Context) tcSharedRewriteOutcome {
	if ctx.Err() != nil {
		return tcSharedRewriteUnknown
	}
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	if ctx.Err() != nil {
		return tcSharedRewriteUnknown
	}
	return i.reconcilePolicyLocked(false)
}

func (i *Inbound) retryBypassRuleSetIfNeededLocked() tcSharedRewriteOutcome {
	return i.reconcilePolicyLocked(true)
}

func (i *Inbound) retryLocalBypassRuleSetIfNeededLocked() tcSharedRewriteOutcome {
	return i.reconcilePolicyLocked(true)
}

func isDeterministicPolicyError(err error) bool {
	return errors.Is(err, commonEBPF.ErrPolicyCapacity) ||
		errors.Is(err, commonEBPF.ErrUnsupportedPolicy) ||
		errors.Is(err, commonEBPF.ErrImmutablePolicy)
}

func (i *Inbound) reconcilePolicyLocked(isRetry bool) tcSharedRewriteOutcome {
	targets := i.compiledPolicyBackends()
	i.bypassRuleSetAccess.Lock()
	if !i.localBypassRules.started && !i.sharedBypassRules.started {
		i.bypassRuleSetAccess.Unlock()
		return tcSharedRewriteSettled
	}
	unrecoverable := false
	for _, target := range targets {
		if target.requiresRebuild() {
			unrecoverable = true
			if target.localState != nil {
				target.localState.known = false
				i.localBypassRules.inconsistent = true
				i.localBypassRules.needsRetry = false
			}
			if target.sharedState != nil {
				target.sharedState.known = false
				i.sharedBypassRules.inconsistent = true
				i.sharedBypassRules.needsRetry = false
			}
		}
	}
	if unrecoverable {
		i.bypassRuleSetAccess.Unlock()
		return tcSharedRewriteUnrecoverable
	}
	localPending := i.localBypassRules.started && (i.localBypassRules.dirty || i.localBypassRules.needsRetry)
	sharedPending := i.sharedBypassRules.started && (i.sharedBypassRules.dirty || i.sharedBypassRules.needsRetry)
	if !localPending && !sharedPending {
		i.bypassRuleSetAccess.Unlock()
		return tcSharedRewriteSettled
	}
	if isRetry {
		if i.localBypassRules.needsRetry {
			i.localBypassRules.retryCount++
		}
		if i.sharedBypassRules.needsRetry {
			i.sharedBypassRules.retryCount++
		}
	}
	i.bypassRuleSetAccess.Unlock()

	for pass := range maxPolicyCoalescePasses {
		i.bypassRuleSetAccess.Lock()
		i.localBypassRules.dirty = false
		i.sharedBypassRules.dirty = false
		i.bypassRuleSetAccess.Unlock()

		plan, err := i.preparePolicyPlanLocked(false)
		if err != nil {
			i.recordCompileFailureLocked(err)
			if i.logger != nil {
				i.policyWarnings.warn(i.logger, "compile eBPF dynamic policy: ", err)
			}
			if isDeterministicPolicyError(err) {
				return tcSharedRewriteSettled
			}
			return tcSharedRewriteRecoverable
		}

		// If a newer rule toggle or rule-set update already arrived while we
		// compiled, coalesce before performing kernel syscalls.
		if pass < maxPolicyCoalescePasses-1 {
			i.bypassRuleSetAccess.Lock()
			superseded := i.localBypassRules.generation != plan.targetLocalGen ||
				i.sharedBypassRules.generation != plan.targetShared
			i.bypassRuleSetAccess.Unlock()
			if superseded {
				releaseRuleSetSubscriptions(plan.local.added)
				releaseRuleSetSubscriptions(plan.shared.added)
				continue
			}
		}

		targets = i.compiledPolicyBackends()
		i.bypassRuleSetAccess.Lock()
		if i.dataPlanes.localEnabled() && !reflect.DeepEqual(i.localBypassRules.expectedFingerprint, plan.candidate.localFingerprint) {
			i.localBypassRules.expectedVersion++
			i.localBypassRules.expectedFingerprint = plan.candidate.localFingerprint
			i.localBypassRules.expectedPolicy = plan.candidate.localDestinations
		}
		if i.dataPlanes.sharedEnabled() && !reflect.DeepEqual(i.sharedBypassRules.expectedFingerprint, plan.candidate.sharedFingerprint) {
			i.sharedBypassRules.expectedVersion++
			i.sharedBypassRules.expectedFingerprint = plan.candidate.sharedFingerprint
			i.sharedBypassRules.expectedPolicy = plan.candidate.sharedDestinations
		}
		previousPolicy := i.currentCompiledPolicy()
		prevLocalVer := i.localBypassRules.policyVersion
		prevSharedVer := i.sharedBypassRules.policyVersion
		nextLocalVer := i.localBypassRules.expectedVersion
		nextSharedVer := i.sharedBypassRules.expectedVersion

		needKernelApply := !reflect.DeepEqual(previousPolicy, plan.candidate.compiled) ||
			i.localBypassRules.inconsistent || i.sharedBypassRules.inconsistent ||
			prevLocalVer != nextLocalVer || prevSharedVer != nextSharedVer
		if !needKernelApply {
			for _, target := range targets {
				if target.local && (!target.localState.known || target.localState.version != nextLocalVer) {
					needKernelApply = true
					break
				}
				if target.shared && (!target.sharedState.known || target.sharedState.version != nextSharedVer) {
					needKernelApply = true
					break
				}
			}
		}
		i.bypassRuleSetAccess.Unlock()

		if needKernelApply && len(targets) > 0 {
			outcome, applyErr := i.applyCompiledPolicyToBackends(
				targets,
				previousPolicy,
				plan.candidate.compiled,
				prevLocalVer,
				prevSharedVer,
				nextLocalVer,
				nextSharedVer,
			)
			if applyErr != nil {
				releaseRuleSetSubscriptions(plan.local.added)
				releaseRuleSetSubscriptions(plan.shared.added)
				if i.logger != nil {
					i.policyWarnings.warn(i.logger, "update eBPF policy: ", applyErr)
				}
				return outcome
			}
		}

		i.bypassRuleSetAccess.Lock()
		i.preMatch = plan.candidate.preMatch
		i.localInitialDestinations = plan.candidate.localInitialDestinations
		i.sharedInitialDestinations = plan.candidate.sharedInitialDestinations
		i.storeConfirmedPolicyLocked(plan.candidate.compiled)
		removedLocal := plan.local.commitLocked(&i.localBypassRules)
		removedShared := plan.shared.commitLocked(&i.sharedBypassRules)
		if i.dataPlanes.localEnabled() {
			i.localBypassRules.policy = plan.candidate.localDestinations
			i.localBypassRules.confirmedFingerprint = plan.candidate.localFingerprint
			i.localBypassRules.policyVersion = i.localBypassRules.expectedVersion
			i.localBypassRules.appliedGeneration = plan.targetLocalGen
			i.localBypassRules.needsRetry = false
			i.localBypassRules.inconsistent = false
		}
		if i.dataPlanes.sharedEnabled() {
			i.sharedBypassRules.policy = plan.candidate.sharedDestinations
			i.sharedBypassRules.confirmedFingerprint = plan.candidate.sharedFingerprint
			i.sharedBypassRules.policyVersion = i.sharedBypassRules.expectedVersion
			i.sharedBypassRules.appliedGeneration = plan.targetShared
			i.sharedBypassRules.needsRetry = false
			i.sharedBypassRules.inconsistent = false
		}
		moreDirty := i.localBypassRules.dirty || i.sharedBypassRules.dirty
		i.bypassRuleSetAccess.Unlock()

		releaseRuleSetSubscriptions(removedLocal)
		releaseRuleSetSubscriptions(removedShared)
		if moreDirty {
			i.wakePolicyUpdate()
		}
		return tcSharedRewriteSettled
	}
	i.wakePolicyUpdate()
	return tcSharedRewriteSettled
}

func (i *Inbound) recordCompileFailureLocked(err error) {
	deterministic := isDeterministicPolicyError(err)
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	if i.dataPlanes.localEnabled() {
		if i.localBypassRules.expectedVersion == i.localBypassRules.policyVersion {
			i.localBypassRules.expectedVersion++
			i.localBypassRules.expectedFingerprint = scopePolicyFingerprint{}
		}
		i.localBypassRules.needsRetry = !deterministic
	}
	if i.dataPlanes.sharedEnabled() {
		if i.sharedBypassRules.expectedVersion == i.sharedBypassRules.policyVersion {
			i.sharedBypassRules.expectedVersion++
			i.sharedBypassRules.expectedFingerprint = scopePolicyFingerprint{}
		}
		i.sharedBypassRules.needsRetry = !deterministic
	}
}

func (i *Inbound) applyCompiledPolicyToBackends(
	targets []compiledPolicyBackend,
	previousPolicy, nextPolicy commonEBPF.CompiledPolicy,
	prevLocalVer, prevSharedVer, nextLocalVer, nextSharedVer uint64,
) (tcSharedRewriteOutcome, error) {
	type appliedTarget struct {
		target compiledPolicyBackend
		prevL  bypassRuleSetBackendVersion
		prevS  bypassRuleSetBackendVersion
	}
	var applied []appliedTarget
	for _, target := range targets {
		i.bypassRuleSetAccess.Lock()
		var prevL, prevS bypassRuleSetBackendVersion
		if target.localState != nil {
			prevL = *target.localState
		}
		if target.sharedState != nil {
			prevS = *target.sharedState
		}
		i.bypassRuleSetAccess.Unlock()

		if _, err := target.apply(nextPolicy); err != nil {
			unrecoverable := target.requiresRebuild()
			if unrecoverable {
				i.bypassRuleSetAccess.Lock()
				if target.localState != nil {
					target.localState.known = false
					i.localBypassRules.inconsistent = true
				}
				if target.sharedState != nil {
					target.sharedState.known = false
					i.sharedBypassRules.inconsistent = true
				}
				i.bypassRuleSetAccess.Unlock()
			}
			var failed []string
			for index := len(applied) - 1; index >= 0; index-- {
				item := applied[index]
				if _, revertErr := item.target.apply(previousPolicy); revertErr != nil {
					failed = append(failed, item.target.name)
					if item.target.requiresRebuild() {
						unrecoverable = true
					}
					i.bypassRuleSetAccess.Lock()
					if item.target.localState != nil {
						item.target.localState.known = false
						i.localBypassRules.inconsistent = true
					}
					if item.target.sharedState != nil {
						item.target.sharedState.known = false
						i.sharedBypassRules.inconsistent = true
					}
					i.bypassRuleSetAccess.Unlock()
					if i.logger != nil {
						i.policyWarnings.warn(i.logger, "revert eBPF policy on ", item.target.name, ": ", revertErr)
					}
				} else {
					i.bypassRuleSetAccess.Lock()
					if item.target.localState != nil {
						*item.target.localState = bypassRuleSetBackendVersion{version: prevLocalVer, known: true}
					}
					if item.target.sharedState != nil {
						*item.target.sharedState = bypassRuleSetBackendVersion{version: prevSharedVer, known: true}
					}
					i.bypassRuleSetAccess.Unlock()
				}
			}
			deterministic := isDeterministicPolicyError(err) && !unrecoverable && len(failed) == 0
			i.bypassRuleSetAccess.Lock()
			if target.localState != nil || i.dataPlanes.localEnabled() {
				if unrecoverable || len(failed) > 0 {
					i.localBypassRules.needsRetry = false
				} else {
					i.localBypassRules.needsRetry = !deterministic
				}
			}
			if target.sharedState != nil || i.dataPlanes.sharedEnabled() {
				if unrecoverable || len(failed) > 0 {
					i.sharedBypassRules.needsRetry = false
				} else {
					i.sharedBypassRules.needsRetry = !deterministic
				}
			}
			i.bypassRuleSetAccess.Unlock()
			if len(failed) > 0 {
				return tcSharedRewriteUnrecoverable, E.Cause(err, "eBPF policy left inconsistent on: ", strings.Join(failed, ", "))
			}
			if unrecoverable {
				return tcSharedRewriteUnrecoverable, err
			}
			if deterministic {
				return tcSharedRewriteSettled, err
			}
			return tcSharedRewriteRecoverable, err
		}

		i.bypassRuleSetAccess.Lock()
		if target.localState != nil {
			*target.localState = bypassRuleSetBackendVersion{version: nextLocalVer, known: true}
		}
		if target.sharedState != nil {
			*target.sharedState = bypassRuleSetBackendVersion{version: nextSharedVer, known: true}
		}
		i.bypassRuleSetAccess.Unlock()
		applied = append(applied, appliedTarget{target: target, prevL: prevL, prevS: prevS})
	}
	return tcSharedRewriteSettled, nil
}

// Legacy CIDR-only helpers retained for focused unit tests exercising isolated
// scope rollback and route-set withdrawal without a full inbound runtime.
func (i *Inbound) refreshBypassRuleSetsLocked(startup bool) error {
	return i.refreshRuleSetsLocked(false, startup)
}
func (i *Inbound) refreshSharedBypassRuleSetsLocked(startup bool) error {
	return i.refreshRuleSetsLocked(true, startup)
}
func (i *Inbound) refreshRuleSetsLocked(shared, startup bool) error {
	state, name, initial := i.ruleSetScope(shared)
	var prefixes []netip.Prefix
	for _, ruleSet := range state.ruleSets {
		if slices.Contains(state.routeSets, ruleSet.Name()) {
			if pure, ok := R.StaticDestinationPrefixes(ruleSet); ok {
				prefixes = append(prefixes, pure...)
			} else if startup && i.logger != nil {
				i.logger.Debug("skip non-static route bypass rule-set: ", ruleSet.Name())
			}
			continue
		}
		ipSets := ruleSet.ExtractIPSet()
		if startup && len(ipSets) == 0 && i.logger != nil {
			i.logger.Warn(name, ": no destination IP CIDR rules found in rule-set: ", ruleSet.Name())
		}
		for _, ipSet := range ipSets {
			prefixes = append(prefixes, ipSet.Prefixes()...)
		}
	}
	dynamic, err := i.compileBypassCIDRDecisions(prefixes)
	if err != nil {
		return err
	}
	policy, err := i.combineDestinationDecisions(initial, dynamic)
	if err != nil {
		return err
	}
	if err := i.applyRuleSetPolicyLocked(shared, policy); err != nil {
		return err
	}
	state.appliedGeneration = state.generation
	return nil
}

func revertBypassCIDRBackends(applied []bypassCIDRAppliedBackend, warn func(string, error)) []string {
	var failed []string
	for index := len(applied) - 1; index >= 0; index-- {
		if err := applied[index].revert(); err != nil {
			failed = append(failed, applied[index].name)
			warn(applied[index].name, err)
		}
	}
	return failed
}
func (i *Inbound) applyBypassCIDRPolicyLocked(policy []commonEBPF.CIDRDecision) error {
	return i.applyRuleSetPolicyLocked(false, policy)
}
func (i *Inbound) applySharedBypassCIDRPolicyLocked(policy []commonEBPF.CIDRDecision) error {
	return i.applyRuleSetPolicyLocked(true, policy)
}
func (i *Inbound) applyRuleSetPolicyLocked(shared bool, policy []commonEBPF.CIDRDecision) error {
	state, name, _ := i.ruleSetScope(shared)
	return i.applyRuleSetPolicyToBackends(state, name, policy, i.policyBackends(shared))
}

func (i *Inbound) applyRuleSetPolicyToBackends(state *bypassRuleSetState, name string, policy []commonEBPF.CIDRDecision, targets []bypassPolicyBackend) error {
	if !reflect.DeepEqual(state.expectedPolicy, policy) {
		state.expectedVersion++
	}
	state.expectedPolicy = policy
	var applied []bypassCIDRAppliedBackend
	for _, backend := range targets {
		if _, err := backend.apply(policy); err != nil {
			if backend.requiresRebuild() {
				backend.state.known = false
				state.inconsistent = true
			}
			failed := revertBypassCIDRBackends(applied, func(target string, err error) {
				i.policyWarnings.warn(i.logger, name, ": revert ", target, ": ", err)
			})
			if len(failed) > 0 {
				state.inconsistent = true
				return E.Cause(err, name+" left inconsistent on: "+strings.Join(failed, ", "))
			}
			return err
		}
		*backend.state = bypassRuleSetBackendVersion{version: state.expectedVersion, known: true}
		applied = append(applied, bypassCIDRAppliedBackend{name: backend.name, revert: func() error {
			if _, err := backend.apply(state.policy); err != nil {
				backend.state.known = false
				return err
			}
			*backend.state = bypassRuleSetBackendVersion{version: state.policyVersion, known: true}
			return nil
		}})
	}
	state.policy, state.policyVersion = policy, state.expectedVersion
	state.inconsistent = false
	return nil
}

func (i *Inbound) compileBypassCIDRDecisions(prefixes []netip.Prefix) ([]commonEBPF.CIDRDecision, error) {
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		builder.AddPrefix(prefix.Masked())
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, E.Cause(err, "compile eBPF bypass CIDR decisions")
	}
	canonical := set.Prefixes()
	decisions := make([]commonEBPF.CIDRDecision, 0, len(canonical))
	for _, prefix := range canonical {
		decisions = append(decisions, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
	}
	return decisions, nil
}

func (i *Inbound) combineDestinationDecisions(
	static, dynamic []commonEBPF.CIDRDecision,
) ([]commonEBPF.CIDRDecision, error) {
	prefixes := make([]netip.Prefix, 0, len(static)+len(dynamic))
	for _, decision := range append(append([]commonEBPF.CIDRDecision(nil), static...), dynamic...) {
		if decision.Action != commonEBPF.DecisionPass || !decision.Prefix.IsValid() {
			return nil, E.New("invalid eBPF destination pass decision")
		}
		prefixes = append(prefixes, decision.Prefix)
	}
	return i.compileBypassCIDRDecisions(prefixes)
}
