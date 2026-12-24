//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

type dynamicPolicyTestRouter struct {
	adapter.Router
	access    sync.Mutex
	rules     []adapter.Rule
	ruleSets  map[string]adapter.RuleSet
	callbacks map[uint64]func()
	nextID    uint64
}

func newDynamicPolicyTestRouter(t testing.TB, sets map[string]adapter.RuleSet, configs ...string) *dynamicPolicyTestRouter {
	t.Helper()
	router := &dynamicPolicyTestRouter{
		ruleSets:  sets,
		callbacks: make(map[uint64]func()),
	}
	ctx := service.ContextWith[adapter.Router](t.Context(), router)
	for _, cfg := range configs {
		var opt option.Rule
		require.NoError(t, json.UnmarshalContext(ctx, []byte(cfg), &opt))
		rule, err := R.NewRule(ctx, nil, opt, true)
		require.NoError(t, err)
		R.SetRuleStatusChangeCallback(rule, router.notifyRuleStatusChanged)
		require.NoError(t, rule.Start())
		t.Cleanup(func() { require.NoError(t, rule.Close()) })
		router.rules = append(router.rules, rule)
	}
	return router
}

func (r *dynamicPolicyTestRouter) Rules() []adapter.Rule {
	r.access.Lock()
	defer r.access.Unlock()
	return append([]adapter.Rule(nil), r.rules...)
}

func (r *dynamicPolicyTestRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	if r.ruleSets == nil {
		return nil, false
	}
	set, ok := r.ruleSets[tag]
	return set, ok
}

func (r *dynamicPolicyTestRouter) DefaultDomainMatchStrategy() C.DomainMatchStrategy {
	return C.DomainMatchStrategyAsIS
}

func (r *dynamicPolicyTestRouter) RegisterRuleStatusCallback(callback func()) func() {
	if callback == nil {
		return func() {}
	}
	r.access.Lock()
	r.nextID++
	id := r.nextID
	r.callbacks[id] = callback
	r.access.Unlock()
	return sync.OnceFunc(func() {
		r.access.Lock()
		delete(r.callbacks, id)
		r.access.Unlock()
	})
}

func (r *dynamicPolicyTestRouter) callbackCount() int {
	r.access.Lock()
	defer r.access.Unlock()
	return len(r.callbacks)
}

func (r *dynamicPolicyTestRouter) notifyRuleStatusChanged() {
	r.access.Lock()
	snapshot := make([]func(), 0, len(r.callbacks))
	for _, cb := range r.callbacks {
		snapshot = append(snapshot, cb)
	}
	r.access.Unlock()
	for _, cb := range snapshot {
		cb()
	}
}

type countingRuleSet struct {
	name      string
	access    sync.Mutex
	inner     adapter.RuleSet
	refs      int
	callbacks list.List[adapter.RuleSetUpdateCallback]
	cbCount   int
}

func newCountingRuleSet(t testing.TB, tag, ruleJSON string) *countingRuleSet {
	t.Helper()
	rs := &countingRuleSet{name: tag}
	rs.setRuleJSON(t, ruleJSON)
	return rs
}

func (s *countingRuleSet) setRuleJSON(t testing.TB, ruleJSON string) {
	t.Helper()
	var config option.RuleSet
	require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"type":"inline","tag":"`+s.name+`","rules":[`+ruleJSON+`]}`), &config))
	local, err := R.NewLocalRuleSet(t.Context(), nil, s.name, config)
	require.NoError(t, err)
	s.access.Lock()
	s.inner = local
	s.access.Unlock()
}

func (s *countingRuleSet) triggerUpdate() {
	s.access.Lock()
	var cbs []adapter.RuleSetUpdateCallback
	for elem := s.callbacks.Front(); elem != nil; elem = elem.Next() {
		cbs = append(cbs, elem.Value)
	}
	s.access.Unlock()
	for _, cb := range cbs {
		cb(s)
	}
}

func (s *countingRuleSet) stats() (refs, callbacks int) {
	s.access.Lock()
	defer s.access.Unlock()
	return s.refs, s.cbCount
}

var _ adapter.RuleSet = (*countingRuleSet)(nil)

func (s *countingRuleSet) Name() string                         { return s.name }
func (s *countingRuleSet) Type() string                         { return C.RuleSetTypeInline }
func (s *countingRuleSet) Format() string                       { return C.RuleSetFormatSource }
func (s *countingRuleSet) UpdatedTime() time.Time               { return time.Time{} }
func (s *countingRuleSet) Update(context.Context) error         { return nil }
func (s *countingRuleSet) StartContext(context.Context, *adapter.HTTPStartContext) error { return nil }
func (s *countingRuleSet) PostStart() error                     { return nil }
func (s *countingRuleSet) Close() error                         { return nil }
func (s *countingRuleSet) RuleCount() uint64 {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return inner.RuleCount()
}
func (s *countingRuleSet) String() string {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return inner.String()
}
func (s *countingRuleSet) Match(metadata *adapter.InboundContext) bool {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return inner.Match(metadata)
}
func (s *countingRuleSet) Metadata() adapter.RuleSetMetadata {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return inner.Metadata()
}
func (s *countingRuleSet) ExtractIPSet() []*netipx.IPSet {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return inner.ExtractIPSet()
}
func (s *countingRuleSet) StaticDestinationPrefixes() ([]netip.Prefix, bool) {
	s.access.Lock()
	inner := s.inner
	s.access.Unlock()
	return R.StaticDestinationPrefixes(inner)
}
func (s *countingRuleSet) IncRef() {
	s.access.Lock()
	s.refs++
	s.access.Unlock()
}
func (s *countingRuleSet) DecRef() {
	s.access.Lock()
	s.refs--
	s.access.Unlock()
}
func (s *countingRuleSet) Cleanup() {}
func (s *countingRuleSet) RegisterCallback(cb adapter.RuleSetUpdateCallback) *list.Element[adapter.RuleSetUpdateCallback] {
	s.access.Lock()
	defer s.access.Unlock()
	s.cbCount++
	return s.callbacks.PushBack(cb)
}
func (s *countingRuleSet) UnregisterCallback(elem *list.Element[adapter.RuleSetUpdateCallback]) {
	s.access.Lock()
	defer s.access.Unlock()
	if elem != nil {
		s.callbacks.Remove(elem)
		s.cbCount--
	}
}

func TestStaticPacketDisabledRuleIsSkipped(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"port":80,"action":"bypass"}`,
		`{"ip_cidr":"203.0.113.0/24","action":"bypass"}`,
		`{"port":443,"action":"reject","method":"drop"}`,
	)
	p := compilePacketPolicy(rules, "in", true, true)
	require.Len(t, p.ports, 4) // TCP+UDP for 80 and 443
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, p.destinations)

	rules[0].ChangeStatus() // disable port 80
	rules[1].ChangeStatus() // disable ip_cidr
	p = compilePacketPolicy(rules, "in", true, true)
	require.Len(t, p.ports, 2)
	for _, port := range p.ports {
		require.EqualValues(t, 443, port.Port)
		require.True(t, port.DropIfSelected)
	}
	require.Empty(t, p.destinations)

	rules[0].ChangeStatus() // re-enable port 80
	p = compilePacketPolicy(rules, "in", true, true)
	require.Len(t, p.ports, 4)
}

func TestStaticPacketDisabledAndReenabledDynamicBarrier(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"port":80,"action":"bypass"}`,
		`{"action":"sniff"}`,
		`{"port":443,"action":"reject","method":"drop"}`,
		`{"port":8080,"action":"bypass"}`,
	)
	portsOf := func(p packetPolicy) []uint16 {
		seen := make(map[uint16]bool)
		var out []uint16
		for _, entry := range p.ports {
			if !seen[entry.Port] {
				seen[entry.Port] = true
				out = append(out, entry.Port)
			}
		}
		return out
	}

	// All enabled -> only A (80)
	require.Equal(t, []uint16{80}, portsOf(compilePacketPolicy(rules, "in", true, false)))

	// Disable B (sniff) -> A (80), C (443), D (8080)
	rules[1].ChangeStatus()
	require.Equal(t, []uint16{80, 443, 8080}, portsOf(compilePacketPolicy(rules, "in", true, false)))

	// Also disable C (443 drop) -> A (80), D (8080)
	rules[2].ChangeStatus()
	require.Equal(t, []uint16{80, 8080}, portsOf(compilePacketPolicy(rules, "in", true, false)))

	// Re-enable B (sniff) -> withdraws D, leaving only A (80)
	rules[1].ChangeStatus()
	require.Equal(t, []uint16{80}, portsOf(compilePacketPolicy(rules, "in", true, false)))

	// Disable A (80) and B (sniff), re-enable C (443) -> C (443), D (8080)
	rules[0].ChangeStatus()
	rules[1].ChangeStatus()
	rules[2].ChangeStatus()
	require.Equal(t, []uint16{443, 8080}, portsOf(compilePacketPolicy(rules, "in", true, false)))
}

func TestStaticPacketTogglePreservesPortOrderAndCgroupDropShadow(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"network":"udp","port":443,"action":"reject","method":"drop"}`,
		`{"network":"udp","port":443,"action":"bypass"}`,
	)

	// Drop enabled -> TC sees drop, cgroup skips drop AND shadows later bypass.
	p := compilePacketPolicy(rules, "in", false, true)
	var tcScope, cgroupScope commonEBPF.ActionScope
	p.apply(&tcScope, false, true)
	p.apply(&cgroupScope, false, false)
	require.Len(t, tcScope.DestinationPort, 1)
	require.True(t, tcScope.DestinationPort[0].DropIfSelected)
	require.Empty(t, cgroupScope.DestinationPort)

	// Disable drop rule -> both TC and cgroup now offload port 443 bypass.
	rules[0].ChangeStatus()
	p = compilePacketPolicy(rules, "in", false, true)
	tcScope, cgroupScope = commonEBPF.ActionScope{}, commonEBPF.ActionScope{}
	p.apply(&tcScope, false, true)
	p.apply(&cgroupScope, false, false)
	require.Len(t, tcScope.DestinationPort, 1)
	require.False(t, tcScope.DestinationPort[0].DropIfSelected)
	require.Equal(t, commonEBPF.DecisionPass, tcScope.DestinationPort[0].Action)
	require.Len(t, cgroupScope.DestinationPort, 1)
	require.Equal(t, commonEBPF.DecisionPass, cgroupScope.DestinationPort[0].Action)

	// Re-enable drop rule -> shadow and drop precedence restored.
	rules[0].ChangeStatus()
	p = compilePacketPolicy(rules, "in", false, true)
	tcScope, cgroupScope = commonEBPF.ActionScope{}, commonEBPF.ActionScope{}
	p.apply(&tcScope, false, true)
	p.apply(&cgroupScope, false, false)
	require.Len(t, tcScope.DestinationPort, 1)
	require.True(t, tcScope.DestinationPort[0].DropIfSelected)
	require.Empty(t, cgroupScope.DestinationPort)
}

func TestStaticPacketDynamicRuleSetOwnershipAndBarrier(t *testing.T) {
	// X is both explicit and routed (with a domain rule so ExtractIPSet extracts
	// its IP CIDR while StaticDestinationPrefixes would see it as non-pure,
	// proving explicit semantics win!).
	setX := newCountingRuleSet(t, "set-x", `{"ip_cidr":"198.51.100.0/24","domain":"example.com"}`)
	setY := newCountingRuleSet(t, "set-y", `{"ip_cidr":"203.0.113.0/24"}`)
	router := newDynamicPolicyTestRouter(t, map[string]adapter.RuleSet{
		"set-x": setX,
		"set-y": setY,
	},
		`{"rule_set":"set-x","action":"bypass"}`,
		`{"action":"sniff"}`,
		`{"rule_set":"set-y","action":"bypass"}`,
	)
	// Start with sniff disabled so both set-x and set-y are in the prefix.
	router.rules[1].ChangeStatus()
	// Route RuleSetItem.Start() already holds 1 independent reference on each set.
	baseRefsX, _ := setX.stats()
	baseRefsY, _ := setY.stats()
	require.Equal(t, 1, baseRefsX)
	require.Equal(t, 1, baseRefsY)

	inbound := &Inbound{
		router:     router,
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		enableTCP:  true,
		enableUDP:  true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.localBypassRules.explicitRuleSets = []adapter.RuleSet{setX}

	inbound.startPolicySubscriptions()
	t.Cleanup(func() { inbound.stopPolicySubscriptions() })
	require.Equal(t, 1, router.callbackCount())

	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)

	refsX, cbsX := setX.stats()
	refsY, cbsY := setY.stats()
	require.Equal(t, baseRefsX+1, refsX)
	require.Equal(t, 1, cbsX)
	require.Equal(t, baseRefsY+1, refsY)
	require.Equal(t, 1, cbsY)
	// Both X (explicit ExtractIPSet) and Y (routed StaticDestinationPrefixes) present.
	require.Len(t, inbound.localBypassRules.policy, 2)

	// Disable routed rule for set-x -> explicit ownership retains set-x.
	router.rules[0].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	refsX, cbsX = setX.stats()
	require.Equal(t, baseRefsX+1, refsX)
	require.Equal(t, 1, cbsX)
	require.Len(t, inbound.localBypassRules.policy, 2)

	// Re-enable sniff barrier -> set-y leaves ordered prefix and is unsubscribed!
	router.rules[1].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	refsX, cbsX = setX.stats()
	refsY, cbsY = setY.stats()
	require.Equal(t, baseRefsX+1, refsX)
	require.Equal(t, 1, cbsX)
	require.Equal(t, baseRefsY, refsY)
	require.Equal(t, 0, cbsY)
	require.Len(t, inbound.localBypassRules.policy, 1)
	require.Equal(t, "198.51.100.0/24", inbound.localBypassRules.policy[0].Prefix.String())

	// Disable sniff barrier again -> set-y is re-subscribed dynamically!
	router.rules[1].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	refsY, cbsY = setY.stats()
	require.Equal(t, baseRefsY+1, refsY)
	require.Equal(t, 1, cbsY)
	require.Len(t, inbound.localBypassRules.policy, 2)

	// Update set-y to non-pure (adds domain) -> CIDRs withdrawn, subscription RETAINED!
	setY.setRuleJSON(t, `{"ip_cidr":"203.0.113.0/24","domain":"example.org"}`)
	setY.triggerUpdate()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	refsY, cbsY = setY.stats()
	require.Equal(t, baseRefsY+1, refsY)
	require.Equal(t, 1, cbsY)
	require.Len(t, inbound.localBypassRules.policy, 1)

	// Update set-y back to pure CIDR -> callback triggers and re-offloads CIDR!
	setY.setRuleJSON(t, `{"ip_cidr":"2001:db8::/32"}`)
	setY.triggerUpdate()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	require.Len(t, inbound.localBypassRules.policy, 2)

	// Stop releases all eBPF refs and callbacks cleanly back to router baseline.
	inbound.stopPolicySubscriptions()
	require.Equal(t, 0, router.callbackCount())
	refsX, cbsX = setX.stats()
	refsY, cbsY = setY.stats()
	require.Equal(t, baseRefsX, refsX)
	require.Equal(t, 0, cbsX)
	require.Equal(t, baseRefsY, refsY)
	require.Equal(t, 0, cbsY)
}

func TestStaticPacketDynamicRuleSetRollbackOnBackendFailure(t *testing.T) {
	setY := newCountingRuleSet(t, "set-y", `{"ip_cidr":"203.0.113.0/24"}`)
	router := newDynamicPolicyTestRouter(t, map[string]adapter.RuleSet{"set-y": setY},
		`{"rule_set":"set-y","action":"bypass"}`,
	)
	// Initially disabled so set-y is not subscribed at startup.
	router.rules[0].ChangeStatus()
	baseRefsY, _ := setY.stats()
	require.Equal(t, 1, baseRefsY)

	inbound := &Inbound{
		router:     router,
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		enableTCP:  true,
		enableUDP:  true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.startPolicySubscriptions()
	t.Cleanup(func() { inbound.stopPolicySubscriptions() })

	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)
	refs, cbs := setY.stats()
	require.Equal(t, baseRefsY, refs)
	require.Equal(t, 0, cbs)

	// Attach an unusable zero-value TCBackend so UpdatePolicy fails.
	inbound.tcDataPlane = newUnstartedTCRuntime(&commonEBPF.TCBackend{})
	router.rules[0].ChangeStatus() // enable set-y rule
	outcome := inbound.reconcilePolicyLocked(false)
	require.Equal(t, tcSharedRewriteRecoverable, outcome)

	// Newly added subscription MUST be rolled back cleanly!
	refs, cbs = setY.stats()
	require.Equal(t, baseRefsY, refs)
	require.Equal(t, 0, cbs)
	require.EqualValues(t, 1, inbound.localBypassRules.policyVersion)
	require.EqualValues(t, 2, inbound.localBypassRules.expectedVersion)
	require.True(t, inbound.localBypassRules.needsRetry)
}

func TestStaticPacketFakeIPAfterInitiallyDisabledRule(t *testing.T) {
	router := newDynamicPolicyTestRouter(t, nil, `{"port":443,"action":"bypass"}`)
	router.rules[0].ChangeStatus() // disabled at startup

	inbound := &Inbound{
		router:           router,
		logger:           log.NewNOPFactory().Logger(),
		dataPlanes:       newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		localDNSMode:     dnsModeHijack,
		fakeIPIPv4Prefix: netip.MustParsePrefix("198.18.0.0/15"),
		enableTCP:        true,
		enableUDP:        true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.startPolicySubscriptions()
	t.Cleanup(func() { inbound.stopPolicySubscriptions() })

	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)
	require.Empty(t, inbound.localBypassRules.confirmedFingerprint.force)
	require.False(t, inbound.needsLPMPolicy())

	// Enable port 443 bypass -> FakeIP force-intercept MUST activate in same snapshot!
	router.rules[0].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}, inbound.localBypassRules.confirmedFingerprint.force)
	require.True(t, inbound.needsLPMPolicy())

	// Disable port 443 bypass again -> FakeIP force-intercept cleanly withdrawn!
	router.rules[0].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	require.Empty(t, inbound.localBypassRules.confirmedFingerprint.force)
	require.False(t, inbound.needsLPMPolicy())
}

func TestStaticPacketMACGuardAndDynamicEnable(t *testing.T) {
	macRule := `{"source_mac_address":"02:00:00:00:00:01","action":"bypass"}`

	t.Run("raw-ip TC shared without explicit MAC strips dynamic route MAC", func(t *testing.T) {
		router := newDynamicPolicyTestRouter(t, nil, macRule)
		router.rules[0].ChangeStatus() // initially disabled

		inbound := &Inbound{
			router:     router,
			logger:     log.NewNOPFactory().Logger(),
			dataPlanes: newDataPlanePlan(false, "", true, sharedDataPlaneSocketAssign),
			enableTCP:  true,
			enableUDP:  true,
			inboundWorkers: inboundWorkers{
				policyWake: make(chan struct{}, 1),
			},
		}
		inbound.startPolicySubscriptions()
		t.Cleanup(func() { inbound.stopPolicySubscriptions() })

		plan, err := inbound.prepareInitialPolicyLocked()
		require.NoError(t, err)
		inbound.commitInitialPolicyCandidateLocked(plan)
		require.Empty(t, inbound.sharedBypassRules.confirmedFingerprint.excludeMAC)

		// Enable MAC rule -> guard MUST keep excludeMAC empty on raw-IP-capable TC shared!
		router.rules[0].ChangeStatus()
		require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
		require.Empty(t, inbound.sharedBypassRules.confirmedFingerprint.excludeMAC)
		require.Empty(t, inbound.preMatch.sourceMAC)
	})

	t.Run("shared packet_rewrite offloads dynamic route MAC after initially disabled", func(t *testing.T) {
		router := newDynamicPolicyTestRouter(t, nil, macRule)
		router.rules[0].ChangeStatus() // initially disabled

		inbound := &Inbound{
			router:     router,
			logger:     log.NewNOPFactory().Logger(),
			dataPlanes: newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite),
			enableTCP:  true,
			enableUDP:  true,
			inboundWorkers: inboundWorkers{
				policyWake: make(chan struct{}, 1),
			},
		}
		inbound.startPolicySubscriptions()
		t.Cleanup(func() { inbound.stopPolicySubscriptions() })

		plan, err := inbound.prepareInitialPolicyLocked()
		require.NoError(t, err)
		inbound.commitInitialPolicyCandidateLocked(plan)
		require.Empty(t, inbound.sharedBypassRules.confirmedFingerprint.excludeMAC)

		// Enable MAC rule -> Ethernet-guaranteed shared packet_rewrite offloads MAC!
		router.rules[0].ChangeStatus()
		require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
		require.Equal(t, []commonEBPF.MACAddress{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}}, inbound.sharedBypassRules.confirmedFingerprint.excludeMAC)
	})
}

func TestSharedBypassFlowCacheCapacityPreservedForDisabledStaticRule(t *testing.T) {
	router := newDynamicPolicyTestRouter(t, nil,
		`{"action":"sniff"}`,
		`{"ip_cidr":"203.0.113.0/24","action":"bypass"}`,
	)
	router.rules[1].ChangeStatus() // disabled AND behind sniff barrier

	inbound := &Inbound{
		router:              router,
		dataPlanes:          newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite),
		sharedBypassPrivate: false,
		udpTimeout:          time.Minute,
		enableTCP:           true,
		enableUDP:           true,
	}
	shared := newSharedRewrite(inbound, option.EBPFSharedOptions{})
	t.Cleanup(func() { _ = shared.Close() })
	require.Greater(t, shared.mapCapacity.Bypass, uint32(1), "must keep full LRU bypass capacity when a static bypass route rule can be enabled at runtime")

	// With no static bypass rules and no explicit selectors, capacity still shrinks to 1.
	emptyRouter := newDynamicPolicyTestRouter(t, nil, `{"domain_suffix":"example.com","action":"route","outbound":"proxy"}`)
	inboundNoStatic := &Inbound{
		router:              emptyRouter,
		dataPlanes:          newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite),
		sharedBypassPrivate: false,
		udpTimeout:          time.Minute,
		enableTCP:           true,
		enableUDP:           true,
	}
	sharedCompact := newSharedRewrite(inboundNoStatic, option.EBPFSharedOptions{})
	t.Cleanup(func() { _ = sharedCompact.Close() })
	require.EqualValues(t, 1, sharedCompact.mapCapacity.Bypass)
}

func TestPolicyLateSharedBackendUsesConfirmedSnapshot(t *testing.T) {
	router := newDynamicPolicyTestRouter(t, nil, `{"port":8443,"action":"bypass"}`)
	router.rules[0].ChangeStatus() // initially disabled

	inbound := &Inbound{
		router:     router,
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite),
		enableTCP:  true,
		enableUDP:  true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.startPolicySubscriptions()
	t.Cleanup(func() { inbound.stopPolicySubscriptions() })

	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)
	initial := inbound.currentCompiledPolicy()

	// Toggle rule BEFORE any shared backend exists (simulating waiting for shared interface).
	router.rules[0].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	updated := inbound.currentCompiledPolicy()
	require.False(t, reflect.DeepEqual(initial, updated), "confirmed CompiledPolicy must reflect dynamic rule change before delayed shared backend is created")
	require.EqualValues(t, 2, inbound.sharedBypassRules.policyVersion)
}

func TestPolicyUpdateConcurrentCloseNoDeadlock(t *testing.T) {
	setY := newCountingRuleSet(t, "set-y", `{"ip_cidr":"203.0.113.0/24"}`)
	router := newDynamicPolicyTestRouter(t, map[string]adapter.RuleSet{"set-y": setY},
		`{"port":8080,"action":"bypass"}`,
		`{"rule_set":"set-y","action":"bypass"}`,
	)
	inbound := &Inbound{
		ctx:        t.Context(),
		router:     router,
		logger:     log.NewNOPFactory().Logger(),
		dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		enableTCP:  true,
		enableUDP:  true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.startPolicySubscriptions()
	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)

	ctx, cancel := context.WithCancel(t.Context())
	updates := make(chan struct{}, 1)
	loopDone := make(chan struct{})
	var runs atomic.Int64
	go func() {
		defer close(loopDone)
		runTCInterfaceUpdateLoopWithPolicy(ctx, updates, inbound.policyWake, 0, nil, func(ctx context.Context) tcUpdateOutcome {
			return tcUpdateOutcome{sharedRewrite: tcSharedRewriteSettled, general: tcSharedRewriteSettled, bypassRuleSet: tcSharedRewriteSettled}
		}, func(ctx context.Context) tcSharedRewriteOutcome {
			runs.Add(1)
			return inbound.reconcilePolicyUpdate(ctx)
		}, nil)
	}()

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			router.rules[0].ChangeStatus()
			router.rules[1].ChangeStatus()
		}
	})
	wg.Go(func() {
		for range 20 {
			setY.triggerUpdate()
		}
	})
	// Concurrently stop the monitor and subscriptions while holding lifecycleAccess,
	// proving Close cannot deadlock with the policy update goroutine.
	time.Sleep(5 * time.Millisecond)
	cancel()
	inbound.lifecycleAccess.Lock()
	inbound.stopPolicySubscriptions()
	inbound.lifecycleAccess.Unlock()

	wg.Wait()
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("policy update loop deadlocked on Close")
	}
	refs, cbs := setY.stats()
	require.Equal(t, 1, refs)
	require.Equal(t, 0, cbs)
	require.Equal(t, 0, router.callbackCount())
}

func TestDynamicPolicyLiveTCBackendRuleToggle(t *testing.T) {
	tc := newLoopbackTestTCBackend(t)
	setY := newCountingRuleSet(t, "set-y", `{"ip_cidr":"203.0.113.0/24"}`)
	router := newDynamicPolicyTestRouter(t, map[string]adapter.RuleSet{"set-y": setY},
		`{"port":80,"action":"bypass"}`,
		`{"action":"sniff"}`,
		`{"port":443,"action":"reject","method":"drop"}`,
		`{"rule_set":"set-y","action":"bypass"}`,
	)
	baseRefsY, _ := setY.stats()
	require.Equal(t, 1, baseRefsY)

	inbound := &Inbound{
		router:           router,
		logger:           log.NewNOPFactory().Logger(),
		dataPlanes:       newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		localDNSMode:     dnsModeHijack,
		fakeIPIPv4Prefix: netip.MustParsePrefix("198.18.0.0/15"),
		enableTCP:        true,
		enableUDP:        true,
		inboundWorkers: inboundWorkers{
			policyWake: make(chan struct{}, 1),
		},
	}
	inbound.tcDataPlane = newUnstartedTCRuntime(tc)
	inbound.startPolicySubscriptions()
	t.Cleanup(func() { inbound.stopPolicySubscriptions() })

	// Start with all rules disabled so initial policy matches empty TCBackend.
	for _, r := range router.rules {
		r.ChangeStatus()
	}
	plan, err := inbound.prepareInitialPolicyLocked()
	require.NoError(t, err)
	inbound.commitInitialPolicyCandidateLocked(plan)
	// Sync TCBackend to initial policy (includes DNS hijack port 53).
	_, err = tc.UpdatePolicy(inbound.currentCompiledPolicy())
	require.NoError(t, err)
	inbound.recordInitialPolicyBackendsLocked()

	// Enable port 80 bypass, port 443 drop, and set-y (sniff stays disabled).
	router.rules[0].ChangeStatus()
	router.rules[2].ChangeStatus()
	router.rules[3].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	require.EqualValues(t, 2, inbound.localBypassRules.policyVersion)
	require.Equal(t, bypassRuleSetBackendVersion{version: 2, known: true}, inbound.localBypassRules.tc)
	// Verify TCBackend actually holds the new compiled policy (re-applying is a no-op).
	changed, err := tc.UpdatePolicy(inbound.currentCompiledPolicy())
	require.NoError(t, err)
	require.False(t, changed, "live TCBackend was not updated to the dynamic policy")

	// Re-enable sniff barrier -> withdraws port 443 drop and set-y!
	router.rules[1].ChangeStatus()
	require.Equal(t, tcSharedRewriteSettled, inbound.reconcilePolicyLocked(false))
	require.EqualValues(t, 3, inbound.localBypassRules.policyVersion)
	require.Empty(t, inbound.localBypassRules.policy)
	refsY, cbsY := setY.stats()
	require.Equal(t, baseRefsY, refsY)
	require.Equal(t, 0, cbsY)
	changed, err = tc.UpdatePolicy(inbound.currentCompiledPolicy())
	require.NoError(t, err)
	require.False(t, changed, "live TCBackend was not updated after barrier re-enable")
}
