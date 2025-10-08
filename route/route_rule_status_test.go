package route

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestDisabledRuleFallsThroughPreMatchAndMatch(t *testing.T) {
	router, metadata := newPreMatchQUICRouter(t, time.Minute)
	router.outbound = &testL3OutboundManager{outbounds: map[string]adapter.Outbound{}}
	disabled := &preMatchQUICRule{action: &R.RuleActionRoute{Outbound: "disabled"}, disabled: true}
	bypass := &preMatchQUICRule{action: &R.RuleActionBypass{}}
	next := &preMatchQUICRule{action: &R.RuleActionRoute{Outbound: "next"}}
	router.rules = []adapter.Rule{disabled, bypass, next}
	require.Equal(t, adapter.PreMatchBypass, router.PreMatch(metadata, nil).Action)
	matched, _, _, _, _, err := router.matchRule(context.Background(), &metadata, nil, nil)
	require.NoError(t, err)
	require.Same(t, next, matched)
}

func TestDisabledRuleReferenceReachability(t *testing.T) {
	runtime := []*preMatchQUICRule{{disabled: true}, {}}
	routeOptions := []option.Rule{}
	dnsOptions := []option.DNSRule{}
	for _, tag := range []string{"disabled", "fallback"} {
		routeOptions = append(routeOptions, option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RuleAction: option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: tag}}}}})
		dnsOptions = append(dnsOptions, option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{DNSRuleAction: option.DNSRuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.DNSRouteActionOptions{Server: tag}}}})
	}
	manager := &testL3OutboundManager{outbounds: map[string]adapter.Outbound{}}
	var outbounds, transports []string
	require.True(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", manager, &outbounds, &transports))
	require.Equal(t, []string{"fallback"}, outbounds)
	require.True(t, collectDNSRuleReferences(enabledRuleOptions(dnsOptions, runtime), "", &outbounds, &transports))
	require.Equal(t, []string{"fallback"}, transports)
	runtime[1].disabled = true
	require.False(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", manager, &outbounds, &transports))
	require.False(t, collectDNSRuleReferences(enabledRuleOptions(dnsOptions, runtime), "", &outbounds, &transports))
	runtime[0].disabled = false
	outbounds = nil
	require.True(t, collectRuleReferences(enabledRuleOptions(routeOptions, runtime), "", manager, &outbounds, &transports))
	require.Equal(t, []string{"disabled"}, outbounds)
}

func newTestStatusRouter(t *testing.T, rules []option.Rule) *Router {
	t.Helper()
	ctx := t.Context()
	logFactory := log.NewNOPFactory()
	router := NewRouter(ctx, logFactory, option.RouteOptions{Rules: rules}, option.DNSOptions{}, nil)
	router.ctx = service.ContextWith[adapter.Router](ctx, router)
	require.NoError(t, router.Initialize(rules, nil))
	return router
}

func TestRouteRuleStatusCallback(t *testing.T) {
	router := newTestStatusRouter(t, []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Port: []uint16{443}},
				RuleAction:     option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
		{
			Type: C.RuleTypeLogical,
			LogicalOptions: option.LogicalRule{
				RawLogicalRule: option.RawLogicalRule{
					Mode: C.LogicalTypeOr,
					Rules: []option.Rule{
						{
							Type: C.RuleTypeDefault,
							DefaultOptions: option.DefaultRule{
								RawDefaultRule: option.RawDefaultRule{Port: []uint16{80}},
							},
						},
					},
				},
				RuleAction: option.RuleAction{Action: C.RuleActionTypeReject},
			},
		},
	})

	var calls atomic.Int32
	unregister := router.RegisterRuleStatusCallback(func() {
		calls.Add(1)
	})
	defer unregister()

	for _, r := range router.Rules() {
		r.ChangeStatus()
		require.True(t, r.Disabled())
		r.ChangeStatus()
		require.False(t, r.Disabled())
	}
	require.EqualValues(t, 4, calls.Load())
}

func TestRouteRuleStatusCallbackIgnoresDNS(t *testing.T) {
	router := newTestStatusRouter(t, []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
	})

	var calls atomic.Int32
	unregister := router.RegisterRuleStatusCallback(func() {
		calls.Add(1)
	})
	defer unregister()

	dnsRule, err := R.NewDefaultDNSRule(router.ctx, log.NewNOPFactory().NewLogger("dns"), option.DefaultDNSRule{
		DNSRuleAction: option.DNSRuleAction{Action: C.RuleActionTypeReject},
	}, false)
	require.NoError(t, err)
	dnsRule.ChangeStatus()
	require.True(t, dnsRule.Disabled())
	require.Zero(t, calls.Load())

	router.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, calls.Load())
}

func TestRouteRuleStatusCallbackUnregister(t *testing.T) {
	router := newTestStatusRouter(t, []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
	})
	scope := adapter.NewScope(router.ctx, log.NewNOPFactory().Logger())
	require.NoError(t, router.Start(adapter.StartStateInitialize, scope))

	var calls atomic.Int32
	unregister := router.RegisterRuleStatusCallback(func() {
		calls.Add(1)
	})
	router.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, calls.Load())

	// Idempotent unregister stops future callbacks.
	unregister()
	unregister()
	router.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, calls.Load())

	// Register another callback, then close scope; handlers must be cleared and
	// post-close registrations must be ignored.
	var calls2 atomic.Int32
	_ = router.RegisterRuleStatusCallback(func() {
		calls2.Add(1)
	})
	require.NoError(t, scope.Close())
	router.Rules()[0].ChangeStatus()
	require.Zero(t, calls2.Load())

	var afterCloseCalls atomic.Int32
	noopUnregister := router.RegisterRuleStatusCallback(func() {
		afterCloseCalls.Add(1)
	})
	router.Rules()[0].ChangeStatus()
	require.Zero(t, afterCloseCalls.Load())
	noopUnregister()
}

func TestRouteRuleStatusCallbackIsolation(t *testing.T) {
	rules := []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
	}
	routerA := newTestStatusRouter(t, rules)
	routerB := newTestStatusRouter(t, rules)

	var callsA, callsB atomic.Int32
	defer routerA.RegisterRuleStatusCallback(func() { callsA.Add(1) })()
	defer routerB.RegisterRuleStatusCallback(func() { callsB.Add(1) })()

	routerA.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, callsA.Load())
	require.Zero(t, callsB.Load())

	routerB.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, callsA.Load())
	require.EqualValues(t, 1, callsB.Load())
}

func TestRouteRuleStatusCallbackReentrantUnregister(t *testing.T) {
	router := newTestStatusRouter(t, []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
	})

	var calls atomic.Int32
	var unregister func()
	unregister = router.RegisterRuleStatusCallback(func() {
		calls.Add(1)
		unregister()
	})
	router.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, calls.Load())
	router.Rules()[0].ChangeStatus()
	require.EqualValues(t, 1, calls.Load())
}
