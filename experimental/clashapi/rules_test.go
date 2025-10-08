package clashapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestRuleRouterToggleRouteAndDNSRules(t *testing.T) {
	ctx := t.Context()
	logFactory := log.NewNOPFactory()
	routeRuleOpts := []option.Rule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Port: []uint16{443}},
				RuleAction:     option.RuleAction{Action: C.RuleActionTypeBypass},
			},
		},
	}
	dnsRuleOpts := []option.DNSRule{
		{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{Domain: []string{"example.com"}},
				DNSRuleAction:     option.DNSRuleAction{Action: C.RuleActionTypeReject},
			},
		},
	}

	dnsOpts := option.DNSOptions{RawDNSOptions: option.RawDNSOptions{Rules: dnsRuleOpts}}
	router := route.NewRouter(ctx, logFactory, option.RouteOptions{Rules: routeRuleOpts}, dnsOpts, nil)
	ctx = service.ContextWith[adapter.Router](ctx, router)
	require.NoError(t, router.Initialize(routeRuleOpts, nil))

	dnsRouter, err := dns.NewRouter(ctx, logFactory, dnsOpts)
	require.NoError(t, err)
	require.NoError(t, dnsRouter.Initialize(dnsRuleOpts))
	scope := adapter.NewScope(ctx, logFactory.Logger())
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, scope.Start("dns", dnsRouter, adapter.StartStateInitialize))
	require.NoError(t, scope.Start("dns", dnsRouter, adapter.StartStateStart))

	var routeCallbacks atomic.Int32
	unregister := router.RegisterRuleStatusCallback(func() {
		routeCallbacks.Add(1)
	})
	defer unregister()

	handler := ruleRouter(router, dnsRouter)
	routeRule := router.Rules()[0]
	dnsRule := dnsRouter.Rules()[0]

	// PUT route rule UUID returns 204, flips Disabled(), and triggers RouteRuleStatusSource.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/"+routeRule.UUID(), nil)
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.True(t, routeRule.Disabled())
	require.EqualValues(t, 1, routeCallbacks.Load())

	// PUT DNS rule UUID returns 204, flips Disabled(), and does NOT trigger route callback.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/"+dnsRule.UUID(), nil)
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.True(t, dnsRule.Disabled())
	require.EqualValues(t, 1, routeCallbacks.Load())

	// GET / reports both rules with their updated disabled state.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var payload struct {
		Rules []Rule `json:"rules"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload))
	require.Len(t, payload.Rules, 2)
	for _, r := range payload.Rules {
		require.True(t, r.Disabled)
		require.NotEmpty(t, r.UUID)
	}

	// Unknown UUID returns 404.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/nonexistent-uuid", nil)
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)
}
