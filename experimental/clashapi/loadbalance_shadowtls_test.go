package clashapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	providerAdapter "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestClashAPILoadBalanceExcludesProviderShadowTLS(t *testing.T) {
	t.Parallel()
	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	history := urltest.NewHistoryStorage()
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outReg := outbound.NewRegistry()
	outbound.Register[option.DialerOptions](outReg, C.TypeShadowsocks, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.DialerOptions) (adapter.Outbound, error) {
		return &clashAPIShadowTLSStub{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowsocks, tag, []string{N.NetworkTCP}, opts)}, nil
	})
	outbound.Register[option.DialerOptions](outReg, C.TypeShadowTLS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.DialerOptions) (adapter.Outbound, error) {
		return &clashAPIShadowTLSStub{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowTLS, tag, []string{N.NetworkTCP}, opts)}, nil
	})
	group.RegisterLoadBalance(outReg)

	outMgr := outbound.NewManager(outReg, endpoint.NewRegistry(), option.OutboundReference{})
	provMgr := &clashAPIProviderMgrStub{providers: make(map[string]adapter.Provider)}

	ctx := t.Context()
	ctx = service.ContextWithPtr(ctx, history)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.ProviderManager](ctx, provMgr)

	p := providerAdapter.NewAdapter(ctx, nil, outMgr, factory, logger, "sub", C.ProviderTypeLocal, option.ProviderHealthCheckOptions{
		URL:     probeServer.URL,
		Timeout: badoption.Duration(2 * time.Second),
	})
	provWrapper := &clashAPITestProvider{Adapter: &p}
	provMgr.providers["sub"] = provWrapper
	provMgr.list = []adapter.Provider{provWrapper}

	outMgr.RegisterCompatible(&clashAPIShadowTLSStub{
		Adapter: outbound.NewAdapter(C.TypeDirect, "Compatible", []string{N.NetworkTCP, N.NetworkUDP}, nil),
	})
	require.NoError(t, outMgr.Create(ctx, nil, logger, "lb", C.TypeLoadBalance, &option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Providers: []string{"sub"}},
		URL:               probeServer.URL,
		Interval:          badoption.Duration(time.Minute),
	}))
	require.NoError(t, outMgr.Initialize(func() (adapter.Outbound, error) {
		return &clashAPIShadowTLSStub{Adapter: outbound.NewAdapter(C.TypeDirect, "direct", []string{N.NetworkTCP}, nil)}, nil
	}))
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })
	require.NoError(t, p.UpdateNodes([]option.Outbound{
		{Type: C.TypeShadowsocks, Tag: "hk", Options: &option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}},
		{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &option.DialerOptions{}},
	}, nil))
	p.UpdateGroups()

	server := &Server{
		ctx:            ctx,
		logger:         logger,
		outbound:       outMgr,
		provider:       provMgr,
		urlTestHistory: history,
	}

	groupsRec := httptest.NewRecorder()
	groupRouter(server).ServeHTTP(groupsRec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusOK, groupsRec.Code)
	var groupsResp struct {
		Proxies []struct {
			Name string   `json:"name"`
			All  []string `json:"all"`
		} `json:"proxies"`
	}
	require.NoError(t, json.Unmarshal(groupsRec.Body.Bytes(), &groupsResp))
	require.Len(t, groupsResp.Proxies, 1)
	require.Equal(t, "lb", groupsResp.Proxies[0].Name)
	require.Equal(t, []string{"sub/hk"}, groupsResp.Proxies[0].All)
}
