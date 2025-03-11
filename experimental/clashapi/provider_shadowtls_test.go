package clashapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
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
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type clashAPIShadowTLSStub struct {
	outbound.Adapter
	dials atomic.Int32
}

func (s *clashAPIShadowTLSStub) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.dials.Add(1)
	if !destination.Addr.IsLoopback() {
		return nil, net.ErrClosed
	}
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func (s *clashAPIShadowTLSStub) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

type clashAPIProviderMgrStub struct {
	adapter.ProviderManager
	providers map[string]adapter.Provider
	list      []adapter.Provider
}

func (m *clashAPIProviderMgrStub) Providers() []adapter.Provider { return m.list }
func (m *clashAPIProviderMgrStub) Get(tag string) (adapter.Provider, bool) {
	p, ok := m.providers[tag]
	return p, ok
}

func TestClashAPIProviderShadowTLSVisibilityAndGlobalRetention(t *testing.T) {
	t.Parallel()
	var providerHits atomic.Int32
	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/provider" {
			providerHits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	history := urltest.NewHistoryStorage()
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outReg := outbound.NewRegistry()
	var ssStub, stlsStub *clashAPIShadowTLSStub
	outbound.Register[option.DialerOptions](outReg, C.TypeShadowsocks, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.DialerOptions) (adapter.Outbound, error) {
		ssStub = &clashAPIShadowTLSStub{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowsocks, tag, []string{N.NetworkTCP}, opts)}
		return ssStub, nil
	})
	outbound.Register[option.DialerOptions](outReg, C.TypeShadowTLS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.DialerOptions) (adapter.Outbound, error) {
		stlsStub = &clashAPIShadowTLSStub{Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowTLS, tag, []string{N.NetworkTCP}, opts)}
		return stlsStub, nil
	})
	group.RegisterSelector(outReg)
	group.RegisterURLTest(outReg)

	outMgr := outbound.NewManager(outReg, endpoint.NewRegistry(), option.OutboundReference{})
	provMgr := &clashAPIProviderMgrStub{providers: make(map[string]adapter.Provider)}

	ctx := t.Context()
	ctx = service.ContextWithPtr(ctx, history)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.ProviderManager](ctx, provMgr)

	p := providerAdapter.NewAdapter(ctx, nil, outMgr, factory, logger, "sub", C.ProviderTypeLocal, option.ProviderHealthCheckOptions{
		URL:     probeServer.URL + "/provider",
		Timeout: badoption.Duration(2 * time.Second),
	})
	provWrapper := &clashAPITestProvider{Adapter: &p}
	provMgr.providers["sub"] = provWrapper
	provMgr.list = []adapter.Provider{provWrapper}

	outMgr.RegisterCompatible(&clashAPIShadowTLSStub{
		Adapter: outbound.NewAdapter(C.TypeDirect, "Compatible", []string{N.NetworkTCP, N.NetworkUDP}, nil),
	})
	require.NoError(t, outMgr.Create(ctx, nil, logger, "select", C.TypeSelector, &option.SelectorOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Providers: []string{"sub"}},
	}))
	require.NoError(t, outMgr.Create(ctx, nil, logger, "auto", C.TypeURLTest, &option.URLTestOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{Providers: []string{"sub"}},
		URL:               probeServer.URL + "/auto",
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

	// 1. GET /proxies: GLOBAL and proxies map MUST retain shadowtls; Selector/URLTest MUST NOT.
	proxiesRec := httptest.NewRecorder()
	proxyRouter(server, nil).ServeHTTP(proxiesRec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusOK, proxiesRec.Code)
	var proxiesResp struct {
		Proxies map[string]struct {
			Type string   `json:"type"`
			Name string   `json:"name"`
			All  []string `json:"all"`
			Now  string   `json:"now"`
		} `json:"proxies"`
	}
	require.NoError(t, json.Unmarshal(proxiesRec.Body.Bytes(), &proxiesResp))
	require.Contains(t, proxiesResp.Proxies, "sub/hk")
	require.Contains(t, proxiesResp.Proxies, "sub/hk [shadowtls]")
	require.Contains(t, proxiesResp.Proxies["GLOBAL"].All, "sub/hk")
	require.Contains(t, proxiesResp.Proxies["GLOBAL"].All, "sub/hk [shadowtls]")
	require.Equal(t, []string{"sub/hk"}, proxiesResp.Proxies["select"].All)
	require.Equal(t, "sub/hk", proxiesResp.Proxies["select"].Now)
	require.Equal(t, []string{"sub/hk"}, proxiesResp.Proxies["auto"].All)

	// 2. GET /proxies/{escapedShadowTLSTag} still resolves from OutboundManager.
	singleProxyRec := httptest.NewRecorder()
	proxyRouter(server, nil).ServeHTTP(singleProxyRec, httptest.NewRequest(http.MethodGet, "/"+url.PathEscape("sub/hk [shadowtls]"), nil))
	require.Equal(t, http.StatusOK, singleProxyRec.Code)

	// 3. GET /group returns select and auto with only SS and excludes shadowtls.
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
	groupMembers := make(map[string][]string, len(groupsResp.Proxies))
	for _, g := range groupsResp.Proxies {
		groupMembers[g.Name] = g.All
		require.NotContains(t, g.All, "sub/hk [shadowtls]", "group %s must not contain shadowtls", g.Name)
	}
	require.Equal(t, map[string][]string{
		"select": {"sub/hk"},
		"auto":   {"sub/hk"},
	}, groupMembers)

	// 4. GET /providers/proxies hides shadowtls.
	provRec := httptest.NewRecorder()
	proxyProviderRouter(server).ServeHTTP(provRec, httptest.NewRequest(http.MethodGet, "/", nil))
	require.Equal(t, http.StatusOK, provRec.Code)
	var provResp struct {
		Providers map[string]struct {
			Proxies []struct {
				Name string `json:"name"`
			} `json:"proxies"`
		} `json:"providers"`
	}
	require.NoError(t, json.Unmarshal(provRec.Body.Bytes(), &provResp))
	require.Len(t, provResp.Providers["sub"].Proxies, 1)
	require.Equal(t, "sub/hk", provResp.Providers["sub"].Proxies[0].Name)

	// 5. GET /providers/proxies/sub/{escapedShadowTLSTag}/healthcheck returns 404.
	stlsHealthRec := httptest.NewRecorder()
	proxyProviderRouter(server).ServeHTTP(stlsHealthRec, httptest.NewRequest(http.MethodGet, "/sub/"+url.PathEscape("sub/hk [shadowtls]")+"/healthcheck?timeout=1000", nil))
	require.Equal(t, http.StatusNotFound, stlsHealthRec.Code)

	// 6. GET /providers/proxies/sub/healthcheck probes only SS, never ShadowTLS.
	batchHealthRec := httptest.NewRecorder()
	proxyProviderRouter(server).ServeHTTP(batchHealthRec, httptest.NewRequest(http.MethodGet, "/sub/healthcheck", nil))
	require.Equal(t, http.StatusNoContent, batchHealthRec.Code)
	require.EqualValues(t, 1, providerHits.Load())
	require.GreaterOrEqual(t, ssStub.dials.Load(), int32(1))
	require.Zero(t, stlsStub.dials.Load())
}

type clashAPITestProvider struct {
	*providerAdapter.Adapter
}

func (p *clashAPITestProvider) UpdatedAt() time.Time {
	return time.Unix(1700000000, 0)
}
