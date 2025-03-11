package provider_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type shadowTLSProbeNode struct {
	outbound.Adapter
	dials   atomic.Int32
	options nodeOptions
	closes  atomic.Int32
}

func (n *shadowTLSProbeNode) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			n.closes.Add(1)
			return nil
		})
	}
	if stage == adapter.StartStateStart && n.options.Fail {
		return errors.New("probe start failed")
	}
	return nil
}

func (n *shadowTLSProbeNode) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	n.dials.Add(1)
	if !destination.Addr.IsLoopback() {
		return nil, net.ErrClosed
	}
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func (n *shadowTLSProbeNode) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func TestProviderHidesShadowTLSFromOutboundsAndHealthCheck(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(t.Context(), history)
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outReg := outbound.NewRegistry()
	var ssProbe, stlsProbe *shadowTLSProbeNode
	outbound.Register[nodeOptions](outReg, C.TypeShadowsocks, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Outbound, error) {
		n := &shadowTLSProbeNode{
			Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowsocks, tag, []string{"tcp"}, opts.DialerOptions),
			options: opts,
		}
		ssProbe = n
		return n, nil
	})
	outbound.Register[nodeOptions](outReg, C.TypeShadowTLS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Outbound, error) {
		n := &shadowTLSProbeNode{
			Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowTLS, tag, []string{"tcp"}, opts.DialerOptions),
			options: opts,
		}
		stlsProbe = n
		return n, nil
	})

	manager := outbound.NewManager(outReg, endpoint.NewRegistry(), option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("outbound", manager, stage))
	}

	p := provider.NewAdapter(ctx, nil, manager, factory, logger, "sub", C.ProviderTypeLocal, option.ProviderHealthCheckOptions{
		URL:     server.URL,
		Timeout: badoption.Duration(2 * time.Second),
	})
	require.NoError(t, p.Start())

	require.NoError(t, p.UpdateNodes([]option.Outbound{
		{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
		{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{}},
	}, nil))

	// Public provider queries hide shadowtls.
	publicOuts := p.Outbounds()
	require.Len(t, publicOuts, 1)
	require.Equal(t, "sub/hk", publicOuts[0].Tag())
	_, found := p.Outbound("sub/hk")
	require.True(t, found)
	_, found = p.Outbound("sub/hk [shadowtls]")
	require.False(t, found)

	// OutboundManager still registers shadowtls for detour and GLOBAL.
	_, found = manager.Outbound("sub/hk [shadowtls]")
	require.True(t, found)

	// Provider HealthCheck probes only SS and never dials ShadowTLS.
	delays, err := p.HealthCheck(t.Context())
	require.NoError(t, err)
	require.Contains(t, delays, "sub/hk")
	require.NotContains(t, delays, "sub/hk [shadowtls]")
	require.EqualValues(t, 1, ssProbe.dials.Load())
	require.Zero(t, stlsProbe.dials.Load())
	require.NotNil(t, history.LoadURLTestHistory("sub/hk"))
	require.Nil(t, history.LoadURLTestHistory("sub/hk [shadowtls]"))

	// Close still removes and closes shadowtls cleanly.
	require.NoError(t, p.Close())
	_, found = manager.Outbound("sub/hk [shadowtls]")
	require.False(t, found)
	require.EqualValues(t, 1, stlsProbe.closes.Load())
}

func TestProviderShadowTLSV1HotUpdateKeepsUnchangedInstance(t *testing.T) {
	t.Parallel()
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outReg := outbound.NewRegistry()
	shadowsocks.RegisterOutbound(outReg)
	shadowtls.RegisterOutbound(outReg)
	manager := outbound.NewManager(outReg, endpoint.NewRegistry(), option.OutboundReference{})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, manager)
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("outbound", manager, stage))
	}

	p := provider.NewAdapter(ctx, nil, manager, factory, logger, "sub", C.ProviderTypeLocal, option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	makeOpts := func() []option.Outbound {
		return []option.Outbound{
			{
				Type: C.TypeShadowsocks,
				Tag:  "v1-node",
				Options: &option.ShadowsocksOutboundOptions{
					Method:        "aes-128-gcm",
					Password:      "pw",
					DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/v1-node [shadowtls]"}},
				},
			},
			{
				Type: C.TypeShadowTLS,
				Tag:  "v1-node [shadowtls]",
				Options: &option.ShadowTLSOutboundOptions{
					ServerOptions: option.ServerOptions{Server: "192.0.2.1", ServerPort: 443},
					Version:       1,
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
						TLS: &option.OutboundTLSOptions{
							Enabled:    true,
							ServerName: "v1.example.com",
						},
					},
				},
			},
		}
	}

	require.NoError(t, p.UpdateNodes(makeOpts(), nil))
	ss1, ok := manager.Outbound("sub/v1-node")
	require.True(t, ok)
	st1, ok := manager.Outbound("sub/v1-node [shadowtls]")
	require.True(t, ok)

	// Re-applying identical v1 config must keep the exact same ShadowTLS instance.
	require.NoError(t, p.UpdateNodes(makeOpts(), nil))
	ss2, _ := manager.Outbound("sub/v1-node")
	st2, _ := manager.Outbound("sub/v1-node [shadowtls]")
	require.Same(t, ss1, ss2)
	require.Same(t, st1, st2)
}

func TestProviderShadowTLSPairedFailureProtection(t *testing.T) {
	t.Parallel()
	newEnv := func(t *testing.T) (context.Context, *outbound.Manager, *provider.Adapter) {
		t.Helper()
		ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
		factory := log.NewNOPFactory()
		logger := factory.Logger()
		outReg := outbound.NewRegistry()
		outbound.Register[nodeOptions](outReg, C.TypeShadowsocks, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Outbound, error) {
			return &shadowTLSProbeNode{
				Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowsocks, tag, []string{"tcp"}, opts.DialerOptions),
				options: opts,
			}, nil
		})
		outbound.Register[nodeOptions](outReg, C.TypeShadowTLS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Outbound, error) {
			return &shadowTLSProbeNode{
				Adapter: outbound.NewAdapterWithDialerOptions(C.TypeShadowTLS, tag, []string{"tcp"}, opts.DialerOptions),
				options: opts,
			}, nil
		})
		manager := outbound.NewManager(outReg, endpoint.NewRegistry(), option.OutboundReference{})
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { require.NoError(t, scope.Close()) })
		for _, stage := range adapter.ListStartStages {
			require.NoError(t, scope.Start("outbound", manager, stage))
		}
		p := provider.NewAdapter(ctx, nil, manager, factory, logger, "sub", C.ProviderTypeLocal, option.ProviderHealthCheckOptions{})
		require.NoError(t, p.Start())
		t.Cleanup(func() { require.NoError(t, p.Close()) })
		return ctx, manager, &p
	}

	t.Run("helper failure prevents dangling primary outbound", func(t *testing.T) {
		_, manager, p := newEnv(t)
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{Fail: true}},
		}, nil)
		require.Error(t, err)
		_, ok := manager.Outbound("sub/a [shadowtls]")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/a")
		require.False(t, ok)
	})

	t.Run("static tag conflict on helper prevents primary borrowing static outbound", func(t *testing.T) {
		ctx, manager, p := newEnv(t)
		require.NoError(t, manager.Create(ctx, nil, log.NewNOPFactory().Logger(), "sub/a [shadowtls]", C.TypeShadowsocks, &nodeOptions{}))
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{}},
		}, nil)
		require.Error(t, err)
		_, ok := manager.Outbound("sub/a")
		require.False(t, ok)
	})

	t.Run("primary failure cleans up newly created orphaned shadowtls helper", func(t *testing.T) {
		_, manager, p := newEnv(t)
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{}},
		}, nil)
		require.Error(t, err)
		_, ok := manager.Outbound("sub/a")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/a [shadowtls]")
		require.False(t, ok)
	})

	t.Run("failed primary update retains old helper and cleans up unused new helper", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/old-helper"}}}},
			{Type: C.TypeShadowTLS, Tag: "old-helper", Options: &nodeOptions{Revision: 1}},
		}, nil))
		oldSS, _ := manager.Outbound("sub/a")
		oldHelper, _ := manager.Outbound("sub/old-helper")

		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 2, Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/new-helper"}}}},
			{Type: C.TypeShadowTLS, Tag: "new-helper", Options: &nodeOptions{Revision: 2}},
		}, nil)
		require.Error(t, err)

		curSS, ok := manager.Outbound("sub/a")
		require.True(t, ok)
		require.Same(t, oldSS, curSS)
		curOldHelper, ok := manager.Outbound("sub/old-helper")
		require.True(t, ok)
		require.Same(t, oldHelper, curOldHelper)
		_, ok = manager.Outbound("sub/new-helper")
		require.False(t, ok)
	})

	t.Run("same-tag primary failure rolls back helper while sibling updates cleanly", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 1}},
		}, nil))
		oldA, _ := manager.Outbound("sub/a")

		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 2, Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 2}},
		}, nil)
		require.Error(t, err)

		curA, ok := manager.Outbound("sub/a")
		require.True(t, ok)
		require.Same(t, oldA, curA)
		curAHelper, ok := manager.Outbound("sub/a [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 1, curAHelper.(*shadowTLSProbeNode).options.Revision, "same-tag helper must roll back to previous config when primary fails")

		// Independent sibling b still updated cleanly to revision 2.
		curB, ok := manager.Outbound("sub/b")
		require.True(t, ok)
		require.Equal(t, 2, curB.(*shadowTLSProbeNode).options.Revision)
		curBHelper, ok := manager.Outbound("sub/b [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 2, curBHelper.(*shadowTLSProbeNode).options.Revision)
	})

	t.Run("same-tag helper failure prevents publishing new primary while sibling updates cleanly", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 1}},
		}, nil))
		oldA, _ := manager.Outbound("sub/a")
		oldAHelper, _ := manager.Outbound("sub/a [shadowtls]")

		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "a", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/a [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "a [shadowtls]", Options: &nodeOptions{Revision: 2, Fail: true}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 2}},
		}, nil)
		require.Error(t, err)

		curA, ok := manager.Outbound("sub/a")
		require.True(t, ok)
		require.Same(t, oldA, curA)
		require.Equal(t, 1, curA.(*shadowTLSProbeNode).options.Revision)
		curAHelper, ok := manager.Outbound("sub/a [shadowtls]")
		require.True(t, ok)
		require.Same(t, oldAHelper, curAHelper)
		require.Equal(t, 1, curAHelper.(*shadowTLSProbeNode).options.Revision)

		curB, ok := manager.Outbound("sub/b")
		require.True(t, ok)
		require.Equal(t, 2, curB.(*shadowTLSProbeNode).options.Revision)
		curBHelper, ok := manager.Outbound("sub/b [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 2, curBHelper.(*shadowTLSProbeNode).options.Revision)
	})

	t.Run("standalone native shadowtls is not pruned on initial load or failed new consumer", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "standalone", Options: &nodeOptions{Revision: 1}},
		}, nil))
		origStandalone, ok := manager.Outbound("sub/standalone")
		require.True(t, ok)
		require.Empty(t, p.Outbounds())

		// Adding a failing SS consumer referencing the existing standalone shadowtls must NOT delete it.
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "standalone", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "bad-ss", Options: &nodeOptions{Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/standalone"}}}},
		}, nil)
		require.Error(t, err)
		curStandalone, ok := manager.Outbound("sub/standalone")
		require.True(t, ok)
		require.Same(t, origStandalone, curStandalone)
		_, ok = manager.Outbound("sub/bad-ss")
		require.False(t, ok)
	})

	t.Run("standalone native shadowtls chain preserves transitive dependency when new consumer fails", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "st-mid", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/st-root"}}}},
			{Type: C.TypeShadowTLS, Tag: "st-root", Options: &nodeOptions{Revision: 1}},
		}, nil))
		origMid, ok := manager.Outbound("sub/st-mid")
		require.True(t, ok)
		origRoot, ok := manager.Outbound("sub/st-root")
		require.True(t, ok)

		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "st-mid", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/st-root"}}}},
			{Type: C.TypeShadowTLS, Tag: "st-root", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "bad-ss", Options: &nodeOptions{Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/st-mid"}}}},
		}, nil)
		require.Error(t, err)
		curMid, ok := manager.Outbound("sub/st-mid")
		require.True(t, ok)
		require.Same(t, origMid, curMid)
		curRoot, ok := manager.Outbound("sub/st-root")
		require.True(t, ok)
		require.Same(t, origRoot, curRoot)
		_, ok = manager.Outbound("sub/bad-ss")
		require.False(t, ok)
	})

	t.Run("same-tag primary failure when old dialer-proxy relay was removed avoids dangling rollback", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "relay", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/relay"}}}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil))

		// New subscription removes relay, drops dialer-proxy from hk [shadowtls], and breaks hk, while updating b cleanly.
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 2, Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil)
		require.Error(t, err)

		// No dangling rollback to deleted sub/relay and no mixed old-hk/new-helper pair.
		_, ok := manager.Outbound("sub/relay")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/hk")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/hk [shadowtls]")
		require.False(t, ok)

		// Independent sibling b still updated cleanly.
		curB, ok := manager.Outbound("sub/b")
		require.True(t, ok)
		require.Equal(t, 2, curB.(*shadowTLSProbeNode).options.Revision)
		curBHelper, ok := manager.Outbound("sub/b [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 2, curBHelper.(*shadowTLSProbeNode).options.Revision)
	})

	t.Run("same-tag helper failure when old dialer-proxy relay was removed avoids dangling retention", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "relay", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/relay"}}}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil))

		// New subscription removes relay and breaks hk [shadowtls] directly, while updating b cleanly.
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 2, Fail: true}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil)
		require.Error(t, err)

		// Retained old helper depended on deleted sub/relay, so the broken pair must be evicted rather than left dangling.
		_, ok := manager.Outbound("sub/relay")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/hk")
		require.False(t, ok)
		_, ok = manager.Outbound("sub/hk [shadowtls]")
		require.False(t, ok)

		// Independent sibling b still updated cleanly.
		curB, ok := manager.Outbound("sub/b")
		require.True(t, ok)
		require.Equal(t, 2, curB.(*shadowTLSProbeNode).options.Revision)
		curBHelper, ok := manager.Outbound("sub/b [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 2, curBHelper.(*shadowTLSProbeNode).options.Revision)
	})

	t.Run("same-tag primary failure when relay reverses detour to primary avoids cycle", func(t *testing.T) {
		_, manager, p := newEnv(t)
		require.NoError(t, p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowsocks, Tag: "relay", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/relay"}}}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 1}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 1, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil))
		oldRelay, _ := manager.Outbound("sub/relay")
		oldHK, _ := manager.Outbound("sub/hk")

		// New subscription reverses relay -> hk while dropping relay from hk [shadowtls] and breaking hk.
		err := p.UpdateNodes([]option.Outbound{
			{Type: C.TypeShadowTLS, Tag: "hk [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "hk", Options: &nodeOptions{Revision: 2, Fail: true, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk [shadowtls]"}}}},
			{Type: C.TypeShadowsocks, Tag: "relay", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/hk"}}}},
			{Type: C.TypeShadowTLS, Tag: "b [shadowtls]", Options: &nodeOptions{Revision: 2}},
			{Type: C.TypeShadowsocks, Tag: "b", Options: &nodeOptions{Revision: 2, DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "sub/b [shadowtls]"}}}},
		}, nil)
		require.Error(t, err)

		// relay retains its rev-1 config (no detour to sub/hk), hk retains rev-1, and hk [shadowtls] rolls back to rev-1 -> sub/relay with zero cycle.
		curRelay, ok := manager.Outbound("sub/relay")
		require.True(t, ok)
		require.Same(t, oldRelay, curRelay)
		require.Empty(t, curRelay.(*shadowTLSProbeNode).options.Detour.Tag)

		curHK, ok := manager.Outbound("sub/hk")
		require.True(t, ok)
		require.Same(t, oldHK, curHK)
		require.Equal(t, "sub/hk [shadowtls]", curHK.(*shadowTLSProbeNode).options.Detour.Tag)

		curHelper, ok := manager.Outbound("sub/hk [shadowtls]")
		require.True(t, ok)
		require.Equal(t, 1, curHelper.(*shadowTLSProbeNode).options.Revision)
		require.Equal(t, "sub/relay", curHelper.(*shadowTLSProbeNode).options.Detour.Tag)

		// Independent sibling b still updated cleanly.
		curB, ok := manager.Outbound("sub/b")
		require.True(t, ok)
		require.Equal(t, 2, curB.(*shadowTLSProbeNode).options.Revision)
	})
}
