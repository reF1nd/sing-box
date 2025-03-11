package group

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type typedGroupTestOutbound struct {
	outbound.Adapter
}

func (o *typedGroupTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (o *typedGroupTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

type mockShadowTLSProvider struct {
	adapter.Provider
	tag       string
	outbounds []adapter.Outbound
	callbacks list.List[adapter.ProviderUpdateCallback]
}

func (p *mockShadowTLSProvider) Tag() string {
	return p.tag
}

func (p *mockShadowTLSProvider) Outbounds() []adapter.Outbound {
	return p.outbounds
}

func (p *mockShadowTLSProvider) RegisterCallback(cb adapter.ProviderUpdateCallback) *list.Element[adapter.ProviderUpdateCallback] {
	return p.callbacks.PushBack(cb)
}

func (p *mockShadowTLSProvider) UnregisterCallback(el *list.Element[adapter.ProviderUpdateCallback]) {
	p.callbacks.Remove(el)
}

type mockShadowTLSProviderManager struct {
	adapter.ProviderManager
	providers map[string]adapter.Provider
	order     []adapter.Provider
}

func (m *mockShadowTLSProviderManager) Get(tag string) (adapter.Provider, bool) {
	p, ok := m.providers[tag]
	return p, ok
}

func (m *mockShadowTLSProviderManager) Providers() []adapter.Provider {
	return m.order
}

func TestGroupsExcludeProviderShadowTLSAndKeepStaticOfficialBehavior(t *testing.T) {
	t.Parallel()
	ssNode := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeShadowsocks, "sub/hk", []string{N.NetworkTCP}, []string{"sub/hk [shadowtls]"})}
	snellNode := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeSnell, "sub/jp", []string{N.NetworkTCP, N.NetworkUDP}, []string{"sub/jp [shadowtls]"})}
	stls1 := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "sub/hk [shadowtls]", []string{N.NetworkTCP}, nil)}
	stls2 := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "sub/jp [shadowtls]", []string{N.NetworkTCP}, nil)}
	staticSTLS := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "static-stls", []string{N.NetworkTCP}, nil)}
	compatible := &typedGroupTestOutbound{Adapter: outbound.NewAdapter(C.TypeDirect, "Compatible", []string{N.NetworkTCP, N.NetworkUDP}, nil)}

	// Deliberately include ShadowTLS in a custom mock Provider.Outbounds() to verify
	// defense-in-depth filtering in collectProviderOutbounds and providerDependencies.
	mixedProvider := &mockShadowTLSProvider{
		tag:       "sub",
		outbounds: []adapter.Outbound{ssNode, stls1, snellNode, stls2},
	}
	onlySTLSProvider := &mockShadowTLSProvider{
		tag:       "stls-only",
		outbounds: []adapter.Outbound{stls1},
	}

	outMgr := &providerUpdateTestOutboundManager{
		outbounds: map[string]adapter.Outbound{
			ssNode.Tag():     ssNode,
			snellNode.Tag():  snellNode,
			stls1.Tag():      stls1,
			stls2.Tag():      stls2,
			staticSTLS.Tag(): staticSTLS,
			"Compatible":     compatible,
		},
	}
	provMgr := &mockShadowTLSProviderManager{
		providers: map[string]adapter.Provider{
			"sub":       mixedProvider,
			"stls-only": onlySTLSProvider,
		},
		order: []adapter.Provider{mixedProvider, onlySTLSProvider},
	}

	ctx := t.Context()
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.ProviderManager](ctx, provMgr)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	logger := log.NewNOPFactory().Logger()

	t.Run("Selector excludes provider shadowtls and rejects default/manual selection", func(t *testing.T) {
		selIface, err := NewSelector(ctx, nil, logger, "sel", option.SelectorOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{UseAllProviders: true},
			Default:           testRef("sub/hk [shadowtls]"),
		})
		require.NoError(t, err)
		sel := selIface.(*Selector)
		require.Equal(t, []string{"sub/hk", "sub/jp"}, sel.Dependencies())

		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, sel.Start(adapter.StartStateStart, scope))
		require.NoError(t, sel.Start(adapter.StartStatePostStart, scope))

		require.Equal(t, []string{"sub/hk", "sub/jp"}, sel.All())
		require.Equal(t, "sub/hk", sel.Selected(N.NetworkTCP).Tag())
		require.False(t, sel.SelectOutbound("sub/hk [shadowtls]"))
	})

	t.Run("URLTest excludes provider shadowtls", func(t *testing.T) {
		utIface, err := NewURLTest(ctx, nil, logger, "auto", option.URLTestOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Providers: []string{"sub"}},
		})
		require.NoError(t, err)
		ut := utIface.(*URLTest)
		require.Equal(t, []string{"sub/hk", "sub/jp"}, ut.Dependencies())

		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, ut.Start(adapter.StartStateStart, scope))
		require.Equal(t, []string{"sub/hk", "sub/jp"}, ut.All())
	})

	t.Run("provider with only shadowtls falls back to Compatible", func(t *testing.T) {
		selIface, err := NewSelector(ctx, nil, logger, "sel-empty", option.SelectorOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Providers: []string{"stls-only"}},
		})
		require.NoError(t, err)
		sel := selIface.(*Selector)
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, sel.Start(adapter.StartStateStart, scope))
		require.Equal(t, []string{"Compatible"}, sel.All())
		require.Equal(t, "Compatible", sel.Selected(N.NetworkTCP).Tag())
	})

	t.Run("static group explicitly listing shadowtls retains official behavior", func(t *testing.T) {
		selIface, err := NewSelector(ctx, nil, logger, "static-sel", option.SelectorOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Outbounds: testRefs("static-stls")},
		})
		require.NoError(t, err)
		sel := selIface.(*Selector)
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, sel.Start(adapter.StartStateStart, scope))
		require.Equal(t, []string{"static-stls"}, sel.All())
		require.Equal(t, "static-stls", sel.Selected(N.NetworkTCP).Tag())
	})
}
