package group

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type loadBalanceProbeOutbound struct {
	outbound.Adapter
	dials atomic.Int32
}

func (o *loadBalanceProbeOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	if !destination.Addr.IsLoopback() {
		return nil, net.ErrClosed
	}
	var d net.Dialer
	return d.DialContext(ctx, network, destination.String())
}

func (o *loadBalanceProbeOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestLoadBalanceExcludesProviderShadowTLS(t *testing.T) {
	t.Parallel()
	probeServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeServer.Close()

	ssNode := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeShadowsocks, "sub/hk", []string{N.NetworkTCP}, []string{"sub/hk [shadowtls]"})}
	snellNode := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeSnell, "sub/jp", []string{N.NetworkTCP, N.NetworkUDP}, []string{"sub/jp [shadowtls]"})}
	stls1 := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "sub/hk [shadowtls]", []string{N.NetworkTCP}, nil)}
	stls2 := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "sub/jp [shadowtls]", []string{N.NetworkTCP}, nil)}
	staticSTLS := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeShadowTLS, "static-stls", []string{N.NetworkTCP}, nil)}
	compatible := &loadBalanceProbeOutbound{Adapter: outbound.NewAdapter(C.TypeDirect, "Compatible", []string{N.NetworkTCP, N.NetworkUDP}, nil)}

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

	t.Run("use_all_providers excludes shadowtls from deps, members, selection, and URLTest", func(t *testing.T) {
		lbIface, err := NewLoadBalance(ctx, nil, logger, "lb", option.LoadBalanceOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{UseAllProviders: true},
			URL:               probeServer.URL,
		})
		require.NoError(t, err)
		lb := lbIface.(*LoadBalance)
		require.Equal(t, []string{"sub/hk", "sub/jp"}, lb.Dependencies())

		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, lb.Start(adapter.StartStateStart, scope))

		require.Equal(t, []string{"sub/hk", "sub/jp"}, lb.All())
		refs, _ := lb.References()
		require.Equal(t, []string{"sub/hk", "sub/jp"}, refs)

		// Dynamic update keeps shadowtls excluded.
		mixedProvider.outbounds = []adapter.Outbound{stls1, ssNode, stls2}
		require.NoError(t, lb.onProviderUpdated("sub"))
		require.Equal(t, []string{"sub/hk"}, lb.All())

		// Restore both and run URLTest: must probe SS/Snell, never ShadowTLS.
		mixedProvider.outbounds = []adapter.Outbound{ssNode, stls1, snellNode, stls2}
		require.NoError(t, lb.onProviderUpdated("sub"))
		delays, err := lb.URLTest(t.Context())
		require.NoError(t, err)
		require.Contains(t, delays, "sub/hk")
		require.Contains(t, delays, "sub/jp")
		require.NotContains(t, delays, "sub/hk [shadowtls]")
		require.NotContains(t, delays, "sub/jp [shadowtls]")
		require.GreaterOrEqual(t, ssNode.dials.Load(), int32(1))
		require.GreaterOrEqual(t, snellNode.dials.Load(), int32(1))
		require.Zero(t, stls1.dials.Load())
		require.Zero(t, stls2.dials.Load())

		for range 4 {
			selected := lb.SelectConnection(&adapter.InboundContext{Network: N.NetworkTCP})
			require.NotNil(t, selected)
			require.NotEqual(t, C.TypeShadowTLS, selected.Type())
		}
	})

	t.Run("shadowtls-only provider falls back to Compatible", func(t *testing.T) {
		lbIface, err := NewLoadBalance(ctx, nil, logger, "lb-empty", option.LoadBalanceOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Providers: []string{"stls-only"}},
			URL:               probeServer.URL,
		})
		require.NoError(t, err)
		lb := lbIface.(*LoadBalance)
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, lb.Start(adapter.StartStateStart, scope))
		require.Equal(t, []string{"Compatible"}, lb.All())
	})

	t.Run("static loadbalance listing shadowtls keeps official behavior", func(t *testing.T) {
		lbIface, err := NewLoadBalance(ctx, nil, logger, "lb-static", option.LoadBalanceOutboundOptions{
			GroupCommonOption: option.GroupCommonOption{Outbounds: testRefs("static-stls")},
			URL:               probeServer.URL,
		})
		require.NoError(t, err)
		lb := lbIface.(*LoadBalance)
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { _ = scope.Close() })
		require.NoError(t, lb.Start(adapter.StartStateStart, scope))
		require.Equal(t, []string{"static-stls"}, lb.All())
	})
}
