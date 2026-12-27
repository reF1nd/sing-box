package group

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

func TestURLTestAndLoadBalanceStayPausedAcrossOverlappingPauseWake(t *testing.T) {
	t.Parallel()

	const interval = 60 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	t.Run("urltest", func(t *testing.T) {
		t.Parallel()
		ctx := pause.WithDefaultManager(t.Context())
		pauseManager := service.FromContext[pause.Manager](ctx)
		history := urltest.NewHistoryStorage()
		ctx = service.ContextWithPtr(ctx, history)

		leaf := &loadBalanceURLTestOutbound{tag: "leaf"}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
			leaf.tag: leaf,
		}}
		group, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, server.URL, interval, 50, time.Second, URLTestFallback{}, false)
		require.NoError(t, err)
		defer func() { require.NoError(t, group.Close()) }()

		group.PostStart()
		require.Eventually(t, func() bool {
			return history.LoadURLTestHistory(leaf.tag) != nil
		}, 2*time.Second, 10*time.Millisecond)

		group.Touch()
		pauseManager.DevicePause()
		pauseManager.NetworkPause()
		// Wait briefly for any in-flight probe started before pause to settle.
		time.Sleep(30 * time.Millisecond)

		// NetworkWake while DevicePause is still active must NOT resume periodic checks.
		pauseManager.NetworkWake()
		afterPartialWake := leaf.dialCount.Load()
		time.Sleep(180 * time.Millisecond)
		require.Equal(t, afterPartialWake, leaf.dialCount.Load())

		// DeviceWake clears the last pause reason and resumes periodic checks.
		pauseManager.DeviceWake()
		require.Eventually(t, func() bool {
			group.Touch()
			return leaf.dialCount.Load() > afterPartialWake
		}, 500*time.Millisecond, 10*time.Millisecond)
	})

	t.Run("loadbalance", func(t *testing.T) {
		t.Parallel()
		ctx := pause.WithDefaultManager(t.Context())
		pauseManager := service.FromContext[pause.Manager](ctx)
		history := urltest.NewHistoryStorage()
		ctx = service.ContextWithPtr(ctx, history)

		leaf := &loadBalanceURLTestOutbound{tag: "leaf"}
		manager := &loadBalanceURLTestOutboundManager{outbounds: map[string]adapter.Outbound{
			leaf.tag: leaf,
		}}
		group, err := NewLoadBalanceGroup(ctx, manager, log.NewNOPFactory().Logger(), []adapter.Outbound{leaf}, server.URL, interval, time.Second, 0, StrategyRoundRobin)
		require.NoError(t, err)
		defer func() { require.NoError(t, group.Close()) }()

		group.PostStart()
		require.Eventually(t, func() bool {
			return history.LoadURLTestHistory(leaf.tag) != nil
		}, 2*time.Second, 10*time.Millisecond)

		group.Touch()
		pauseManager.DevicePause()
		pauseManager.NetworkPause()
		time.Sleep(30 * time.Millisecond)

		// NetworkWake while DevicePause is still active must NOT resume periodic checks.
		pauseManager.NetworkWake()
		afterPartialWake := leaf.dialCount.Load()
		time.Sleep(180 * time.Millisecond)
		require.Equal(t, afterPartialWake, leaf.dialCount.Load())

		// DeviceWake clears the last pause reason and resumes periodic checks.
		pauseManager.DeviceWake()
		require.Eventually(t, func() bool {
			group.Touch()
			return leaf.dialCount.Load() > afterPartialWake
		}, 500*time.Millisecond, 10*time.Millisecond)
	})
}
