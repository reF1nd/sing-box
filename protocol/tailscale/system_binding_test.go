//go:build with_tailscale

package tailscale

import (
	"context"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type stubNilMonitorNetworkManager struct {
	adapter.NetworkManager
	autoDetect control.Func
}

func (*stubNilMonitorNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (*stubNilMonitorNetworkManager) InterfaceFinder() control.InterfaceFinder      { return nil }
func (*stubNilMonitorNetworkManager) AutoRedirectOutputMark() uint32                { return 0 }
func (m *stubNilMonitorNetworkManager) AutoDetectInterfaceFunc() control.Func       { return m.autoDetect }

func TestSystemBindingListenPacketSkipsEgressPoolWithoutMonitor(t *testing.T) {
	mgr := &stubNilMonitorNetworkManager{
		autoDetect: func(string, string, syscall.RawConn) error { return nil },
	}
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), mgr)
	binding, err := newSystemBinding(ctx, logger.NOP())
	require.NoError(t, err)
	require.NotNil(t, binding.listenPacket)

	pc, err := binding.listenPacket(context.Background(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, pc.Close())
}
