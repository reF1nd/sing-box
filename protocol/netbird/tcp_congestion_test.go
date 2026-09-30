//go:build with_netbird

package netbird

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestNetBirdTCPCongestionConstructorValidation(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"invalid", "none", "new_reno"} {
		_, err := NewEndpoint(t.Context(), nil, nil, "", option.NetBirdEndpointOptions{TCPCongestionControl: algorithm})
		require.ErrorContains(t, err, "tcp_congestion_control")
	}
}

func TestNetBirdDeviceAndExitNodeTCPCongestionControl(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &udpGSOTestNetworkManager{})
	for _, algorithm := range []string{"", "reno", "cubic", "bbr", "invalid"} {
		t.Run(algorithm, func(t *testing.T) {
			ep := &Endpoint{
				ctx:    ctx,
				logger: log.NewNOPFactory().Logger(),
				deviceOptions: device.Options{
					TCPCongestionControl: algorithm,
					Context:              ctx,
					Logger:               log.NewNOPFactory().Logger(),
					MTU:                  1280,
				},
			}
			dev, err := device.New(ep.deviceOptions)
			if algorithm == "invalid" {
				require.ErrorContains(t, err, "unknown congestion control")
			} else {
				require.NoError(t, err)
				require.NoError(t, dev.Close())
			}

			exitStack, err := ep.newExitNodeStack([]netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, func(buffers []*buf.Buffer) {
				buf.ReleaseMulti(buffers)
			})
			if algorithm == "invalid" {
				require.ErrorContains(t, err, "unknown congestion control")
			} else {
				require.NoError(t, err)
				require.NoError(t, exitStack.Close())
			}
		})
	}
}
