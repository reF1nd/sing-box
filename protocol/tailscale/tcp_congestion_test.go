//go:build with_tailscale

package tailscale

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

func TestTCPCongestionConstructorValidation(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"invalid", "none", "new_reno"} {
		_, err := NewEndpoint(t.Context(), nil, nil, "", option.TailscaleEndpointOptions{TCPCongestionControl: algorithm})
		require.ErrorContains(t, err, "tcp_congestion_control")
	}
}

func TestTailscaleDeviceAndExitNodeTCPCongestionControl(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &gsoTestNetworkManager{})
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
				// Rejection by sing-tun proves the option reached the Go TCP stack.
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
