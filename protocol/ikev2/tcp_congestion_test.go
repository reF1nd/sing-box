package ikev2

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestIKEv2TCPCongestionConstructorValidation(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"invalid", "none", "new_reno"} {
		options := option.IKEv2EndpointOptions{TCPCongestionControl: algorithm}
		_, err := NewClientEndpoint(t.Context(), nil, nil, "", option.IKEv2ClientEndpointOptions{IKEv2EndpointOptions: options})
		require.ErrorContains(t, err, "tcp_congestion_control")
		_, err = NewServerEndpoint(t.Context(), nil, nil, "", option.IKEv2ServerEndpointOptions{IKEv2EndpointOptions: options})
		require.ErrorContains(t, err, "tcp_congestion_control")
	}
}

func TestIKEv2TCPCongestionDeviceOptionsPropagation(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	for _, algorithm := range []option.TCPCongestionControl{"", "reno", "cubic", "bbr"} {
		deviceOpts := newDeviceOptions(ctx, log.NewNOPFactory().Logger(), nil, option.IKEv2EndpointOptions{
			TCPCongestionControl: algorithm,
		}, 0, 0, nil)
		require.Equal(t, string(algorithm), deviceOpts.TCPCongestionControl)
	}
}
