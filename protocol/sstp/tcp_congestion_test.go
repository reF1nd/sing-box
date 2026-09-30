package sstp

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestSSTPTCPCongestionConstructorValidation(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"invalid", "none", "new_reno"} {
		options := option.SSTPEndpointOptions{TCPCongestionControl: algorithm}
		_, err := NewClientEndpoint(t.Context(), nil, nil, "", option.SSTPClientEndpointOptions{SSTPEndpointOptions: options})
		require.ErrorContains(t, err, "tcp_congestion_control")
		_, err = NewServerEndpoint(t.Context(), nil, nil, "", option.SSTPServerEndpointOptions{SSTPEndpointOptions: options})
		require.ErrorContains(t, err, "tcp_congestion_control")
	}
}

func TestSSTPTCPCongestionDeviceOptionsPropagation(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	identity := endpoint.NewAdapter("", "", nil, nil)
	for _, algorithm := range []option.TCPCongestionControl{"", "reno", "cubic", "bbr"} {
		base, err := newEndpointBase(ctx, nil, log.NewNOPFactory().Logger(), identity, nil, option.SSTPEndpointOptions{
			TCPCongestionControl: algorithm,
		}, 0)
		require.NoError(t, err)
		require.Equal(t, string(algorithm), base.deviceOptions.TCPCongestionControl)
	}
}
