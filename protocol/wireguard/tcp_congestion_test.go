package wireguard

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestTCPCongestionConstructorValidation(t *testing.T) {
	for _, algorithm := range []option.TCPCongestionControl{"invalid", "none", "new_reno"} {
		_, err := NewEndpoint(t.Context(), nil, nil, "", option.WireGuardEndpointOptions{TCPCongestionControl: algorithm})
		require.ErrorContains(t, err, "tcp_congestion_control")
	}
}

func TestWireGuardDeviceAndPeerStackTCPCongestionControl(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), &recoveryTestNetworkManager{})
	for _, algorithm := range []string{"", "reno", "cubic", "bbr", "invalid"} {
		t.Run(algorithm, func(t *testing.T) {
			wgDev, err := wireguard.NewDevice(wireguard.Options[struct{}]{
				Logger:     log.NewNOPFactory().Logger(),
				PrivateKey: [32]byte{1},
				MTU:        1280,
				WriteInbound: func(_ *wireguard.Peer[struct{}], packets []*buf.Buffer) error {
					buf.ReleaseMulti(packets)
					return nil
				},
			})
			require.NoError(t, err)
			defer wgDev.Close()

			ep := &Endpoint{
				ctx:      ctx,
				logger:   log.NewNOPFactory().Logger(),
				wgDevice: wgDev,
				deviceOptions: device.Options{
					TCPCongestionControl: algorithm,
					Context:              ctx,
					Logger:               log.NewNOPFactory().Logger(),
					UDPTimeout:           C.UDPTimeout,
					ICMPTimeout:          C.ICMPTimeout,
					MTU:                  1280,
					Configuration: device.Configuration{
						MTU:     1280,
						Address: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
					},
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

			ps := &peerStack{endpoint: ep}
			peerDev, err := ps.load()
			if algorithm == "invalid" {
				require.ErrorContains(t, err, "unknown congestion control")
			} else {
				require.NoError(t, err)
				require.NotNil(t, peerDev)
				require.NoError(t, ps.close())
			}
		})
	}
}
