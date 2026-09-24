package ikev2

import (
	"net"
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type udpGSOTestNetworkManager struct {
	adapter.NetworkManager
}

func (udpGSOTestNetworkManager) InterfaceFinder() control.InterfaceFinder { return nil }
func (udpGSOTestNetworkManager) DefaultOptions() adapter.NetworkOptions   { return adapter.NetworkOptions{} }
func (udpGSOTestNetworkManager) AutoDetectInterface() bool                { return false }
func (udpGSOTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }

func TestIKEv2ClientUDPGSOPropagation(t *testing.T) {
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer receiver.Close()

	destination := M.SocksaddrFromNet(receiver.LocalAddr())
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), udpGSOTestNetworkManager{})
	logger := log.NewNOPFactory().Logger()

	for _, tc := range []struct {
		name        string
		udpGSO      *bool
		wantDisable bool
	}{
		{name: "default", udpGSO: nil, wantDisable: false},
		{name: "enabled", udpGSO: new(true), wantDisable: false},
		{name: "disabled", udpGSO: new(false), wantDisable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientOptions := option.IKEv2ClientEndpointOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: destination.Port,
				},
				PreSharedKey: "test-psk",
				DialerOptions: option.DialerOptions{
					AbstractDialerOptions: option.AbstractDialerOptions{
						UDPGSO: tc.udpGSO,
					},
				},
			}
			outboundDialer, err := dialer.NewWithOptions(dialer.Options{
				Context:          ctx,
				Options:          clientOptions.DialerOptions,
				RemoteIsDomain:   clientOptions.ServerIsDomain(),
				ResolverOnDetour: true,
				NewDialer:        true,
			})
			require.NoError(t, err)

			ep := &ClientEndpoint{
				endpointBase: endpointBase{logger: logger},
				ctx:          ctx,
				loopContext:  ctx,
			}
			ikev2Options, err := ep.buildClientOptions(clientOptions, outboundDialer)
			require.NoError(t, err)

			conn, err := ikev2Options.Dialer.DialContext(ctx, N.NetworkUDP, destination)
			require.NoError(t, err)
			defer conn.Close()

			require.Equal(t, tc.wantDisable, N.IsGSODisabled(conn))
			packetConn := bufio.NewUnbindPacketConn(conn)
			require.Equal(t, tc.wantDisable, N.IsGSODisabled(packetConn))
			if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
				_, batchOK := bufio.CreateConnectedPacketBatchWriter(packetConn)
				require.True(t, batchOK)
			}
		})
	}
}
