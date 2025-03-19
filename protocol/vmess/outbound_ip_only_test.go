package vmess

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-mux"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestOutboundIPOnly(t *testing.T) {
	packetAddr := &Outbound{packetAddr: true}
	require.True(t, packetAddr.IPOnly(&adapter.InboundContext{Network: N.NetworkUDP}))
	require.False(t, packetAddr.IPOnly(&adapter.InboundContext{Network: N.NetworkUDP, UDPConnect: true}))
	require.False(t, packetAddr.IPOnly(&adapter.InboundContext{Network: N.NetworkTCP}))

	withMux := &Outbound{packetAddr: true, multiplexDialer: new(mux.Client)}
	require.False(t, withMux.IPOnly(&adapter.InboundContext{Network: N.NetworkUDP}))

	xudp := &Outbound{xudp: true}
	require.False(t, xudp.IPOnly(&adapter.InboundContext{Network: N.NetworkUDP}))
}
