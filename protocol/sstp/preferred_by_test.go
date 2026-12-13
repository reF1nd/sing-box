package sstp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-sstp"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type preferredByTestOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m preferredByTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

type preferredByNoopDevice struct {
	device.Device
}

func (preferredByNoopDevice) UpdateConfiguration(device.Configuration) error { return nil }
func (preferredByNoopDevice) Start() error                                   { return nil }

func TestSSTPPreferredByRuleMatching(t *testing.T) {
	ctx := t.Context()

	clientEP := &ClientEndpoint{
		startup:      endpoint.NewStartupCoordinator("sstp-c"),
		startupGraph: endpoint.NewStartupGraph(),
	}
	clientEP.endpointBase = &endpointBase{
		Adapter: endpoint.NewAdapter(C.TypeSSTPClient, "sstp-c", []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:     ctx,
		logger:  log.NewNOPFactory().NewLogger("sstp-c"),
		device:  preferredByNoopDevice{},
		handler: clientEP,
	}

	keyPEM, certPEM, err := boxTLS.GenerateCertificate(nil, nil, time.Now, "sstp.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	serverCtx := service.ContextWith[adapter.NetworkManager](ctx, coldStartTestNetworkManager{})
	rawServerEP, err := NewServerEndpoint(serverCtx, nil, log.NewNOPFactory().NewLogger("sstp-s"), "sstp-s", option.SSTPServerEndpointOptions{
		Address: []netip.Prefix{netip.MustParsePrefix("10.31.0.1/24")},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: []string{string(certPEM)},
				Key:         []string{string(keyPEM)},
			},
		},
	})
	require.NoError(t, err)
	serverEP := rawServerEP.(*ServerEndpoint)

	ruleCtx := service.ContextWith[adapter.OutboundManager](ctx, preferredByTestOutboundManager{
		outbounds: map[string]adapter.Outbound{
			"sstp-c": clientEP,
			"sstp-s": serverEP,
		},
	})

	clientRule := rule.NewPreferredByItem(ruleCtx, []string{"sstp-c"}, C.DomainMatchStrategyAsIS)
	require.NoError(t, clientRule.Start())
	serverRule := rule.NewPreferredByItem(ruleCtx, []string{"sstp-s"}, C.DomainMatchStrategyAsIS)
	require.NoError(t, serverRule.Start())

	// Before tunnel configuration, client preferred_by matches nothing.
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.30.0.5:443")}))
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("app.corp.internal:443")}))
	// Server with no connected peers matches nothing.
	require.False(t, serverRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.31.0.2:443")}))
	require.False(t, serverRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("app.corp.internal:443")}))

	// Configure client tunnel routes, peer, DNS, search domains, and remote underlay IP exclusion.
	require.NoError(t, clientEP.configureTunnel(sstp.TunnelConfiguration{
		MTU:           1400,
		Addresses:     []netip.Prefix{netip.MustParsePrefix("10.30.0.2/24")},
		Peer4:         netip.MustParseAddr("10.30.0.1"),
		RemoteAddress: netip.MustParseAddr("198.51.100.10"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("10.30.0.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
		},
		DNS:           []netip.Addr{netip.MustParseAddr("10.30.53.53")},
		SearchDomains: []string{"corp.internal"},
	}))

	// Advertised route, peer, DNS, and search domain match via preferred_by.
	require.True(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.30.0.1:443")}))
	require.True(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.30.0.50:443")}))
	require.True(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.30.53.53:53")}))
	require.True(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("app.corp.internal:443")}))
	// Underlay server IP is explicitly excluded from preferred routes to avoid routing loops.
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("198.51.100.10:443")}))
	require.True(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("198.51.100.11:443")}))
	// Unrelated destination/domain does not match.
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("8.8.8.8:53")}))
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("example.com:443")}))

	// Clearing configuration on tunnel close stops matching.
	clientEP.configuration.Store(tunnelConfiguration{})
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("10.30.0.50:443")}))
	require.False(t, clientRule.Match(&adapter.InboundContext{Destination: M.ParseSocksaddr("app.corp.internal:443")}))
}
