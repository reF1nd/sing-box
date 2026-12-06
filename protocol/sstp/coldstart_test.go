package sstp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type coldStartTestNetworkManager struct {
	adapter.NetworkManager
}

func (coldStartTestNetworkManager) InterfaceFinder() control.InterfaceFinder { return nil }
func (coldStartTestNetworkManager) DefaultOptions() adapter.NetworkOptions   { return adapter.NetworkOptions{} }
func (coldStartTestNetworkManager) AutoDetectInterface() bool                { return false }
func (coldStartTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }

func TestSSTPColdStartDirectSelfCycleAndInboundGate(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), coldStartTestNetworkManager{})
	ctx = service.ContextWith[*endpoint.StartupGraph](ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	rawEP, err := NewClientEndpoint(ctx, nil, logger, "sstp-cold", option.SSTPClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: 443,
		},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:  true,
				Insecure: true,
			},
		},
		Username: "user",
		Password: "secret",
	})
	require.NoError(t, err)
	clientEP := rawEP.(*ClientEndpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, clientEP.Start(adapter.StartStateInitialize, scope))

	// Inbound must be gated before PostStart enables it.
	verdict := clientEP.JudgeFlow(6, netip.MustParseAddrPort("10.0.0.2:12345"), netip.MustParseAddrPort("1.1.1.1:443"), nil)
	require.Equal(t, tun.ActionAccept, verdict.Action)

	// Direct self-dependency must fail immediately without hanging.
	selfCtx := endpoint.ContextWithStartupOwner(ctx, clientEP.startup.Node())
	_, err = clientEP.DialContext(selfCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// DNS query with invalid question count must fail fast without starting endpoint.
	dnsTransport := &DNSTransport{endpoint: clientEP}
	_, err = dnsTransport.Exchange(ctx, new(mDNS.Msg))
	require.Error(t, err)
	require.False(t, clientEP.startup.Started())
}

type coldStartTestDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (coldStartTestDNSTransportManager) Transports() []adapter.DNSTransport { return nil }
func (coldStartTestDNSTransportManager) Default() adapter.DNSTransport      { return nil }

type coldStartTestDNSRouter struct {
	adapter.DNSRouter
	lookup func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r coldStartTestDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(ctx, domain, options)
}

func TestSSTPColdStartLookupCycleFastFailsWaitForTunnel(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), coldStartTestNetworkManager{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, coldStartTestDNSTransportManager{})
	ctx = service.ContextWith[*endpoint.StartupGraph](ctx, endpoint.NewStartupGraph())
	logger := log.NewNOPFactory().Logger()

	var clientEP *ClientEndpoint
	dnsRouter := coldStartTestDNSRouter{
		lookup: func(lookupCtx context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
			_, err := clientEP.DialContext(lookupCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:53"))
			return nil, err
		},
	}
	ctx = service.ContextWith[adapter.DNSRouter](ctx, dnsRouter)

	rawEP, err := NewClientEndpoint(ctx, nil, logger, "sstp-dns-cycle", option.SSTPClientEndpointOptions{
		ServerOptions: option.ServerOptions{
			Server:     "vpn.example.invalid",
			ServerPort: 443,
		},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:  true,
				Insecure: true,
			},
		},
		Username: "user",
		Password: "secret",
	})
	require.NoError(t, err)
	clientEP = rawEP.(*ClientEndpoint)

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	require.NoError(t, clientEP.Start(adapter.StartStateInitialize, scope))

	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err = clientEP.DialContext(waitCtx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)
}
