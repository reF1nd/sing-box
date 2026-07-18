package ikev2

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type resolverTestRouter struct {
	adapter.DNSRouter
	lookup func(string, adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r resolverTestRouter) Lookup(_ context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(domain, options)
}

type resolverTestManager struct {
	adapter.DNSTransportManager
}

func (resolverTestManager) Transport(string) (adapter.DNSTransport, bool) {
	return nil, false
}

func TestIKEv2InnerResolverOptionsWrapper(t *testing.T) {
	resolver := &option.DomainResolveOptions{Server: "inner-dns"}
	clientOptions := &option.IKEv2ClientEndpointOptions{
		IKEv2EndpointOptions: option.IKEv2EndpointOptions{InnerDomainResolver: resolver},
	}
	serverOptions := &option.IKEv2ServerEndpointOptions{
		IKEv2EndpointOptions: option.IKEv2EndpointOptions{InnerDomainResolver: resolver},
	}
	var clientWrapper option.InnerDomainResolverOptionsWrapper = clientOptions
	var serverWrapper option.InnerDomainResolverOptionsWrapper = serverOptions
	require.Same(t, resolver, clientWrapper.TakeInnerDomainResolverOptions())
	require.Same(t, resolver, serverWrapper.TakeInnerDomainResolverOptions())
}

func TestIKEv2ServerInnerResolver(t *testing.T) {
	ttl := uint32(42)
	for _, options := range []adapter.DNSQueryOptions{
		{},
		{
			Strategy: C.DomainStrategyIPv4Only, DisableCache: true,
			DisableOptimisticCache: true, RewriteTTL: &ttl, Timeout: time.Second,
			ClientSubnet: netip.MustParsePrefix("192.0.2.0/24"),
		},
	} {
		lookupErr := errors.New("lookup sentinel")
		calls := 0
		server := &ServerEndpoint{
			endpointBase:         endpointBase{logger: log.NewNOPFactory().Logger()},
			innerDNSQueryOptions: options,
			dnsRouter: resolverTestRouter{lookup: func(domain string, actual adapter.DNSQueryOptions) ([]netip.Addr, error) {
				calls++
				require.Equal(t, "target.invalid", domain)
				require.Equal(t, options, actual)
				return nil, lookupErr
			}},
		}
		server.started.Store(true)
		destination := M.ParseSocksaddr("target.invalid:443")
		_, err := server.DialContext(t.Context(), "tcp", destination)
		require.ErrorIs(t, err, lookupErr)
		_, _, err = server.ListenPacketWithDestination(t.Context(), destination)
		require.ErrorIs(t, err, lookupErr)
		require.Equal(t, 2, calls)
	}
}

func TestIKEv2MissingInnerResolverFailsBeforeInitialization(t *testing.T) {
	ctx := service.ContextWith[adapter.DNSTransportManager](t.Context(), resolverTestManager{})
	options := option.IKEv2EndpointOptions{InnerDomainResolver: &option.DomainResolveOptions{Server: "missing"}}
	logger := log.NewNOPFactory().Logger()
	_, err := NewClientEndpoint(ctx, nil, logger, "client", option.IKEv2ClientEndpointOptions{IKEv2EndpointOptions: options})
	require.ErrorContains(t, err, "inner domain resolver")
	_, err = NewServerEndpoint(ctx, nil, logger, "server", option.IKEv2ServerEndpointOptions{IKEv2EndpointOptions: options})
	require.ErrorContains(t, err, "inner domain resolver")
}

func TestIKEv2FlowDomainResolveOptions(t *testing.T) {
	expected := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only, DisableCache: true}
	client := &ClientEndpoint{innerDNSQueryOptions: expected}
	server := &ServerEndpoint{innerDNSQueryOptions: expected}
	require.Equal(t, expected, client.FlowDomainResolveOptions())
	require.Equal(t, expected, server.FlowDomainResolveOptions())
}
