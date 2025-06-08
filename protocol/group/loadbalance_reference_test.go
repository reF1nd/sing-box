package group

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	U "github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestLoadBalanceReferencesProviderCandidates(t *testing.T) {
	static := &preMatchTestOutbound{tag: "static"}
	dynamic := &preMatchTestOutbound{tag: "provider/first"}
	provider := &providerUpdateTestProvider{tag: "provider", outbounds: []adapter.Outbound{dynamic}}
	history := U.NewHistoryStorage()
	hook := observable.NewSubscriber[struct{}](1)
	defer hook.Close()
	history.AddUpdateHook(hook)
	updates, _ := hook.Subscription()
	loadBalance := &LoadBalance{
		Adapter: outbound.NewAdapter("loadbalance", "balance", nil, []string{static.Tag()}),
		outbound: &providerUpdateTestOutboundManager{
			outbounds: map[string]adapter.Outbound{static.Tag(): static},
		},
		providers:    map[string]adapter.Provider{provider.tag: provider},
		providerTags: []string{provider.tag},
	}
	outbounds, dnsServers := loadBalance.References()
	require.Equal(t, []string{static.Tag()}, outbounds)
	require.Empty(t, dnsServers)
	loadBalance.group = &LoadBalanceGroup{history: history}
	for _, tag := range []string{"provider/first", "provider/replacement"} {
		provider.outbounds = []adapter.Outbound{&preMatchTestOutbound{tag: tag}}
		require.NoError(t, loadBalance.onProviderUpdated(provider.tag))
		// No health history is present: untested candidates still count as references.
		outbounds, dnsServers = loadBalance.References()
		require.Equal(t, []string{static.Tag(), tag}, outbounds)
		require.Empty(t, dnsServers)
		select {
		case <-updates:
		case <-time.After(time.Second):
			t.Fatal("provider update did not notify reference tracking")
		}
	}
}

type parameterizedLoadBalanceOutbound struct {
	outbound.Adapter
}

func (*parameterizedLoadBalanceOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, E.New("unsupported")
}

func (*parameterizedLoadBalanceOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("unsupported")
}

type parameterizedLoadBalanceEndpoint struct {
	parameterizedLoadBalanceOutbound
}

func (*parameterizedLoadBalanceEndpoint) IsEndpoint() {}

func (*parameterizedLoadBalanceEndpoint) Start(adapter.StartStage, *adapter.Scope) error {
	return nil
}

func (e *parameterizedLoadBalanceEndpoint) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	var parsed struct {
		Peer string `json:"peer"`
	}
	if err := json.Unmarshal(parameters, &parsed); err != nil {
		return nil, err
	}
	switch parsed.Peer {
	case "first":
		return e, nil
	case "second":
		derivedTag := e.Tag() + "[peer=second]"
		return &parameterizedLoadBalanceOutbound{
			Adapter: outbound.NewAdapter("test-ep", derivedTag, []string{"tcp", "udp"}, nil),
		}, nil
	default:
		return nil, E.New("unknown peer")
	}
}

func TestLoadBalanceParameterizedMembers(t *testing.T) {
	ctx := t.Context()
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry := outbound.NewRegistry()
	RegisterLoadBalance(outRegistry)
	epRegistry := endpoint.NewRegistry()
	endpoint.Register[struct{}](epRegistry, "test-ep", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Endpoint, error) {
		return &parameterizedLoadBalanceEndpoint{
			parameterizedLoadBalanceOutbound: parameterizedLoadBalanceOutbound{
				Adapter: outbound.NewAdapter("test-ep", tag, []string{"tcp", "udp"}, nil),
			},
		}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWithPtr(ctx, U.NewHistoryStorage())

	require.NoError(t, epMgr.Create(ctx, nil, logger, "wg", "test-ep", &struct{}{}))
	require.NoError(t, outMgr.Create(ctx, nil, logger, "balance", "loadbalance", &option.LoadBalanceOutboundOptions{
		GroupCommonOption: option.GroupCommonOption{
			Outbounds: []option.OutboundReference{
				{Tag: "wg", Parameters: json.RawMessage(`{"peer":"first"}`)},
				{Tag: "wg", Parameters: json.RawMessage(`{"peer":"second"}`)},
			},
		},
	}))
	require.NoError(t, outMgr.Initialize(func() (adapter.Outbound, error) {
		return &parameterizedLoadBalanceOutbound{
			Adapter: outbound.NewAdapter("direct", "direct", []string{"tcp", "udp"}, nil),
		}, nil
	}))
	groupOutbound, found := outMgr.Outbound("balance")
	require.True(t, found)
	lb := groupOutbound.(*LoadBalance)
	require.Equal(t, []string{"wg", "wg[peer=second]"}, lb.All())
	require.Equal(t, []string{"wg", "wg[peer=second]"}, lb.Dependencies())
}
