package provider_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type nodeOptions struct {
	option.DialerOptions
	Revision int
	OnDemand bool
	Fail     bool
}
type testNode struct {
	outbound.Adapter
	options nodeOptions
	starts  atomic.Int32
	closes  atomic.Int32
	access  sync.Mutex
	conns   []net.Conn
}

func (n *testNode) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	n.starts.Add(1)
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			n.closes.Add(1)
			n.access.Lock()
			defer n.access.Unlock()
			for _, conn := range n.conns {
				conn.Close()
			}
			return nil
		})
	}
	if stage == adapter.StartStateStart && n.options.Fail {
		return errors.New("failed candidate")
	}
	return nil
}
func (n *testNode) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	if n.closes.Load() != 0 {
		return nil, net.ErrClosed
	}
	client, server := net.Pipe()
	n.access.Lock()
	n.conns = append(n.conns, client, server)
	n.access.Unlock()
	go func() { defer server.Close(); io.Copy(server, server) }()
	return client, nil
}
func (*testNode) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

type testEndpointNode struct {
	*testNode
}

func (*testEndpointNode) IsEndpoint() {}

func TestProviderHotUpdateKeepsUnchangedNodesAndConnections(t *testing.T) {
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	registry := outbound.NewRegistry()
	var candidates []*testNode
	outbound.Register[nodeOptions](registry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Outbound, error) {
		n := &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}
		candidates = append(candidates, n)
		return n, nil
	})
	ep := endpoint.NewManager(endpoint.NewRegistry())
	manager := outbound.NewManager(registry, ep, option.OutboundReference{})
	require.NoError(t, manager.Create(ctx, nil, logger, "static", "test", &nodeOptions{}))
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", ep, stage))
		require.NoError(t, scope.Start("outbound", manager, stage))
	}
	static, _ := manager.Outbound("static")
	p := provider.NewAdapter(ctx, nil, manager, ep, factory, logger, "subscription", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })
	opts := func(stableRev, changedRev int, fail bool) []option.Outbound {
		return []option.Outbound{
			{Type: "test", Tag: "stable", Options: &nodeOptions{Revision: stableRev}},
			{Type: "test", Tag: "changed", Options: &nodeOptions{Revision: changedRev, Fail: fail}},
		}
	}
	initial := opts(1, 1, false)
	p.UpdateNodes(initial, nil)
	stable, _ := p.Outbound("subscription/stable")
	changed, _ := p.Outbound("subscription/changed")
	conn, err := stable.DialContext(ctx, "tcp", M.Socksaddr{})
	require.NoError(t, err)
	defer conn.Close()
	rawDetour, err := dialer.NewDetour(manager, option.OutboundReference{Tag: "subscription/changed"}, true)
	require.NoError(t, err)
	detour := rawDetour.(*dialer.DetourDialer)
	first, err := detour.Dialer()
	require.NoError(t, err)
	require.Same(t, changed, first)
	next := opts(1, 2, false)
	p.UpdateNodes(next, nil)
	stableAgain, _ := p.Outbound("subscription/stable")
	changedAgain, _ := p.Outbound("subscription/changed")
	require.Same(t, stable, stableAgain)
	require.NotSame(t, changed, changedAgain)
	require.EqualValues(t, 4, stable.(*testNode).starts.Load())
	require.Zero(t, stable.(*testNode).closes.Load())
	require.EqualValues(t, 1, changed.(*testNode).closes.Load())
	latest, err := detour.Dialer()
	require.NoError(t, err)
	require.Same(t, changedAgain, latest)
	staticAgain, _ := manager.Outbound("static")
	require.Same(t, static, staticAgain)
	require.Zero(t, static.(*testNode).closes.Load())
	require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
	done := make(chan error, 1)
	go func() { _, err := conn.Write([]byte("alive")); done <- err }()
	result := make([]byte, 5)
	_, err = io.ReadFull(conn, result)
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Equal(t, "alive", string(result))
	failed := opts(1, 3, true)
	p.UpdateNodes(failed, nil)
	retained, _ := p.Outbound("subscription/changed")
	require.Same(t, changedAgain, retained)
	require.EqualValues(t, 1, candidates[len(candidates)-1].closes.Load())
	count := len(candidates)
	p.UpdateNodes(failed, nil)
	require.Len(t, candidates, count+1, "failed updates must be retried")
	p.UpdateNodes(failed[:1], nil)
	_, found := manager.Outbound("subscription/changed")
	require.False(t, found)
	require.EqualValues(t, 1, changedAgain.(*testNode).closes.Load())
	require.NoError(t, p.Close())
	require.NoError(t, scope.Close())
	for _, n := range candidates {
		require.EqualValues(t, 1, n.closes.Load(), n.Tag())
	}
}

func TestProviderEndpointHotUpdate(t *testing.T) {
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	registry := endpoint.NewRegistry()
	endpoint.Register[nodeOptions](registry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}}, nil
	})
	ep := endpoint.NewManager(registry)
	out := outbound.NewManager(outbound.NewRegistry(), ep, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { scope.Close() })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", ep, stage))
	}
	p := provider.NewAdapter(ctx, nil, out, ep, factory, logger, "p", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { p.Close() })
	initial := []option.Endpoint{{Type: "test", Tag: "a", Options: &nodeOptions{Revision: 1}}}
	p.UpdateNodes(nil, initial)
	old, found := ep.Get("p/a")
	require.True(t, found)
	require.EqualValues(t, 4, old.(*testEndpointNode).starts.Load())
	p.UpdateNodes(nil, initial)
	same, _ := ep.Get("p/a")
	require.Same(t, old, same)
	failed := []option.Endpoint{{Type: "test", Tag: "a", Options: &nodeOptions{Fail: true}}}
	p.UpdateNodes(nil, failed)
	same, _ = ep.Get("p/a")
	require.Same(t, old, same)
	next := []option.Endpoint{{Type: "test", Tag: "a", Options: &nodeOptions{Revision: 2}}}
	p.UpdateNodes(nil, next)
	changed, _ := ep.Get("p/a")
	require.NotSame(t, old, changed)
	require.EqualValues(t, 1, old.(*testEndpointNode).closes.Load())
	onDemandChanged := []option.Endpoint{{Type: "test", Tag: "a", Options: &nodeOptions{Revision: 2, OnDemand: true}}}
	p.UpdateNodes(nil, onDemandChanged)
	replaced, _ := ep.Get("p/a")
	require.NotSame(t, changed, replaced)
	require.EqualValues(t, 1, changed.(*testEndpointNode).closes.Load())
	p.UpdateNodes(nil, onDemandChanged)
	sameReplaced, _ := ep.Get("p/a")
	require.Same(t, replaced, sameReplaced)
	require.NoError(t, p.Close())
	require.EqualValues(t, 1, replaced.(*testEndpointNode).closes.Load())
	require.NoError(t, scope.Close())
	require.EqualValues(t, 1, replaced.(*testEndpointNode).closes.Load())
}

func TestProviderOrdersCrossKindDependenciesAndRejectsCycles(t *testing.T) {
	ctx := context.Background()
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	ep := endpoint.NewManager(epRegistry)
	out := outbound.NewManager(outRegistry, ep, option.OutboundReference{})
	var order []string
	makeNode := func(tag string, opts nodeOptions) *testNode {
		if opts.Detour.Tag != "" {
			_, found := out.Outbound(opts.Detour.Tag)
			require.True(t, found, "dependency must be installed before %s", tag)
		}
		order = append(order, tag)
		return &testNode{Adapter: outbound.NewAdapterWithDialerOptions("test", tag, []string{"tcp"}, opts.DialerOptions), options: opts}
	}
	outbound.Register[nodeOptions](outRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Outbound, error) {
		return makeNode(tag, opts), nil
	})
	endpoint.Register[nodeOptions](epRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts nodeOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: makeNode(tag, opts)}, nil
	})
	p := provider.NewAdapter(ctx, nil, out, ep, factory, logger, "p", "inline", option.ProviderHealthCheckOptions{})
	defer p.Close()
	opts := func(dep string) *nodeOptions { return &nodeOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: dep}}} }
	outs := []option.Outbound{{Type: "test", Tag: "last", Options: opts("p/middle")}, {Type: "test", Tag: "first", Options: opts("")}}
	eps := []option.Endpoint{{Type: "test", Tag: "middle", Options: opts("p/first")}}
	require.NoError(t, p.UpdateNodes(outs, eps))
	require.Equal(t, []string{"p/first", "p/middle", "p/last"}, order)
	outs[1].Options = opts("p/last")
	require.ErrorContains(t, p.UpdateNodes(outs, eps), "circular")
	require.Len(t, order, 3, "cycle rejection must not replace existing nodes")
}

func TestProviderDoesNotOverwriteStaticOutboundOrEndpoint(t *testing.T) {
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	outbound.Register[nodeOptions](outRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Outbound, error) {
		return &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}, nil
	})
	endpoint.Register[nodeOptions](epRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	require.NoError(t, outMgr.Create(ctx, nil, logger, "p/static-out", "test", &nodeOptions{Revision: 1}))
	require.NoError(t, epMgr.Create(ctx, nil, logger, "p/static-ep", "test", &nodeOptions{Revision: 1}))
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}
	staticOut, _ := outMgr.Outbound("p/static-out")
	staticEP, _ := epMgr.Get("p/static-ep")

	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "p", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	err := p.UpdateNodes(
		[]option.Outbound{
			{Type: "test", Tag: "static-out", Options: &nodeOptions{Revision: 2}},
			{Type: "test", Tag: "owned", Options: &nodeOptions{Revision: 1}},
		},
		[]option.Endpoint{
			{Type: "test", Tag: "static-ep", Options: &nodeOptions{Revision: 2}},
		},
	)
	require.Error(t, err)
	require.ErrorContains(t, err, "conflicts with existing")

	gotOut, found := outMgr.Outbound("p/static-out")
	require.True(t, found)
	require.Same(t, staticOut, gotOut)
	require.Zero(t, staticOut.(*testNode).closes.Load())

	gotEP, found := epMgr.Get("p/static-ep")
	require.True(t, found)
	require.Same(t, staticEP, gotEP)
	require.Zero(t, staticEP.(*testEndpointNode).closes.Load())

	_, ownedFound := p.Outbound("p/owned")
	require.True(t, ownedFound)
	_, conflictOwned := p.Outbound("p/static-out")
	require.False(t, conflictOwned)

	// Removing everything from provider must leave static objects intact.
	require.NoError(t, p.UpdateNodes(nil, nil))
	gotOut, found = outMgr.Outbound("p/static-out")
	require.True(t, found)
	require.Same(t, staticOut, gotOut)
	gotEP, found = epMgr.Get("p/static-ep")
	require.True(t, found)
	require.Same(t, staticEP, gotEP)
}

func TestProviderCrossKindReplacementFailurePreservesOldNode(t *testing.T) {
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	outbound.Register[nodeOptions](outRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Outbound, error) {
		return &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}, nil
	})
	endpoint.Register[nodeOptions](epRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}
	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "p", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	// Start as outbound.
	require.NoError(t, p.UpdateNodes([]option.Outbound{{Type: "test", Tag: "node", Options: &nodeOptions{Revision: 1}}}, nil))
	oldOut, found := outMgr.Outbound("p/node")
	require.True(t, found)

	// Switch outbound -> failing endpoint: old outbound must stay active and unclosed.
	err := p.UpdateNodes(nil, []option.Endpoint{{Type: "test", Tag: "node", Options: &nodeOptions{Revision: 2, Fail: true}}})
	require.Error(t, err)
	retainedOut, found := outMgr.Outbound("p/node")
	require.True(t, found)
	require.Same(t, oldOut, retainedOut)
	require.Zero(t, oldOut.(*testNode).closes.Load())
	require.Len(t, p.Outbounds(), 1)
	require.Same(t, oldOut, p.Outbounds()[0])

	// Switch outbound -> healthy endpoint: new endpoint published, old outbound closed.
	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{{Type: "test", Tag: "node", Options: &nodeOptions{Revision: 3}}}))
	newEP, found := epMgr.Get("p/node")
	require.True(t, found)
	require.EqualValues(t, 1, oldOut.(*testNode).closes.Load())
	gotAfterSwitch, found := outMgr.Outbound("p/node")
	require.True(t, found)
	require.Same(t, newEP, gotAfterSwitch)

	// Switch endpoint -> failing outbound: old endpoint must stay active and unclosed.
	err = p.UpdateNodes([]option.Outbound{{Type: "test", Tag: "node", Options: &nodeOptions{Revision: 4, Fail: true}}}, nil)
	require.Error(t, err)
	retainedEP, found := epMgr.Get("p/node")
	require.True(t, found)
	require.Same(t, newEP, retainedEP)
	require.Zero(t, newEP.(*testEndpointNode).closes.Load())
	require.Len(t, p.Outbounds(), 1)
	require.Same(t, newEP, p.Outbounds()[0])
}

func TestDynamicProviderRejectsInlineIKEv2ServerCertificateProvider(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	endpoint.Register[option.IKEv2ServerEndpointOptions](epRegistry, "ikev2-server", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.IKEv2ServerEndpointOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter("ikev2-server", tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	inlineCertEP := option.Endpoint{
		Type: "ikev2-server",
		Tag:  "srv",
		Options: &option.IKEv2ServerEndpointOptions{
			CertificateProvider: &option.CertificateProviderOptions{Type: "acme"},
		},
	}
	sharedCertEP := option.Endpoint{
		Type: "ikev2-server",
		Tag:  "srv",
		Options: &option.IKEv2ServerEndpointOptions{
			CertificateProvider: &option.CertificateProviderOptions{Tag: "shared-cert"},
		},
	}

	dynamicProvider := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "dyn", "remote", option.ProviderHealthCheckOptions{})
	require.NoError(t, dynamicProvider.Start())
	t.Cleanup(func() { require.NoError(t, dynamicProvider.Close()) })
	require.ErrorContains(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}), "inline certificate_provider is not supported")
	_, found := epMgr.Get("dyn/srv")
	require.False(t, found)

	require.NoError(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{sharedCertEP}))
	sharedNode, found := epMgr.Get("dyn/srv")
	require.True(t, found)
	require.ErrorContains(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}), "inline certificate_provider is not supported")
	retained, found := epMgr.Get("dyn/srv")
	require.True(t, found)
	require.Same(t, sharedNode, retained)

	inlineProvider := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "static", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, inlineProvider.Start())
	t.Cleanup(func() { require.NoError(t, inlineProvider.Close()) })
	require.NoError(t, inlineProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}))
	_, found = epMgr.Get("static/srv")
	require.True(t, found)
}

func TestDynamicProviderRejectsInlineSSTPServerCertificateProvider(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	endpoint.Register[option.SSTPServerEndpointOptions](epRegistry, "sstp-server", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.SSTPServerEndpointOptions) (adapter.Endpoint, error) {
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter("sstp-server", tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	inlineCertEP := option.Endpoint{
		Type: "sstp-server",
		Tag:  "srv",
		Options: &option.SSTPServerEndpointOptions{
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: &option.InboundTLSOptions{
					Enabled:             true,
					CertificateProvider: &option.CertificateProviderOptions{Type: "acme"},
				},
			},
		},
	}
	sharedCertEP := option.Endpoint{
		Type: "sstp-server",
		Tag:  "srv",
		Options: &option.SSTPServerEndpointOptions{
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: &option.InboundTLSOptions{
					Enabled:             true,
					CertificateProvider: &option.CertificateProviderOptions{Tag: "shared-cert"},
				},
			},
		},
	}

	dynamicProvider := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "dyn", "remote", option.ProviderHealthCheckOptions{})
	require.NoError(t, dynamicProvider.Start())
	t.Cleanup(func() { require.NoError(t, dynamicProvider.Close()) })
	require.ErrorContains(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}), "inline certificate_provider is not supported")
	_, found := epMgr.Get("dyn/srv")
	require.False(t, found)

	require.NoError(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{sharedCertEP}))
	sharedNode, found := epMgr.Get("dyn/srv")
	require.True(t, found)
	require.ErrorContains(t, dynamicProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}), "inline certificate_provider is not supported")
	retained, found := epMgr.Get("dyn/srv")
	require.True(t, found)
	require.Same(t, sharedNode, retained)

	inlineProvider := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "static", "inline", option.ProviderHealthCheckOptions{})
	require.NoError(t, inlineProvider.Start())
	t.Cleanup(func() { require.NoError(t, inlineProvider.Close()) })
	require.NoError(t, inlineProvider.UpdateNodes(nil, []option.Endpoint{inlineCertEP}))
	_, found = epMgr.Get("static/srv")
	require.True(t, found)
}

type parameterizedTestEndpoint struct {
	*testEndpointNode
}

func (e *parameterizedTestEndpoint) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	var parsed struct {
		Peer string `json:"peer"`
	}
	if err := json.Unmarshal(parameters, &parsed); err != nil {
		return nil, err
	}
	if parsed.Peer == "first" {
		return e, nil
	}
	if parsed.Peer == "second" {
		return &testNode{Adapter: outbound.NewAdapter("test-ep", e.Tag()+"[peer=second]", []string{"tcp"}, nil)}, nil
	}
	return nil, errors.New("unknown peer")
}

func TestDynamicProviderParameterizedReferenceSafety(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	outbound.Register[nodeOptions](outRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Outbound, error) {
		return &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}, nil
	})
	endpoint.Register[nodeOptions](epRegistry, "test-ep", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Endpoint, error) {
		return &parameterizedTestEndpoint{
			testEndpointNode: &testEndpointNode{
				testNode: &testNode{Adapter: outbound.NewAdapter("test-ep", tag, []string{"tcp"}, nil), options: options},
			},
		}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, option.OutboundReference{})
	require.NoError(t, epMgr.Create(ctx, nil, logger, "wg", "test-ep", &nodeOptions{}))
	preRegistered := option.OutboundReference{Tag: "wg", Parameters: json.RawMessage(`{"peer":"second"}`)}
	var resolvedTag string
	require.NoError(t, outMgr.BindReference(preRegistered, &resolvedTag))
	require.NoError(t, outMgr.Initialize(func() (adapter.Outbound, error) {
		return &testNode{Adapter: outbound.NewAdapter("direct", "direct", []string{"tcp"}, nil)}, nil
	}))
	require.Equal(t, "wg[peer=second]", resolvedTag)
	require.ErrorContains(t, outMgr.Replace(ctx, nil, logger, resolvedTag, "test", nodeOptions{}), "cannot replace derived outbound tag")
	require.ErrorContains(t, outMgr.Remove(resolvedTag), "cannot remove derived outbound tag")

	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	dynamicProvider := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "dyn", "remote", option.ProviderHealthCheckOptions{})
	require.NoError(t, dynamicProvider.Start())
	t.Cleanup(func() { require.NoError(t, dynamicProvider.Close()) })

	// 1. Pre-registered static parameterized reference is allowed.
	require.NoError(t, dynamicProvider.UpdateNodes([]option.Outbound{{
		Type:    "test",
		Tag:     "via-registered",
		Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: preRegistered}},
	}}, nil))
	_, found := outMgr.Outbound("dyn/via-registered")
	require.True(t, found)

	// 2. Unregistered static parameterized reference is rejected without dropping prior valid node.
	unregistered := option.OutboundReference{Tag: "wg", Parameters: json.RawMessage(`{"peer":"first"}`)}
	require.ErrorContains(t, dynamicProvider.UpdateNodes([]option.Outbound{{
		Type:    "test",
		Tag:     "via-unregistered",
		Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: unregistered}},
	}}, nil), "unregistered outbound reference")
	_, found = outMgr.Outbound("dyn/via-registered")
	require.True(t, found)

	// 3. Parameterized reference to a dynamic internal provider node is rejected.
	require.ErrorContains(t, dynamicProvider.UpdateNodes([]option.Outbound{{
		Type:    "test",
		Tag:     "via-internal",
		Options: &nodeOptions{DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "dyn/local-wg", Parameters: json.RawMessage(`{"peer":"second"}`)}}},
	}}, []option.Endpoint{{
		Type:    "test-ep",
		Tag:     "local-wg",
		Options: &nodeOptions{},
	}}), "parameterized outbound reference to dynamic provider node is not supported")

	// 4. End-to-end subscription JSON parsing (via a real outbound type handled by
	// overrideOutbounds/overrideDialerOption) must preserve parameterized external
	// detours so UpdateNodes can validate pre-registered references and reject
	// unregistered ones, while still clearing plain-string external detours.
	outbound.Register[option.SOCKSOutboundOptions](outRegistry, C.TypeSOCKS, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		return &testNode{
			Adapter: outbound.NewAdapter(C.TypeSOCKS, tag, []string{"tcp"}, nil),
			options: nodeOptions{DialerOptions: options.DialerOptions},
		}, nil
	})
	parseCtx := service.ContextWith[option.OutboundOptionsRegistry](ctx, outRegistry)
	parseCtx = service.ContextWith[option.EndpointOptionsRegistry](parseCtx, epRegistry)

	registeredSub := `{"outbounds":[{"type":"socks","tag":"parsed-registered","server":"192.0.2.10","server_port":1080,"detour":{"tag":"wg","peer":"second"}}]}`
	parsedOut, parsedEp, err := parser.ParseSubscription(parseCtx, registeredSub, nil, nil, nil, nil, "dyn")
	require.NoError(t, err)
	require.Len(t, parsedOut, 1)
	require.Equal(t, "wg", parsedOut[0].Options.(*option.SOCKSOutboundOptions).Detour.Tag)
	require.NotEmpty(t, parsedOut[0].Options.(*option.SOCKSOutboundOptions).Detour.Parameters)
	require.NoError(t, dynamicProvider.UpdateNodes(parsedOut, parsedEp))
	_, found = outMgr.Outbound("dyn/parsed-registered")
	require.True(t, found)

	unregisteredSub := `{"outbounds":[{"type":"socks","tag":"parsed-unregistered","server":"192.0.2.10","server_port":1080,"detour":{"tag":"wg","peer":"first"}}]}`
	parsedOut, parsedEp, err = parser.ParseSubscription(parseCtx, unregisteredSub, nil, nil, nil, nil, "dyn")
	require.NoError(t, err)
	require.Len(t, parsedOut, 1)
	require.Equal(t, "wg", parsedOut[0].Options.(*option.SOCKSOutboundOptions).Detour.Tag)
	require.NotEmpty(t, parsedOut[0].Options.(*option.SOCKSOutboundOptions).Detour.Parameters)
	require.ErrorContains(t, dynamicProvider.UpdateNodes(parsedOut, parsedEp), "unregistered outbound reference")
	// Prior valid node must remain active after rejected update.
	_, found = outMgr.Outbound("dyn/parsed-registered")
	require.True(t, found)

	plainExternalSub := `{"outbounds":[{"type":"socks","tag":"parsed-plain-ext","server":"192.0.2.10","server_port":1080,"detour":"nonexistent-ext"}]}`
	parsedOut, _, err = parser.ParseSubscription(parseCtx, plainExternalSub, nil, nil, nil, nil, "dyn")
	require.NoError(t, err)
	require.Len(t, parsedOut, 1)
	require.Empty(t, parsedOut[0].Options.(*option.SOCKSOutboundOptions).Detour.Tag)
}
