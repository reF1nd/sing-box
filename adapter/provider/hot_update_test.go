package provider_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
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
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type nodeOptions struct {
	option.DialerOptions
	Revision int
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
	manager := outbound.NewManager(registry, ep, "")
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
	detour := dialer.NewDetour(manager, "subscription/changed", true).(*dialer.DetourDialer)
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
	out := outbound.NewManager(outbound.NewRegistry(), ep, "")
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
	require.NoError(t, p.Close())
	require.EqualValues(t, 1, changed.(*testEndpointNode).closes.Load())
	require.NoError(t, scope.Close())
	require.EqualValues(t, 1, changed.(*testEndpointNode).closes.Load())
}

func TestProviderOrdersCrossKindDependenciesAndRejectsCycles(t *testing.T) {
	ctx := context.Background()
	factory := log.NewNOPFactory()
	logger := factory.Logger()
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	ep := endpoint.NewManager(epRegistry)
	out := outbound.NewManager(outRegistry, ep, "")
	var order []string
	makeNode := func(tag string, opts nodeOptions) *testNode {
		if opts.Detour != "" {
			_, found := out.Outbound(opts.Detour)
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
	opts := func(dep string) *nodeOptions { return &nodeOptions{DialerOptions: option.DialerOptions{Detour: dep}} }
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
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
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
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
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

func TestDynamicProviderSameStateDirectoryHotReplace(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	var created atomic.Int32
	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	endpoint.Register[option.TailscaleEndpointOptions](epRegistry, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
		created.Add(1)
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter(C.TypeTailscale, tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "dyn", C.ProviderTypeRemote, option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	makeOpt := func(stateDir, hostname string) option.Endpoint {
		return option.Endpoint{
			Type: C.TypeTailscale,
			Tag:  "vpn",
			Options: &option.TailscaleEndpointOptions{
				StateDirectory: stateDir,
				Hostname:       hostname,
			},
		}
	}

	dirA := filepath.Join(t.TempDir(), "state-a")
	dirB := filepath.Join(t.TempDir(), "state-b")
	require.NoError(t, os.MkdirAll(dirA, 0o700))
	require.NoError(t, os.MkdirAll(dirB, 0o700))
	linkA := filepath.Join(t.TempDir(), "state-a-link")
	require.NoError(t, os.Symlink(dirA, linkA))

	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{makeOpt(dirA, "host-1")}))
	first, found := epMgr.Get("dyn/vpn")
	require.True(t, found)
	require.Equal(t, int32(1), created.Load())

	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{makeOpt(dirA, "host-1")}))
	same, _ := epMgr.Get("dyn/vpn")
	require.Same(t, first, same)
	require.Equal(t, int32(1), created.Load())

	err := p.UpdateNodes(nil, []option.Endpoint{makeOpt(dirA, "host-2")})
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	require.ErrorContains(t, err, "Tailscale")
	require.ErrorContains(t, err, "restart is required")
	retained, found := epMgr.Get("dyn/vpn")
	require.True(t, found)
	require.Same(t, first, retained)
	require.Equal(t, int32(1), created.Load())
	require.Zero(t, first.(*testEndpointNode).closes.Load())

	err = p.UpdateNodes(nil, []option.Endpoint{makeOpt(linkA, "host-3")})
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	retained, _ = epMgr.Get("dyn/vpn")
	require.Same(t, first, retained)
	require.Equal(t, int32(1), created.Load())

	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{makeOpt(dirB, "host-2")}))
	replaced, found := epMgr.Get("dyn/vpn")
	require.True(t, found)
	require.NotSame(t, first, replaced)
	require.Equal(t, int32(2), created.Load())
	require.Equal(t, int32(1), first.(*testEndpointNode).closes.Load())

	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{makeOpt("", "default-1")}))
	defFirst, _ := epMgr.Get("dyn/vpn")
	err = p.UpdateNodes(nil, []option.Endpoint{makeOpt("", "default-2")})
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	require.ErrorContains(t, err, "restart is required")
	defRetained, _ := epMgr.Get("dyn/vpn")
	require.Same(t, defFirst, defRetained)
}

func TestDynamicProviderSameStateDirectoryHotReplacePreservesOldDetour(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	var relayCreated atomic.Int32
	outbound.Register[nodeOptions](outRegistry, "test", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options nodeOptions) (adapter.Outbound, error) {
		relayCreated.Add(1)
		return &testNode{Adapter: outbound.NewAdapter("test", tag, []string{"tcp"}, nil), options: options}, nil
	})
	var tsCreated atomic.Int32
	endpoint.Register[option.TailscaleEndpointOptions](epRegistry, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
		tsCreated.Add(1)
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter(C.TypeTailscale, tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "p", C.ProviderTypeRemote, option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	dirA := filepath.Join(t.TempDir(), "state-a")
	require.NoError(t, os.MkdirAll(dirA, 0o700))

	require.NoError(t, p.UpdateNodes(
		[]option.Outbound{{Type: "test", Tag: "relay-a", Options: &nodeOptions{Revision: 1}}},
		[]option.Endpoint{{
			Type: C.TypeTailscale,
			Tag:  "ts",
			Options: &option.TailscaleEndpointOptions{
				StateDirectory: dirA,
				DialerOptions:  option.DialerOptions{Detour: "p/relay-a"},
			},
		}},
	))
	relayA, found := outMgr.Outbound("p/relay-a")
	require.True(t, found)
	ts1, found := epMgr.Get("p/ts")
	require.True(t, found)
	require.Equal(t, int32(1), relayCreated.Load())
	require.Equal(t, int32(1), tsCreated.Load())

	err := p.UpdateNodes(
		[]option.Outbound{{Type: "test", Tag: "relay-b", Options: &nodeOptions{Revision: 2}}},
		[]option.Endpoint{{
			Type: C.TypeTailscale,
			Tag:  "ts",
			Options: &option.TailscaleEndpointOptions{
				StateDirectory: dirA,
				DialerOptions:  option.DialerOptions{Detour: "p/relay-b"},
			},
		}},
	)
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	gotRelayA, found := outMgr.Outbound("p/relay-a")
	require.True(t, found, "old detour outbound must remain registered when same-directory hot-replace is rejected")
	require.Same(t, relayA, gotRelayA)
	require.Zero(t, relayA.(*testNode).closes.Load())
	_, foundRelayB := outMgr.Outbound("p/relay-b")
	require.False(t, foundRelayB, "replacement detour must not be created when update requires restart")
	gotTS, found := epMgr.Get("p/ts")
	require.True(t, found)
	require.Same(t, ts1, gotTS)
	require.Zero(t, ts1.(*testEndpointNode).closes.Load())
	require.Equal(t, int32(1), relayCreated.Load())
	require.Equal(t, int32(1), tsCreated.Load())
}

func TestDynamicProviderRenamedTailscaleSameStateDirectoryRequiresRestart(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	var created atomic.Int32
	endpoint.Register[option.TailscaleEndpointOptions](epRegistry, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
		created.Add(1)
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter(C.TypeTailscale, tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "p", C.ProviderTypeRemote, option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	dirA := filepath.Join(t.TempDir(), "ts-state-a")
	dirB := filepath.Join(t.TempDir(), "ts-state-b")
	require.NoError(t, os.MkdirAll(dirA, 0o700))
	require.NoError(t, os.MkdirAll(dirB, 0o700))

	// Explicit state_directory: renaming vpn-a -> vpn-b with same directory must require restart.
	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{{
		Type:    C.TypeTailscale,
		Tag:     "vpn-a",
		Options: &option.TailscaleEndpointOptions{StateDirectory: dirA, Hostname: "h1"},
	}}))
	origA, found := epMgr.Get("p/vpn-a")
	require.True(t, found)
	require.Equal(t, int32(1), created.Load())

	err := p.UpdateNodes(nil, []option.Endpoint{{
		Type:    C.TypeTailscale,
		Tag:     "vpn-b",
		Options: &option.TailscaleEndpointOptions{StateDirectory: dirA, Hostname: "h1"},
	}})
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	gotA, found := epMgr.Get("p/vpn-a")
	require.True(t, found)
	require.Same(t, origA, gotA)
	require.Zero(t, origA.(*testEndpointNode).closes.Load())
	_, foundB := epMgr.Get("p/vpn-b")
	require.False(t, foundB)
	require.Equal(t, int32(1), created.Load())

	// Renaming to a different state_directory is allowed.
	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{{
		Type:    C.TypeTailscale,
		Tag:     "vpn-b",
		Options: &option.TailscaleEndpointOptions{StateDirectory: dirB, Hostname: "h2"},
	}}))
	_, foundA := epMgr.Get("p/vpn-a")
	require.False(t, foundA)
	require.Equal(t, int32(1), origA.(*testEndpointNode).closes.Load())
	_, foundB = epMgr.Get("p/vpn-b")
	require.True(t, foundB)

	// Default (omitted) state_directory: renaming vpn-def-a -> vpn-def-b must also require restart.
	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{{
		Type:    C.TypeTailscale,
		Tag:     "vpn-def-a",
		Options: &option.TailscaleEndpointOptions{Hostname: "def-1"},
	}}))
	defA, found := epMgr.Get("p/vpn-def-a")
	require.True(t, found)

	err = p.UpdateNodes(nil, []option.Endpoint{{
		Type:    C.TypeTailscale,
		Tag:     "vpn-def-b",
		Options: &option.TailscaleEndpointOptions{Hostname: "def-2"},
	}})
	require.ErrorIs(t, err, provider.ErrRestartRequired)
	gotDefA, found := epMgr.Get("p/vpn-def-a")
	require.True(t, found)
	require.Same(t, defA, gotDefA)
	require.Zero(t, defA.(*testEndpointNode).closes.Load())
}

func TestDynamicProviderRejectsDuplicateTailscaleStateDirectoryInBatch(t *testing.T) {
	ctx := service.ContextWithPtr(t.Context(), urltest.NewHistoryStorage())
	factory := log.NewNOPFactory()
	logger := factory.Logger()

	outRegistry, epRegistry := outbound.NewRegistry(), endpoint.NewRegistry()
	var created atomic.Int32
	endpoint.Register[option.TailscaleEndpointOptions](epRegistry, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
		created.Add(1)
		return &testEndpointNode{testNode: &testNode{Adapter: outbound.NewAdapter(C.TypeTailscale, tag, []string{"tcp"}, nil)}}, nil
	})
	epMgr := endpoint.NewManager(epRegistry)
	outMgr := outbound.NewManager(outRegistry, epMgr, "")
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { require.NoError(t, scope.Close()) })
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, scope.Start("endpoint", epMgr, stage))
		require.NoError(t, scope.Start("outbound", outMgr, stage))
	}

	p := provider.NewAdapter(ctx, nil, outMgr, epMgr, factory, logger, "p", C.ProviderTypeRemote, option.ProviderHealthCheckOptions{})
	require.NoError(t, p.Start())
	t.Cleanup(func() { require.NoError(t, p.Close()) })

	// 1. Cold start with two endpoints sharing the default state_directory must be rejected as plain error.
	err := p.UpdateNodes(nil, []option.Endpoint{
		{Type: C.TypeTailscale, Tag: "vpn-a", Options: &option.TailscaleEndpointOptions{Hostname: "a"}},
		{Type: C.TypeTailscale, Tag: "vpn-b", Options: &option.TailscaleEndpointOptions{Hostname: "b"}},
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, provider.ErrRestartRequired)
	require.ErrorContains(t, err, "duplicate")
	require.Zero(t, created.Load())

	// 2. Active single endpoint + hot update keeping vpn-a and adding vpn-b on same default directory
	// must also be rejected as a plain error (NOT ErrRestartRequired, so never saved as pending).
	require.NoError(t, p.UpdateNodes(nil, []option.Endpoint{
		{Type: C.TypeTailscale, Tag: "vpn-a", Options: &option.TailscaleEndpointOptions{Hostname: "a"}},
	}))
	origA, found := epMgr.Get("p/vpn-a")
	require.True(t, found)
	require.Equal(t, int32(1), created.Load())

	err = p.UpdateNodes(nil, []option.Endpoint{
		{Type: C.TypeTailscale, Tag: "vpn-a", Options: &option.TailscaleEndpointOptions{Hostname: "a"}},
		{Type: C.TypeTailscale, Tag: "vpn-b", Options: &option.TailscaleEndpointOptions{Hostname: "b"}},
	})
	require.Error(t, err)
	require.NotErrorIs(t, err, provider.ErrRestartRequired)
	require.ErrorContains(t, err, "duplicate")
	gotA, found := epMgr.Get("p/vpn-a")
	require.True(t, found)
	require.Same(t, origA, gotA)
	_, foundB := epMgr.Get("p/vpn-b")
	require.False(t, foundB)
	require.Equal(t, int32(1), created.Load())
}
