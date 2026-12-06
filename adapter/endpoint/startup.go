package endpoint

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// ErrCircularStartupDependency is returned when an endpoint's startup or
// underlay dial waits on itself directly or transitively through other
// endpoints.
var ErrCircularStartupDependency = errors.New("circular endpoint startup dependency")

// ErrInteractiveAuthRequired is returned when a startup-required dial encounters
// an endpoint waiting on interactive authentication (such as OpenVPN challenge,
// OpenConnect form/browser, or Tailscale AuthURL).
var ErrInteractiveAuthRequired = errors.New("interactive authentication required")

// IsStartupFastFailError reports whether err is a startup dependency error
// (circular dependency or interactive authentication requirement) that should
// be propagated immediately across multi-hop endpoint detours.
func IsStartupFastFailError(err error) bool {
	return errors.Is(err, ErrCircularStartupDependency) || errors.Is(err, ErrInteractiveAuthRequired)
}

// StartupNode uniquely identifies one endpoint instance in the startup
// dependency graph.
type StartupNode struct {
	tag string
}

func (n *StartupNode) Tag() string {
	if n == nil {
		return ""
	}
	return n.tag
}

type (
	startupOwnerContextKey struct{}
	startupDialContextKey  struct{}
)

// ContextWithStartupDial marks ctx as a startup-required download or probe
// (such as tailcat DERP map or initial Clash external UI download) so
// endpoints requiring interactive authentication fail fast with a clear error.
func ContextWithStartupDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, startupDialContextKey{}, true)
}

// IsStartupDialFromContext reports whether ctx was tagged by
// ContextWithStartupDial.
func IsStartupDialFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(startupDialContextKey{}).(bool)
	return v
}

// ContextWithStartupOwner marks ctx as an underlay operation performed on
// behalf of owner so downstream endpoint waits can detect cycles.
func ContextWithStartupOwner(ctx context.Context, owner *StartupNode) context.Context {
	if owner == nil {
		return ctx
	}
	return context.WithValue(ctx, startupOwnerContextKey{}, owner)
}

// StartupOwnerFromContext returns the endpoint instance that initiated an
// underlay operation, or nil for external callers.
func StartupOwnerFromContext(ctx context.Context) *StartupNode {
	if ctx == nil {
		return nil
	}
	owner, _ := ctx.Value(startupOwnerContextKey{}).(*StartupNode)
	return owner
}

type underlayDialer struct {
	N.Dialer
	owner *StartupNode
}

// WrapUnderlayDialer tags dialer calls with owner so downstream endpoints can
// detect underlay startup cycles while preserving Upstream() casts.
func WrapUnderlayDialer(dialer N.Dialer, owner *StartupNode) N.Dialer {
	if dialer == nil || owner == nil {
		return dialer
	}
	return &underlayDialer{
		Dialer: dialer,
		owner:  owner,
	}
}

func (d *underlayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.Dialer.DialContext(ContextWithStartupOwner(ctx, d.owner), network, destination)
}

func (d *underlayDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.Dialer.ListenPacket(ContextWithStartupOwner(ctx, d.owner), destination)
}

func (d *underlayDialer) Upstream() any {
	return d.Dialer
}

// StartupGraph tracks active wait-for edges between endpoint instances within a
// Box so direct and concurrent multi-endpoint startup cycles fail fast.
type StartupGraph struct {
	access  sync.Mutex
	waiting map[*StartupNode]map[*StartupNode]int
}

func NewStartupGraph() *StartupGraph {
	return &StartupGraph{
		waiting: make(map[*StartupNode]map[*StartupNode]int),
	}
}

func StartupGraphFromContext(ctx context.Context) *StartupGraph {
	if ctx == nil {
		return nil
	}
	return service.FromContext[*StartupGraph](ctx)
}

// CheckDirectSelf reports an immediate self-dependency when an endpoint's own
// underlay dials back into the same endpoint instance.
func CheckDirectSelf(ctx context.Context, target *StartupNode) error {
	if target == nil {
		return nil
	}
	owner := StartupOwnerFromContext(ctx)
	if owner == target {
		return E.Cause(ErrCircularStartupDependency, target.tag, " -> ", target.tag)
	}
	return nil
}

// BeginWait registers a wait edge owner -> target if ctx carries an underlay
// owner. If adding the edge would form a cycle, BeginWait returns an error
// wrapping ErrCircularStartupDependency immediately.
func (g *StartupGraph) BeginWait(ctx context.Context, target *StartupNode) (func(), error) {
	noop := func() {}
	if target == nil {
		return noop, nil
	}
	owner := StartupOwnerFromContext(ctx)
	if owner == nil {
		return noop, nil
	}
	if owner == target {
		return noop, E.Cause(ErrCircularStartupDependency, owner.tag, " -> ", target.tag)
	}
	if g == nil {
		return noop, nil
	}
	g.access.Lock()
	if path := g.findPathLocked(target, owner); len(path) > 0 {
		tags := make([]string, 0, len(path)+1)
		tags = append(tags, owner.tag)
		for _, node := range path {
			tags = append(tags, node.tag)
		}
		g.access.Unlock()
		return noop, E.Cause(ErrCircularStartupDependency, strings.Join(tags, " -> "))
	}
	edges := g.waiting[owner]
	if edges == nil {
		edges = make(map[*StartupNode]int)
		g.waiting[owner] = edges
	}
	edges[target]++
	g.access.Unlock()

	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() {
			g.access.Lock()
			if edges := g.waiting[owner]; edges != nil {
				if edges[target] <= 1 {
					delete(edges, target)
				} else {
					edges[target]--
				}
				if len(edges) == 0 {
					delete(g.waiting, owner)
				}
			}
			g.access.Unlock()
		})
	}, nil
}

func (g *StartupGraph) findPathLocked(from, to *StartupNode) []*StartupNode {
	visited := map[*StartupNode]bool{from: true}
	parent := make(map[*StartupNode]*StartupNode)
	queue := []*StartupNode{from}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for next := range g.waiting[current] {
			if next == to {
				path := []*StartupNode{to}
				for node := current; node != nil; node = parent[node] {
					path = append(path, node)
				}
				slices.Reverse(path)
				return path
			}
			if !visited[next] {
				visited[next] = true
				parent[next] = current
				queue = append(queue, next)
			}
		}
	}
	return nil
}

// StartupCoordinator manages idempotent, single-flight lazy startup,
// inbound-routing gating, first-ready tracking, and safe shutdown for one
// endpoint instance.
type StartupCoordinator struct {
	node *StartupNode

	access        sync.Mutex
	initialized   bool
	prepared      bool
	starting      bool
	started       bool
	closed        bool
	startErr      error
	done          chan struct{}
	startCancel   context.CancelFunc
	startScope    *adapter.Scope
	onClose       func()
	startedAtomic atomic.Bool
	closedAtomic  atomic.Bool
	inboundReady  atomic.Bool
	everReady     atomic.Bool
}

func NewStartupCoordinator(tag string) *StartupCoordinator {
	return &StartupCoordinator{
		node: &StartupNode{tag: tag},
	}
}

func (c *StartupCoordinator) Node() *StartupNode {
	return c.node
}

// Initialize binds the coordinator to the endpoint's lifecycle scope and
// registers a single cleanup entry on parentScope so lazy startup never calls
// parentScope.Add concurrently with Scope.Close.
func (c *StartupCoordinator) Initialize(parentScope *adapter.Scope, logger logger.ContextLogger, prepared bool, onClose func()) {
	c.access.Lock()
	if c.initialized {
		c.access.Unlock()
		return
	}
	c.initialized = true
	c.prepared = prepared
	c.onClose = onClose
	startCtx, startCancel := context.WithCancel(parentScope.Context())
	c.startCancel = startCancel
	c.startScope = adapter.NewScope(startCtx, logger)
	c.access.Unlock()
	parentScope.Add(c.Close)
}

// MarkPrepared marks StartStateStart preparation complete so lazy dialers may
// now trigger EnsureStarted.
func (c *StartupCoordinator) MarkPrepared() {
	c.access.Lock()
	c.prepared = true
	c.access.Unlock()
}

// Started reports whether the endpoint has completed startup and is not closed.
func (c *StartupCoordinator) Started() bool {
	return c.startedAtomic.Load() && !c.closedAtomic.Load()
}

// Closed reports whether Close has been initiated on the coordinator.
func (c *StartupCoordinator) Closed() bool {
	return c.closedAtomic.Load()
}

// InboundReady reports whether unsolicited inbound traffic may be forwarded to
// the router (enabled at PostStart and disabled first on Close).
func (c *StartupCoordinator) InboundReady() bool {
	return c.inboundReady.Load()
}

// EnableInbound opens the inbound gate once the endpoint reaches PostStart.
func (c *StartupCoordinator) EnableInbound() {
	c.access.Lock()
	if !c.closed && c.started {
		c.inboundReady.Store(true)
	}
	c.access.Unlock()
}

// EverReady reports whether the endpoint has reached a ready data-plane state
// at least once.
func (c *StartupCoordinator) EverReady() bool {
	return c.everReady.Load()
}

// MarkReady records that the endpoint has reached a ready data-plane state at
// least once.
func (c *StartupCoordinator) MarkReady() {
	c.everReady.Store(true)
}

// EnsureStarted runs startFn at most once across concurrent dialers and
// PostStart. Callers may cancel their own ctx without aborting the shared
// startup, which runs under the endpoint's private child scope.
func (c *StartupCoordinator) EnsureStarted(ctx context.Context, graph *StartupGraph, startFn func(scope *adapter.Scope) error) error {
	if c.startedAtomic.Load() && !c.closedAtomic.Load() {
		return nil
	}
	releaseWait, err := graph.BeginWait(ctx, c.node)
	if err != nil {
		return err
	}
	defer releaseWait()

	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return net.ErrClosed
	}
	if !c.initialized || !c.prepared {
		c.access.Unlock()
		return E.New("endpoint[", c.node.tag, "] is not initialized yet")
	}
	if c.started {
		c.access.Unlock()
		return nil
	}
	if c.startErr != nil {
		startErr := c.startErr
		c.access.Unlock()
		return startErr
	}
	if !c.starting {
		c.starting = true
		done := make(chan struct{})
		c.done = done
		startScope := c.startScope
		c.access.Unlock()

		go func() {
			err := startFn(startScope)
			if err != nil {
				_ = startScope.Close()
			}
			c.access.Lock()
			if err == nil && !c.closed {
				c.started = true
				c.startedAtomic.Store(true)
			} else if err != nil {
				c.startErr = err
				c.startScope = nil
			}
			c.starting = false
			close(done)
			c.access.Unlock()
		}()
		return c.waitStartDone(ctx, done)
	}
	done := c.done
	c.access.Unlock()
	return c.waitStartDone(ctx, done)
}

func (c *StartupCoordinator) waitStartDone(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if c.startErr != nil {
		return c.startErr
	}
	if !c.started {
		return os.ErrClosed
	}
	return nil
}

// Close disables inbound routing, cancels any in-flight startup, waits for the
// starter goroutine to exit, and closes all resources registered on the child
// scope in reverse order.
func (c *StartupCoordinator) Close() error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.closed = true
	c.inboundReady.Store(false)
	c.closedAtomic.Store(true)
	c.startedAtomic.Store(false)
	done := c.done
	startCancel := c.startCancel
	c.startCancel = nil
	onClose := c.onClose
	c.access.Unlock()

	if startCancel != nil {
		startCancel()
	}
	if onClose != nil {
		onClose()
	}
	if done != nil {
		<-done
	}
	c.access.Lock()
	startScope := c.startScope
	c.startScope = nil
	c.access.Unlock()
	if startScope != nil {
		return startScope.Close()
	}
	return nil
}
