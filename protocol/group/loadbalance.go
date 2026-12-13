package group

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"golang.org/x/net/publicsuffix"
)

func RegisterLoadBalance(registry *outbound.Registry) {
	outbound.Register[option.LoadBalanceOutboundOptions](registry, C.TypeLoadBalance, NewLoadBalance)
}

var (
	_ adapter.ConnectionOutboundGroup       = (*LoadBalance)(nil)
	_ adapter.LoadBalanceGroup              = (*LoadBalance)(nil)
	_ adapter.PreMatchOutboundGroup         = (*LoadBalance)(nil)
	_ adapter.PreMatchPeekableOutboundGroup = (*LoadBalance)(nil)
	_ adapter.InterfaceUpdateListener       = (*LoadBalance)(nil)
	_ adapter.Referrer                      = (*LoadBalance)(nil)
)

const (
	StrategyRoundRobin        = "round-robin"
	StrategyConsistentHashing = "consistent-hashing"
	StrategyStickySessions    = "sticky-sessions"
)

type LoadBalance struct {
	outbound.Adapter
	ctx                 context.Context
	outbound            adapter.OutboundManager
	logger              log.ContextLogger
	tags                []string
	link                string
	interval            time.Duration
	idleTimeout         time.Duration
	ttl                 time.Duration
	group               *LoadBalanceGroup
	checkAccess         sync.Mutex
	strategy            string
	providerAccess      sync.Mutex
	providerUpdateCheck providerUpdateCheckScheduler

	provider       adapter.ProviderManager
	providers      map[string]adapter.Provider
	outboundsCache map[string][]adapter.Outbound

	providerTags    []string
	exclude         *regexp.Regexp
	include         *regexp.Regexp
	useAllProviders bool
}

func NewLoadBalance(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.LoadBalanceOutboundOptions) (adapter.Outbound, error) {
	strategy := options.Strategy
	if strategy == "" {
		strategy = StrategyRoundRobin
	}
	switch strategy {
	case StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions:
	default:
		return nil, E.New("load-balance strategy not found: ", strategy)
	}
	outbound := &LoadBalance{
		Adapter:     outbound.NewAdapter(C.TypeLoadBalance, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:         ctx,
		outbound:    service.FromContext[adapter.OutboundManager](ctx),
		logger:      logger,
		tags:        options.Outbounds,
		link:        options.URL,
		interval:    time.Duration(options.Interval),
		ttl:         time.Duration(options.TTL),
		idleTimeout: time.Duration(options.IdleTimeout),
		strategy:    strategy,

		provider:       service.FromContext[adapter.ProviderManager](ctx),
		providers:      make(map[string]adapter.Provider),
		outboundsCache: make(map[string][]adapter.Outbound),

		providerTags:    options.Providers,
		exclude:         (*regexp.Regexp)(options.Exclude),
		include:         (*regexp.Regexp)(options.Include),
		useAllProviders: options.UseAllProviders,
	}
	tagSet := make(map[string]struct{}, len(outbound.tags))
	for _, tag := range outbound.tags {
		if _, loaded := tagSet[tag]; loaded {
			return nil, E.New("duplicate tag: ", tag)
		}
		tagSet[tag] = struct{}{}
	}
	return outbound, nil
}

func (s *LoadBalance) Dependencies() []string {
	var providerTags []string
	if !s.useAllProviders {
		providerTags = s.providerTags
	}
	return providerDependencies(
		s.Tag(),
		s.Adapter.Dependencies(),
		s.provider,
		providerTags,
		s.useAllProviders,
		s.exclude,
		s.include,
	)
}

func (s *LoadBalance) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		if stage == adapter.StartStateStarted {
			s.group.PostStart()
		}
		return nil
	}
	s.providerAccess.Lock()
	defer s.providerAccess.Unlock()
	if s.useAllProviders {
		var providerTags []string
		for _, provider := range s.provider.Providers() {
			providerTags = append(providerTags, provider.Tag())
			s.providers[provider.Tag()] = provider
		}
		s.providerTags = providerTags
	} else {
		for i, tag := range s.providerTags {
			provider, loaded := s.provider.Get(tag)
			if !loaded {
				return E.New("outbound provider ", i, " not found: ", tag)
			}
			s.providers[tag] = provider
		}
	}
	if len(s.tags)+len(s.providerTags) == 0 {
		return E.New("missing outbound and provider tags")
	}

	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	group, err := NewLoadBalanceGroup(s.ctx, s.outbound, s.logger, outbounds, s.link, s.interval, s.idleTimeout, s.ttl, s.strategy)
	if err != nil {
		return err
	}
	group.tag = s.Tag()
	s.group = group
	scope.Add(group.Close)
	for _, providerTag := range s.providerTags {
		p := s.providers[providerTag]
		element := p.RegisterCallback(s.onProviderUpdated)
		scope.Add(func() error { p.UnregisterCallback(element); return nil })
	}
	if len(s.providerTags) > 0 {
		// Outbounds a provider already holds (inline providers, or providers loaded
		// before this group was created) are members from the start.
		_, outbounds, outboundsCache, err := collectProviderOutbounds(
			s.Tag(),
			"",
			s.Adapter.Dependencies(),
			s.outbound,
			s.providers,
			s.providerTags,
			s.outboundsCache,
			s.exclude,
			s.include,
		)
		if err != nil {
			return err
		}
		s.outboundsCache = outboundsCache
		group.storeOutbounds(outbounds)
	}
	return nil
}

// A load-balance group has no global selection. Querying it must not consume
// round-robin state or create a sticky-session mapping.
func (s *LoadBalance) Selected(string) adapter.Outbound {
	return nil
}

func (s *LoadBalance) SelectConnection(metadata *adapter.InboundContext) adapter.Outbound {
	s.group.Touch()
	return s.group.Unwrap(metadata, true)
}

func (s *LoadBalance) AttachConnection(closer io.Closer) func() {
	return s.group.interruptGroup.Add(closer, true)
}

func (s *LoadBalance) All() []string {
	if s.group == nil {
		return slices.Clone(s.tags)
	}
	var all []string
	for _, outbound := range s.group.loadOutbounds() {
		all = append(all, outbound.Tag())
	}
	return all
}

func (s *LoadBalance) References() ([]string, []string) {
	if s.group == nil {
		return s.Dependencies(), nil
	}
	// Any candidate may be selected, including members supplied by providers.
	return s.All(), nil
}

func (s *LoadBalance) SelectPreMatchOutbound(metadata *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
	s.group.Touch()
	if s.group.selectPreMatchFn != nil {
		return s.group.selectPreMatchFn(metadata, selectOutbound)
	}
	var (
		preMatchOutbound adapter.Outbound
		preMatchAction   adapter.PreMatchAction
	)
	s.group.UnwrapPreMatch(metadata, func(outbound adapter.Outbound) bool {
		preMatchOutbound, preMatchAction = selectOutbound(outbound)
		if preMatchOutbound == nil {
			return false
		}
		if preMatchAction == adapter.PreMatchReject {
			return false
		}
		// Non-ICMP PreMatchLocal returns ActionAccept and falls back to L4
		// (where the handoff chain is reused or SelectConnection runs once),
		// so do not consume round-robin / fallback slots during L3 pre-match.
		if preMatchAction == adapter.PreMatchLocal && (metadata == nil || metadata.Network != N.NetworkICMP) {
			return false
		}
		return true
	})
	return preMatchOutbound, preMatchAction
}

func (s *LoadBalance) PeekPreMatchOutbound(metadata *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
	s.group.Touch()
	var (
		preMatchOutbound adapter.Outbound
		preMatchAction   adapter.PreMatchAction
	)
	s.group.UnwrapPreMatchPeek(metadata, func(outbound adapter.Outbound) bool {
		preMatchOutbound, preMatchAction = selectOutbound(outbound)
		return preMatchOutbound != nil
	})
	return preMatchOutbound, preMatchAction
}

func (s *LoadBalance) CommitPreMatchOutbound(metadata *adapter.InboundContext, candidate adapter.Outbound, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
	if candidate == nil || s.group.commitCandidateFn == nil {
		return s.SelectPreMatchOutbound(metadata, selectOutbound)
	}
	s.group.Touch()
	var (
		preMatchOutbound adapter.Outbound
		preMatchAction   adapter.PreMatchAction
	)
	s.group.commitCandidateFn(metadata, candidate, true, func(outbound adapter.Outbound) bool {
		preMatchOutbound, preMatchAction = selectOutbound(outbound)
		if preMatchOutbound == nil {
			return false
		}
		if preMatchAction == adapter.PreMatchReject {
			return false
		}
		if preMatchAction == adapter.PreMatchLocal && (metadata == nil || metadata.Network != N.NetworkICMP) {
			return false
		}
		return true
	})
	return preMatchOutbound, preMatchAction
}

func (s *LoadBalance) URLTest(ctx context.Context) (map[string]uint16, error) {
	return s.group.URLTest(ctx)
}

func (s *LoadBalance) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	return s.group.urlTest(ctx, force)
}

func (s *LoadBalance) CheckOutbounds() {
	s.group.CheckOutbounds(s.ctx, true)
}

func (s *LoadBalance) OnConnectionFailure(context.Context) {
	group := s.group
	go group.CheckOutbounds(group.ctx, true)
}

func (s *LoadBalance) InterfaceUpdated(ctx context.Context) {
	group := s.group
	if group == nil || !group.started.Load() {
		return
	}
	if group.pause.IsDevicePaused() || group.pause.IsNetworkPaused() {
		return
	}
	go func() {
		s.checkAccess.Lock()
		defer s.checkAccess.Unlock()
		if ctx.Err() != nil {
			return
		}
		group.CheckOutbounds(ctx, true)
	}()
}

func (s *LoadBalance) isGroupActive() bool {
	if !s.group.started.Load() {
		return false
	}
	return time.Since(s.group.lastActive.Load()) <= s.group.idleTimeout
}

func (s *LoadBalance) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.group.Touch()
	metadata := loadBalanceDialMetadata(ctx, network, destination)
	outbound := s.group.Unwrap(&metadata, true)
	if outbound == nil || !common.Contains(outbound.Network(), network) {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.DialContext(ctx, network, destination)
	if err == nil {
		return s.group.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx), interrupt.IsResourceDownloadFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	if adapter.ShouldNotifyConnectionFailure(ctx, err) {
		s.OnConnectionFailure(ctx)
	}
	return nil, err
}

func (s *LoadBalance) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.group.Touch()
	metadata := loadBalanceDialMetadata(ctx, N.NetworkUDP, destination)
	outbound := s.group.Unwrap(&metadata, true)
	if outbound == nil || !common.Contains(outbound.Network(), N.NetworkUDP) {
		return nil, E.New("missing supported outbound")
	}
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		return s.group.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx), interrupt.IsResourceDownloadFromContext(ctx)), nil
	}
	s.logger.ErrorContext(ctx, err)
	if adapter.ShouldNotifyConnectionFailure(ctx, err) {
		s.OnConnectionFailure(ctx)
	}
	return nil, err
}

func loadBalanceDialMetadata(ctx context.Context, network string, destination M.Socksaddr) adapter.InboundContext {
	var metadata adapter.InboundContext
	if original := adapter.ContextFrom(ctx); original != nil {
		metadata = *original
	}
	metadata.Network = network
	metadata.Destination = destination
	return metadata
}

func (s *LoadBalance) onProviderUpdated(tag string) error {
	s.providerAccess.Lock()
	_, outbounds, outboundsCache, err := collectProviderOutbounds(
		s.Tag(),
		tag,
		s.Adapter.Dependencies(),
		s.outbound,
		s.providers,
		s.providerTags,
		s.outboundsCache,
		s.exclude,
		s.include,
	)
	if err != nil {
		s.providerAccess.Unlock()
		return E.Cause(err, s.Tag())
	}
	s.outboundsCache = outboundsCache
	s.group.storeOutbounds(outbounds)
	s.providerAccess.Unlock()
	if s.group.history != nil {
		s.group.history.NotifyUpdated()
	}
	if s.isGroupActive() {
		s.group.access.Lock()
		if s.group.ticker != nil && (s.group.pause == nil || !s.group.pause.IsPaused()) {
			s.group.ticker.Reset(s.group.interval)
		}
		s.group.access.Unlock()
		s.providerUpdateCheck.Schedule(func() {
			_, _ = s.group.urlTestWait(s.ctx, false)
		})
	}
	return nil
}

type outboundMatcher = func(outbound adapter.Outbound) bool

type strategyFn = func(metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound

type selectPreMatchFn = func(metadata *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction)

type commitCandidateFn = func(metadata *adapter.InboundContext, candidate adapter.Outbound, touch bool, matcher outboundMatcher) adapter.Outbound

type LoadBalanceGroup struct {
	ctx context.Context
	// router                       adapter.Router
	tag               string
	outbound          adapter.OutboundManager
	pause             pause.Manager
	pauseCallback     *list.Element[pause.Callback]
	logger            log.Logger
	outbounds         []adapter.Outbound
	outboundsAccess   sync.RWMutex
	link              string
	interval          time.Duration
	idleTimeout       time.Duration
	ttl               time.Duration
	history           *urltest.HistoryStorage
	checking          sync.Mutex
	fallbackIdx       atomic.Uint32
	fallbackAccess    sync.Mutex
	interruptGroup    *interrupt.Group
	access            sync.Mutex
	ticker            *time.Ticker
	close             chan struct{}
	started           atomic.Bool
	closed            bool
	lastActive        common.TypedValue[time.Time]
	strategyFn        strategyFn
	selectPreMatchFn  selectPreMatchFn
	commitCandidateFn commitCandidateFn
}

func NewLoadBalanceGroup(ctx context.Context, outboundManager adapter.OutboundManager, logger log.Logger, outbounds []adapter.Outbound, link string, interval time.Duration, idleTimeout time.Duration, ttl time.Duration, strategy string) (*LoadBalanceGroup, error) {
	if interval == 0 {
		interval = C.DefaultURLTestInterval
	}
	if idleTimeout == 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		return nil, E.New("interval must be less or equal than idle_timeout")
	}
	if ttl == 0 {
		ttl = time.Minute * 10
	}
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	if history == nil {
		return nil, E.New("missing URL test history storage")
	}
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	loadBalanceGroup := &LoadBalanceGroup{
		ctx:            ctx,
		outbound:       outboundManager,
		logger:         logger,
		link:           link,
		interval:       interval,
		idleTimeout:    idleTimeout,
		ttl:            ttl,
		history:        history,
		close:          make(chan struct{}),
		pause:          service.FromContext[pause.Manager](ctx),
		interruptGroup: interrupt.NewGroup(),
	}
	loadBalanceGroup.storeOutbounds(outbounds)
	switch strategy {
	case StrategyRoundRobin:
		loadBalanceGroup.strategyFn = strategyRoundRobin(loadBalanceGroup, link)
	case StrategyConsistentHashing:
		loadBalanceGroup.strategyFn = strategyConsistentHashing(loadBalanceGroup, link)
	case StrategyStickySessions:
		loadBalanceGroup.strategyFn = strategyStickySessions(loadBalanceGroup, link)
	}
	return loadBalanceGroup, nil
}

func (g *LoadBalanceGroup) PostStart() {
	g.access.Lock()
	defer g.access.Unlock()
	g.started.Store(true)
	g.lastActive.Store(time.Now())
	go g.CheckOutbounds(g.ctx, false)
}

func (g *LoadBalanceGroup) Touch() {
	g.access.Lock()
	defer g.access.Unlock()
	if !g.started.Load() || g.closed {
		return
	}
	if g.ticker != nil {
		g.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(g.interval)
	g.ticker = ticker
	g.pauseCallback = pause.RegisterTicker(g.pause, ticker, g.interval, nil)
	go g.loopCheck(ticker, g.close)
}

func (g *LoadBalanceGroup) Close() error {
	g.access.Lock()
	defer g.access.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	g.started.Store(false)
	if g.ticker != nil {
		g.ticker.Stop()
		g.ticker = nil
		g.pause.UnregisterCallback(g.pauseCallback)
		g.pauseCallback = nil
	}
	if g.close != nil {
		close(g.close)
	}
	return nil
}

func (g *LoadBalanceGroup) loopCheck(ticker *time.Ticker, closeChan <-chan struct{}) {
	if time.Since(g.lastActive.Load()) > g.interval {
		g.lastActive.Store(time.Now())
		g.CheckOutbounds(g.ctx, false)
	}
	for {
		select {
		case <-closeChan:
			return
		case <-ticker.C:
		}
		if time.Since(g.lastActive.Load()) > g.idleTimeout {
			g.access.Lock()
			if g.ticker == ticker {
				ticker.Stop()
				g.ticker = nil
				g.pause.UnregisterCallback(g.pauseCallback)
				g.pauseCallback = nil
			}
			g.access.Unlock()
			return
		}
		g.CheckOutbounds(g.ctx, false)
	}
}

func (g *LoadBalanceGroup) CheckOutbounds(ctx context.Context, force bool) {
	_, _ = g.urlTest(ctx, force)
}

func (g *LoadBalanceGroup) URLTest(ctx context.Context) (map[string]uint16, error) {
	return g.urlTest(ctx, true)
}

func (g *LoadBalanceGroup) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	if !g.checking.TryLock() {
		return make(map[string]uint16), nil
	}
	defer g.checking.Unlock()
	return g.urlTestLocked(ctx, force)
}

func (g *LoadBalanceGroup) urlTestWait(ctx context.Context, force bool) (map[string]uint16, error) {
	g.checking.Lock()
	defer g.checking.Unlock()
	return g.urlTestLocked(ctx, force)
}

func (g *LoadBalanceGroup) urlTestLocked(ctx context.Context, force bool) (map[string]uint16, error) {
	ctx = urltest.ContextWithUnifiedDelay(ctx, urltest.UnifiedDelayFromContext(g.ctx))
	outbounds := g.loadOutbounds()
	result := urlTestOutbounds(ctx, g.outbound, g.history, g.logger, outbounds, g.link, g.interval, force)
	if g.tag != "" {
		updateLoadBalanceURLTestHistory(g.outbound, g.history, g.tag, outbounds)
	}
	g.history.NotifyUpdated()
	g.access.Lock()
	if g.ticker != nil && (g.pause == nil || !g.pause.IsPaused()) {
		g.ticker.Reset(g.interval)
	}
	g.access.Unlock()
	return result, nil
}

func updateLoadBalanceURLTestHistory(outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, tag string, outbounds []adapter.Outbound) *adapter.URLTestHistory {
	leaves := collectLoadBalanceURLTestLeafHistory(outboundManager, history, outbounds, make(map[string]bool))
	return updateLoadBalanceURLTestHistoryFromLeaves(history, tag, leaves)
}

// collectLoadBalanceURLTestLeafHistory follows the selected member of selector-like groups,
// but includes every member of load-balance groups, which have no global selection.
func collectLoadBalanceURLTestLeafHistory(outboundManager adapter.OutboundManager, history *urltest.HistoryStorage, outbounds []adapter.Outbound, visiting map[string]bool) map[string]*adapter.URLTestHistory {
	leaves := make(map[string]*adapter.URLTestHistory)
	for _, detour := range outbounds {
		if detour == nil {
			continue
		}
		if outboundGroup, isGroup := detour.(adapter.OutboundGroup); isGroup {
			tag := outboundGroup.Tag()
			if visiting[tag] {
				continue
			}
			visiting[tag] = true
			var members []adapter.Outbound
			if _, isLoadBalance := outboundGroup.(adapter.LoadBalanceGroup); isLoadBalance {
				members = common.FilterNotNil(common.Map(outboundGroup.All(), func(it string) adapter.Outbound {
					member, _ := outboundManager.Outbound(it)
					return member
				}))
			} else if selected := outboundGroup.Selected(N.NetworkTCP); selected != nil {
				members = []adapter.Outbound{selected}
			}
			groupLeaves := collectLoadBalanceURLTestLeafHistory(outboundManager, history, members, visiting)
			delete(visiting, tag)
			maps.Copy(leaves, groupLeaves)
			if _, isLoadBalance := outboundGroup.(adapter.LoadBalanceGroup); isLoadBalance {
				updateLoadBalanceURLTestHistoryFromLeaves(history, tag, groupLeaves)
			}
			continue
		}
		if leafHistory := history.LoadURLTestHistory(detour.Tag()); leafHistory != nil {
			leaves[detour.Tag()] = leafHistory
		}
	}
	return leaves
}

func updateLoadBalanceURLTestHistoryFromLeaves(history *urltest.HistoryStorage, tag string, leaves map[string]*adapter.URLTestHistory) *adapter.URLTestHistory {
	if len(leaves) == 0 {
		if history.LoadURLTestHistory(tag) != nil {
			history.DeleteURLTestHistory(tag)
		}
		return nil
	}
	var (
		totalDelay uint64
		oldestTime time.Time
		first      = true
	)
	for _, leafHistory := range leaves {
		totalDelay += uint64(leafHistory.Delay)
		if first || leafHistory.Time.Before(oldestTime) {
			oldestTime = leafHistory.Time
			first = false
		}
	}
	// A load-balance group can route through any available leaf, so its delay is
	// represented by the arithmetic mean instead of a fabricated selected leaf.
	groupHistory := &adapter.URLTestHistory{
		Time:  oldestTime,
		Delay: uint16(totalDelay / uint64(len(leaves))),
	}
	history.StoreURLTestHistory(tag, groupHistory)
	return groupHistory
}

func (g *LoadBalanceGroup) Unwrap(metadata *adapter.InboundContext, touch bool) adapter.Outbound {
	return g.strategyFn(metadata, touch, nil)
}

func (g *LoadBalanceGroup) UnwrapPreMatch(metadata *adapter.InboundContext, matcher outboundMatcher) adapter.Outbound {
	return g.strategyFn(metadata, true, matcher)
}

func (g *LoadBalanceGroup) UnwrapPreMatchPeek(metadata *adapter.InboundContext, matcher outboundMatcher) adapter.Outbound {
	return g.strategyFn(metadata, false, matcher)
}

func (g *LoadBalanceGroup) AliveForTestUrl(proxy adapter.Outbound) bool {
	return g.aliveForTestURL(proxy, N.NetworkTCP, make(map[string]bool))
}

func (g *LoadBalanceGroup) aliveForTestURL(proxy adapter.Outbound, network string, checked map[string]bool) bool {
	if proxy == nil || checked[proxy.Tag()] {
		return false
	}
	checked[proxy.Tag()] = true
	if nested, isLoadBalance := proxy.(adapter.LoadBalanceGroup); isLoadBalance {
		for _, memberTag := range nested.All() {
			member, loaded := g.outbound.Outbound(memberTag)
			if loaded && g.aliveForTestURL(member, network, checked) {
				return true
			}
		}
		return false
	}
	if selectedGroup, isGroup := proxy.(adapter.OutboundGroup); isGroup {
		return g.aliveForTestURL(selectedGroup.Selected(network), network, checked)
	}
	if !slices.Contains(proxy.Network(), network) {
		return false
	}
	return g.history.LoadURLTestHistory(proxy.Tag()) != nil
}

func metadataNetwork(metadata *adapter.InboundContext) string {
	if metadata != nil && metadata.Network != "" {
		return metadata.Network
	}
	return N.NetworkTCP
}

func (g *LoadBalanceGroup) supportsNetwork(proxy adapter.Outbound, network string, checked map[string]bool) bool {
	if proxy == nil || checked[proxy.Tag()] {
		return false
	}
	checked[proxy.Tag()] = true
	if nested, isLoadBalance := proxy.(adapter.LoadBalanceGroup); isLoadBalance {
		for _, memberTag := range nested.All() {
			member, loaded := g.outbound.Outbound(memberTag)
			if loaded && g.supportsNetwork(member, network, checked) {
				return true
			}
		}
		return false
	}
	if selectedGroup, isGroup := proxy.(adapter.OutboundGroup); isGroup {
		return g.supportsNetwork(selectedGroup.Selected(network), network, checked)
	}
	return slices.Contains(proxy.Network(), network)
}

func (g *LoadBalanceGroup) filterOutboundsByNetwork(outbounds []adapter.Outbound, network string) []adapter.Outbound {
	var filtered []adapter.Outbound
	for _, proxy := range outbounds {
		if g.supportsNetwork(proxy, network, make(map[string]bool)) {
			filtered = append(filtered, proxy)
		}
	}
	return filtered
}

func (g *LoadBalanceGroup) aliveForMetadata(proxy adapter.Outbound, metadata *adapter.InboundContext) bool {
	return g.aliveForTestURL(proxy, metadataNetwork(metadata), make(map[string]bool))
}

func (g *LoadBalanceGroup) nextFallback(outbounds []adapter.Outbound, metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound {
	g.fallbackAccess.Lock()
	defer g.fallbackAccess.Unlock()
	if len(outbounds) == 0 {
		return nil
	}
	candidates := g.filterOutboundsByNetwork(outbounds, metadataNetwork(metadata))
	if len(candidates) == 0 {
		return nil
	}
	length := len(candidates)
	nextIndex := g.fallbackIdx.Load() + 1
	outbound := candidates[int(nextIndex)%length]
	if matcher != nil && !matcher(outbound) {
		return nil
	}
	if touch {
		g.fallbackIdx.Store(nextIndex)
	}
	return outbound
}

func (g *LoadBalanceGroup) loadOutbounds() []adapter.Outbound {
	g.outboundsAccess.RLock()
	defer g.outboundsAccess.RUnlock()
	return g.outbounds
}

func (g *LoadBalanceGroup) storeOutbounds(outbounds []adapter.Outbound) {
	g.outboundsAccess.Lock()
	g.outbounds = outbounds
	g.outboundsAccess.Unlock()
}

func getKey(metadata *adapter.InboundContext) string {
	if metadata == nil {
		return ""
	}

	var metadataHost string
	if metadata.Destination.IsDomain() {
		metadataHost = metadata.Destination.Fqdn
	} else if metadata.SniffHost != "" {
		metadataHost = metadata.SniffHost
	} else {
		metadataHost = metadata.Domain
	}

	metadataHost = adapter.NormalizeDomainForMatch(metadataHost)
	if metadataHost != "" {
		// ip host
		if ip := net.ParseIP(metadataHost); ip != nil {
			return metadataHost
		}

		if etld, err := publicsuffix.EffectiveTLDPlusOne(metadataHost); err == nil {
			return etld
		}
	}

	var destinationAddr netip.Addr
	if len(metadata.DestinationAddresses) > 0 {
		destinationAddr = metadata.DestinationAddresses[0]
	} else {
		destinationAddr = metadata.Destination.Addr
	}

	if !destinationAddr.IsValid() {
		return ""
	}

	return destinationAddr.String()
}

func getKeyWithSrcAndDst(metadata *adapter.InboundContext) string {
	dst := getKey(metadata)
	src := ""
	if metadata != nil {
		src = metadata.Source.Addr.String()
	}

	return fmt.Sprintf("%s%s", src, dst)
}

func jumpHash(key uint64, buckets int32) int32 {
	var b, j int64

	for j < int64(buckets) {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}

	return int32(b)
}

func strategyRoundRobin(g *LoadBalanceGroup, url string) strategyFn {
	idx := 0
	idxMutex := sync.Mutex{}
	return func(metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound {
		idxMutex.Lock()
		defer idxMutex.Unlock()

		outbounds := g.loadOutbounds()
		i := 0
		length := len(outbounds)

		for ; i < length; i++ {
			id := (idx + i) % length
			proxy := outbounds[id]
			if g.aliveForMetadata(proxy, metadata) {
				i++
				if matcher != nil && !matcher(proxy) {
					return nil
				}
				if touch {
					idx = (idx + i) % length
				}
				return proxy
			}
		}

		return g.nextFallback(outbounds, metadata, touch, matcher)
	}
}

func strategyConsistentHashing(g *LoadBalanceGroup, url string) strategyFn {
	maxRetry := 5
	hash := maphash.NewHasher[string]()
	return func(metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound {
		outbounds := g.loadOutbounds()
		key := hash.Hash(getKey(metadata))
		if len(outbounds) == 0 {
			return nil
		}
		buckets := int32(len(outbounds))
		for i := 0; i < maxRetry; i, key = i+1, key+1 {
			idx := jumpHash(key, buckets)
			proxy := outbounds[idx]
			if g.aliveForMetadata(proxy, metadata) {
				if matcher != nil && !matcher(proxy) {
					return nil
				}
				return proxy
			}
		}

		// when availability is poor, traverse the entire list to get the available nodes
		for _, proxy := range outbounds {
			if g.aliveForMetadata(proxy, metadata) {
				if matcher != nil && !matcher(proxy) {
					return nil
				}
				return proxy
			}
		}

		return g.nextFallback(outbounds, metadata, touch, matcher)
	}
}

func strategyStickySessions(g *LoadBalanceGroup, url string) strategyFn {
	return strategyStickySessionsWithIndex(g, func(key uint64, length int) int {
		return int(jumpHash(key+uint64(time.Now().UnixNano()), int32(length)))
	})
}

func findOutboundByTag(outbounds []adapter.Outbound, tag string) adapter.Outbound {
	for _, proxy := range outbounds {
		if proxy.Tag() == tag {
			return proxy
		}
	}
	return nil
}

func strategyStickySessionsWithIndex(g *LoadBalanceGroup, selectIndex func(key uint64, length int) int) strategyFn {
	maxRetry := 5
	lruCache := common.Must1(freelru.New[uint64, string](1000, maphash.NewHasher[uint64]().Hash32, true))
	lruCache.SetLifetime(g.ttl)
	hash := maphash.NewHasher[string]()
	g.selectPreMatchFn = func(metadata *adapter.InboundContext, selectOutbound func(adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction)) (adapter.Outbound, adapter.PreMatchAction) {
		outbounds := g.loadOutbounds()
		length := len(outbounds)
		if length == 0 {
			return nil, adapter.PreMatchContinue
		}
		key := hash.Hash(getKeyWithSrcAndDst(metadata))
		shouldPersist := func(selected adapter.Outbound, action adapter.PreMatchAction) bool {
			if action == adapter.PreMatchReject {
				return false
			}
			if action == adapter.PreMatchLocal && (metadata == nil || metadata.Network != N.NetworkICMP) {
				return false
			}
			// Persist PreMatchFlow, ICMP PreMatchLocal, and PreMatchContinue (so L4 replays
			// the same sticky member for non-L3 outbounds).
			return selected != nil || action == adapter.PreMatchContinue
		}
		if cachedTag, has := lruCache.Peek(key); has {
			if candidate := findOutboundByTag(outbounds, cachedTag); candidate != nil && g.aliveForMetadata(candidate, metadata) {
				selected, action := selectOutbound(candidate)
				if shouldPersist(selected, action) {
					lruCache.Get(key)
				}
				return selected, action
			}
		}
		var (
			cachedTag string
			has       bool
		)
		cachedTag, has = lruCache.Peek(key)
		var candidate adapter.Outbound
		if has {
			candidate = findOutboundByTag(outbounds, cachedTag)
		}
		validMapping := candidate != nil
		attempts := maxRetry - 1
		if !validMapping {
			attempts = maxRetry
		}
		for range attempts {
			proxy := outbounds[selectIndex(key, length)]
			if g.aliveForMetadata(proxy, metadata) {
				selected, action := selectOutbound(proxy)
				if shouldPersist(selected, action) {
					lruCache.Add(key, proxy.Tag())
				}
				return selected, action
			}
		}
		for _, proxy := range outbounds {
			if g.aliveForMetadata(proxy, metadata) {
				selected, action := selectOutbound(proxy)
				if shouldPersist(selected, action) {
					lruCache.Add(key, proxy.Tag())
				}
				return selected, action
			}
		}
		network := metadataNetwork(metadata)
		candidates := g.filterOutboundsByNetwork(outbounds, network)
		if len(candidates) == 0 {
			return nil, adapter.PreMatchContinue
		}
		var fbProxy adapter.Outbound
		if validMapping && g.supportsNetwork(candidate, network, make(map[string]bool)) {
			fbProxy = candidate
		} else {
			fbProxy = candidates[int(jumpHash(key, int32(len(candidates))))]
		}
		selected, action := selectOutbound(fbProxy)
		if shouldPersist(selected, action) {
			lruCache.Add(key, fbProxy.Tag())
		}
		return selected, action
	}
	g.commitCandidateFn = func(metadata *adapter.InboundContext, preferred adapter.Outbound, touch bool, matcher outboundMatcher) adapter.Outbound {
		if preferred == nil {
			return nil
		}
		outbounds := g.loadOutbounds()
		if len(outbounds) == 0 {
			return nil
		}
		key := hash.Hash(getKeyWithSrcAndDst(metadata))
		if cachedTag, has := lruCache.Peek(key); has {
			if cached := findOutboundByTag(outbounds, cachedTag); cached != nil && g.aliveForMetadata(cached, metadata) {
				if cached != preferred {
					return nil
				}
				matched := matcher == nil || matcher(cached)
				if touch && matched {
					lruCache.Get(key)
				}
				if !matched {
					return nil
				}
				return cached
			}
		}
		if !slices.Contains(outbounds, preferred) {
			return nil
		}
		eligible := g.aliveForMetadata(preferred, metadata)
		if !eligible {
			anyAlive := false
			for _, proxy := range outbounds {
				if g.aliveForMetadata(proxy, metadata) {
					anyAlive = true
					break
				}
			}
			eligible = !anyAlive && g.supportsNetwork(preferred, metadataNetwork(metadata), make(map[string]bool))
		}
		if !eligible {
			return nil
		}
		matched := matcher == nil || matcher(preferred)
		if touch && matched {
			lruCache.Add(key, preferred.Tag())
		}
		if !matched {
			return nil
		}
		return preferred
	}
	return func(metadata *adapter.InboundContext, touch bool, matcher outboundMatcher) adapter.Outbound {
		outbounds := g.loadOutbounds()
		key := hash.Hash(getKeyWithSrcAndDst(metadata))
		length := len(outbounds)
		if length == 0 {
			return nil
		}
		var (
			cachedTag string
			has       bool
		)
		if matcher == nil {
			cachedTag, has = lruCache.Get(key)
		} else {
			cachedTag, has = lruCache.Peek(key)
		}
		var candidate adapter.Outbound
		if has {
			candidate = findOutboundByTag(outbounds, cachedTag)
		}
		validMapping := candidate != nil
		if validMapping && g.aliveForMetadata(candidate, metadata) {
			matched := matcher == nil || matcher(candidate)
			if matcher != nil && touch {
				lruCache.Get(key)
			}
			if !matched {
				return nil
			}
			return candidate
		}

		attempts := maxRetry - 1
		if !validMapping {
			attempts = maxRetry
		}
		for range attempts {
			proxy := outbounds[selectIndex(key, length)]
			if g.aliveForMetadata(proxy, metadata) {
				matched := matcher == nil || matcher(proxy)
				if touch {
					lruCache.Add(key, proxy.Tag())
				}
				if !matched {
					return nil
				}
				return proxy
			}
		}

		// When availability is poor, scan all members before falling back.
		for _, proxy := range outbounds {
			if g.aliveForMetadata(proxy, metadata) {
				matched := matcher == nil || matcher(proxy)
				if touch {
					lruCache.Add(key, proxy.Tag())
				}
				if !matched {
					return nil
				}
				return proxy
			}
		}

		network := metadataNetwork(metadata)
		candidates := g.filterOutboundsByNetwork(outbounds, network)
		if len(candidates) == 0 {
			return nil
		}
		var fbProxy adapter.Outbound
		if validMapping && g.supportsNetwork(candidate, network, make(map[string]bool)) {
			fbProxy = candidate
		} else {
			fbProxy = candidates[int(jumpHash(key, int32(len(candidates))))]
		}
		matched := matcher == nil || matcher(fbProxy)
		if touch {
			lruCache.Add(key, fbProxy.Tag())
		}
		if !matched {
			return nil
		}
		return fbProxy
	}
}
