package route

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/expiringmap"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/task"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

var (
	_ adapter.Router                = (*Router)(nil)
	_ adapter.RouteRuleStatusSource = (*Router)(nil)
)

type Router struct {
	ctx                           context.Context
	logger                        log.ContextLogger
	inbound                       adapter.InboundManager
	outbound                      adapter.OutboundManager
	provider                      adapter.ProviderManager
	dns                           adapter.DNSRouter
	dnsTransport                  adapter.DNSTransportManager
	connection                    adapter.ConnectionManager
	network                       adapter.NetworkManager
	httpClientManager             adapter.HTTPClientManager
	rules                         []adapter.Rule
	ruleByUUID                    map[string]adapter.Rule
	ruleStatusAccess              sync.Mutex
	ruleStatusClosed              bool
	ruleStatusNextID              uint64
	ruleStatusHandlers            map[uint64]func()
	staticFindProcessLevel        process.FindLevel
	ruleSetFindProcessLevel       atomic.Uint32
	ruleSetFindProcessLevelAccess sync.Mutex
	hasUpdatableRuleSet           bool
	needFindNeighbor              bool
	leaseFiles                    []string
	ruleSets                      []adapter.RuleSet
	ruleSetMap                    map[string]adapter.RuleSet
	ruleSetUpdater                *R.RuleSetUpdater
	processSearcher               process.Searcher
	processCache                  *freelru.Cache[processCacheKey, processCacheEntry]
	neighborResolver              adapter.NeighborResolver
	pauseManager                  pause.Manager
	trackers                      []adapter.ConnectionTracker
	platformInterface             adapter.PlatformInterface

	lazyAndroidProcessPath bool
	processCacheGeneration atomic.Uint64

	quicSniffCache             *expiringmap.Map[quicSniffCacheKey, string]
	defaultDomainMatchStrategy C.DomainMatchStrategy
	reloadChan                 chan<- struct{}
}

func NewRouter(ctx context.Context, logFactory log.Factory, options option.RouteOptions, dnsOptions option.DNSOptions, reloadChan chan<- struct{}) *Router {
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	var findProcessLevel process.FindLevel
	if options.FindProcess || hasRule(options.Rules, isProcessPathRule) || hasDNSRule(dnsOptions.Rules, isProcessPathDNSRule) {
		findProcessLevel = process.FindLevelPath
	} else if hasRule(options.Rules, isProcessOwnerRule) || hasDNSRule(dnsOptions.Rules, isProcessOwnerDNSRule) || C.IsAndroid && platformInterface != nil {
		findProcessLevel = process.FindLevelOwner
	}
	return &Router{
		ctx:                    ctx,
		logger:                 logFactory.NewLogger("router"),
		inbound:                service.FromContext[adapter.InboundManager](ctx),
		outbound:               service.FromContext[adapter.OutboundManager](ctx),
		provider:               service.FromContext[adapter.ProviderManager](ctx),
		dns:                    service.FromContext[adapter.DNSRouter](ctx),
		dnsTransport:           service.FromContext[adapter.DNSTransportManager](ctx),
		connection:             service.FromContext[adapter.ConnectionManager](ctx),
		network:                service.FromContext[adapter.NetworkManager](ctx),
		httpClientManager:      service.FromContext[adapter.HTTPClientManager](ctx),
		rules:                  make([]adapter.Rule, 0, len(options.Rules)),
		ruleByUUID:             make(map[string]adapter.Rule),
		ruleSetMap:             make(map[string]adapter.RuleSet),
		staticFindProcessLevel: findProcessLevel,
		needFindNeighbor:       hasRule(options.Rules, isNeighborRule) || hasDNSRule(dnsOptions.Rules, isNeighborDNSRule) || hasLocalNeighborDNSServer(dnsOptions.Servers) || options.FindNeighbor,
		leaseFiles:             options.DHCPLeaseFiles,
		pauseManager:           service.FromContext[pause.Manager](ctx),
		platformInterface:      platformInterface,

		defaultDomainMatchStrategy: C.DomainMatchStrategy(options.DefaultDomainMatchStrategy),
		reloadChan:                 reloadChan,
	}
}

func (r *Router) Initialize(rules []option.Rule, ruleSets []option.RuleSet) error {
	if r.defaultDomainMatchStrategy == C.DomainMatchStrategyFQDNOnly || r.defaultDomainMatchStrategy == C.DomainMatchStrategySniffHostOnly {
		return E.New("default_domain_match_strategy cannot be fqdn_only or sniffhost_only")
	}
	for i, options := range rules {
		err := R.ValidateNoNestedRuleActions(options)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		rule, err := R.NewRule(r.ctx, r.logger, options, true)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		uuid := rule.UUID()
		R.SetRuleStatusChangeCallback(rule, r.notifyRuleStatusChanged)
		r.rules = append(r.rules, rule)
		r.ruleByUUID[uuid] = rule
	}
	for i, options := range ruleSets {
		for _, tag := range options.Tag {
			if _, exists := r.ruleSetMap[tag]; exists {
				return E.New("duplicate rule-set tag: ", tag)
			}
			ruleSet, err := R.NewRuleSet(r.ctx, r.logger, tag, options)
			if err != nil {
				return E.Cause(err, "parse rule-set[", i, "]")
			}
			r.ruleSets = append(r.ruleSets, ruleSet)
			r.ruleSetMap[tag] = ruleSet
			if options.Type != C.RuleSetTypeInline {
				r.hasUpdatableRuleSet = true
			}
		}
	}
	return nil
}

func (r *Router) ValidateRuleActions() error {
	return r.validateRuleActions(true)
}

func (r *Router) ValidateDeferredRuleActions() error {
	return r.validateRuleActions(false)
}

func (r *Router) validateRuleActions(deferDynamicProviders bool) error {
	for i, rule := range r.rules {
		var outboundTag, serverTag string
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			outboundTag = action.Outbound
		case *R.RuleActionBypass:
			outboundTag = action.Outbound
		case *R.RuleActionResolve:
			serverTag = action.Server
		}
		if outboundTag != "" {
			if _, loaded := r.outbound.Outbound(outboundTag); !loaded {
				if !deferDynamicProviders || !r.isDeferredProviderOutbound(outboundTag) {
					return E.New("rule[", i, "]: outbound not found: ", outboundTag)
				}
			}
		}
		if serverTag != "" {
			if _, loaded := r.dnsTransport.Transport(serverTag); !loaded {
				return E.New("rule[", i, "]: DNS server not found: ", serverTag)
			}
		}
	}
	return nil
}

func (r *Router) isDeferredProviderOutbound(tag string) bool {
	if r.provider == nil {
		return false
	}
	for _, provider := range r.provider.Providers() {
		switch provider.Type() {
		case C.ProviderTypeLocal, C.ProviderTypeRemote:
			prefix := provider.Tag() + "/"
			if strings.HasPrefix(tag, prefix) && len(tag) > len(prefix) {
				return true
			}
		}
	}
	return false
}

func (r *Router) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	switch stage {
	case adapter.StartStateInitialize:
		r.quicSniffCache = expiringmap.New[quicSniffCacheKey, string](quicSniffCacheTTL)
		scope.Add(func() error {
			r.ruleStatusAccess.Lock()
			r.ruleStatusClosed = true
			clear(r.ruleStatusHandlers)
			r.ruleStatusAccess.Unlock()
			return nil
		})
		scope.Add(func() error {
			r.quicSniffCache.Close()
			return nil
		})
		for _, ruleSet := range r.ruleSets {
			scope.Add(ruleSet.Close)
		}
		if r.needFindNeighbor {
			if r.platformInterface != nil && r.platformInterface.UsePlatformNeighborResolver() {
				monitor.Start("initialize neighbor resolver")
				resolver := newPlatformNeighborResolver(r.logger, r.platformInterface)
				err := resolver.Start()
				monitor.Finish()
				if err != nil {
					r.logger.Error(E.Cause(err, "start neighbor resolver"))
				} else {
					r.neighborResolver = resolver
					scope.Add(resolver.Close)
				}
			} else {
				monitor.Start("initialize neighbor resolver")
				resolver, err := newNeighborResolver(r.logger, r.leaseFiles)
				monitor.Finish()
				if err != nil {
					if err != os.ErrInvalid {
						r.logger.Error(E.Cause(err, "create neighbor resolver"))
					}
				} else {
					err = resolver.Start()
					if err != nil {
						r.logger.Error(E.Cause(err, "start neighbor resolver"))
					} else {
						r.neighborResolver = resolver
						scope.Add(resolver.Close)
					}
				}
			}
		}
	case adapter.StartStateStart:
		var startContext *adapter.HTTPStartContext
		if len(r.ruleSets) > 0 {
			monitor.Start("initialize rule-set")
			startContext = adapter.NewHTTPStartContext()
			var ruleSetStartGroup task.Group
			for i, ruleSet := range r.ruleSets {
				ruleSetInPlace := ruleSet
				ruleSetStartGroup.Append0(func(ctx context.Context) error {
					err := ruleSetInPlace.StartContext(ctx, startContext)
					if err != nil {
						return E.Cause(err, "initialize rule-set[", i, "]")
					}
					return nil
				})
			}
			if C.IsIos {
				ruleSetStartGroup.Concurrency(1)
			} else {
				ruleSetStartGroup.Concurrency(5)
			}
			ruleSetStartGroup.FastFail()
			err := ruleSetStartGroup.Run(r.ctx)
			monitor.Finish()
			if err != nil {
				return err
			}
			if C.IsIos {
				debug.FreeOSMemory()
			}
		}
		if startContext != nil {
			startContext.Close()
		}
		r.ruleSetUpdater = R.NewRuleSetUpdater(r.ctx, r.logger, r.ruleSets)
		if r.ruleSetUpdater != nil {
			scope.Add(r.ruleSetUpdater.Close)
		}
		for _, ruleSet := range r.ruleSets {
			ruleSet.RegisterCallback(func(adapter.RuleSet) {
				r.updateRuleSetFindProcessLevel()
				if updater, ok := r.network.(interface{ UpdateRuleSets([]adapter.RuleSet) }); ok {
					updater.UpdateRuleSets(r.ruleSets)
				}
			})
		}
		r.network.Initialize(r.ruleSets)
		r.updateRuleSetFindProcessLevel()
		if r.NeedFindProcess() || r.hasUpdatableRuleSet {
			if r.platformInterface != nil && r.platformInterface.UsePlatformConnectionOwnerFinder() {
				r.processSearcher = newPlatformSearcher(r.platformInterface)
			} else {
				monitor.Start("initialize process searcher")
				searcher, err := process.NewSearcher(process.Config{
					Logger:         r.logger,
					PackageManager: r.network.PackageManager(),
				})
				monitor.Finish()
				if err != nil {
					if err != os.ErrInvalid {
						r.logger.Warn(E.Cause(err, "create process searcher"))
					}
				} else {
					r.processSearcher = searcher
					if C.IsAndroid {
						r.lazyAndroidProcessPath = true
					}
				}
			}
		}
		if r.processSearcher != nil {
			scope.Add(r.processSearcher.Close)
			processCache := common.Must1(freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true))
			processCache.SetLifetime(200 * time.Millisecond)
			r.processCache = processCache
		}
		for i, rule := range r.rules {
			scope.Add(rule.Close)
			monitor.Start("initialize rule[", i, "]")
			err := rule.Start()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "initialize rule[", i, "]")
			}
		}
	case adapter.StartStatePostStart:
		if r.ruleSetUpdater != nil {
			r.ruleSetUpdater.Start()
		}
		return nil
	case adapter.StartStateStarted:
		for _, ruleSet := range r.ruleSets {
			ruleSet.Cleanup()
		}
		runtime.GC()
	}
	return nil
}

func (r *Router) RuleSets() []adapter.RuleSet { return r.ruleSets }

func (r *Router) RuleSet(tag string) (adapter.RuleSet, bool) {
	ruleSet, loaded := r.ruleSetMap[tag]
	return ruleSet, loaded
}

func (r *Router) Rules() []adapter.Rule {
	return r.rules
}

func (r *Router) AppendTracker(tracker adapter.ConnectionTracker) {
	r.trackers = append(r.trackers, tracker)
}

func (r *Router) NeedFindProcess() bool {
	return r.findProcessLevel() != process.FindLevelNone
}

func (r *Router) findProcessLevel() process.FindLevel {
	return max(r.staticFindProcessLevel, process.FindLevel(r.ruleSetFindProcessLevel.Load()))
}

func (r *Router) updateRuleSetFindProcessLevel() {
	r.ruleSetFindProcessLevelAccess.Lock()
	defer r.ruleSetFindProcessLevelAccess.Unlock()
	level := process.FindLevelNone
	for _, ruleSet := range r.ruleSets {
		metadata := ruleSet.Metadata()
		if metadata.ContainsProcessPathRule {
			level = process.FindLevelPath
			break
		}
		if metadata.ContainsProcessOwnerRule {
			level = process.FindLevelOwner
		}
	}
	r.ruleSetFindProcessLevel.Store(uint32(level))
}

func (r *Router) NeedFindNeighbor() bool {
	return r.needFindNeighbor
}

func (r *Router) NeighborResolver() adapter.NeighborResolver {
	return r.neighborResolver
}

func (r *Router) ResetNetwork() {
	r.processCacheGeneration.Add(1)
	r.httpClientManager.ResetNetwork()
	r.dns.ResetNetwork()
	if r.processCache != nil {
		r.processCache.Purge()
	}
	if r.processSearcher != nil {
		r.processSearcher.ResetCache()
	}
}

const quicSniffCacheTTL = 5 * time.Minute

func (r *Router) processQUICSniff(ctx context.Context, metadata *adapter.InboundContext) {
	if metadata.Protocol != C.ProtocolQUIC {
		return
	}
	metadata.SniffDestination = metadata.Destination
	if metadata.SniffHost != "" {
		r.cacheQUICSniff(metadata.Inbound, metadata.User, metadata.Source, metadata.SniffDestination, metadata.SniffHost)
	} else if sniffHost, loaded := r.lookupQUICSniff(metadata.Inbound, metadata.User, metadata.Source, metadata.SniffDestination); loaded {
		metadata.SniffHost = sniffHost
		r.logger.DebugContext(ctx, "restored QUIC SNI from cache: ", sniffHost)
	}
}

type quicSniffCacheKey struct {
	inbound     string
	user        string
	source      M.Socksaddr
	destination M.Socksaddr
}

func (r *Router) cacheQUICSniff(inbound, user string, source, destination M.Socksaddr, sniffHost string) {
	r.quicSniffCache.Store(quicSniffCacheKey{inbound, user, source, destination}, sniffHost)
}

func (r *Router) lookupQUICSniff(inbound, user string, source, destination M.Socksaddr) (string, bool) {
	return r.quicSniffCache.LoadAndRefresh(quicSniffCacheKey{inbound, user, source, destination})
}

func (r *Router) refreshQUICSniff(inbound, user string, source, destination M.Socksaddr, sniffHost string) {
	r.quicSniffCache.StoreIf(quicSniffCacheKey{inbound, user, source, destination}, sniffHost, func(current string, loaded bool) bool {
		return !loaded || current == sniffHost
	})
}

func (r *Router) DefaultDomainMatchStrategy() C.DomainMatchStrategy {
	return r.defaultDomainMatchStrategy
}

func (r *Router) Reload() {
	if r.platformInterface == nil {
		select {
		case r.reloadChan <- struct{}{}:
		default:
		}
	}
}

func (r *Router) RegisterRuleStatusCallback(callback func()) func() {
	if callback == nil {
		return func() {}
	}
	r.ruleStatusAccess.Lock()
	if r.ruleStatusClosed {
		r.ruleStatusAccess.Unlock()
		return func() {}
	}
	if r.ruleStatusHandlers == nil {
		r.ruleStatusHandlers = make(map[uint64]func())
	}
	r.ruleStatusNextID++
	id := r.ruleStatusNextID
	r.ruleStatusHandlers[id] = callback
	r.ruleStatusAccess.Unlock()
	return sync.OnceFunc(func() {
		r.ruleStatusAccess.Lock()
		delete(r.ruleStatusHandlers, id)
		r.ruleStatusAccess.Unlock()
	})
}

func (r *Router) notifyRuleStatusChanged() {
	r.ruleStatusAccess.Lock()
	if r.ruleStatusClosed || len(r.ruleStatusHandlers) == 0 {
		r.ruleStatusAccess.Unlock()
		return
	}
	callbacks := make([]func(), 0, len(r.ruleStatusHandlers))
	for _, callback := range r.ruleStatusHandlers {
		callbacks = append(callbacks, callback)
	}
	r.ruleStatusAccess.Unlock()
	for _, callback := range callbacks {
		callback()
	}
}
