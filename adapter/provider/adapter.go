package provider

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/batch"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

type Adapter struct {
	ctx              context.Context
	cancel           context.CancelFunc
	workers          sync.WaitGroup
	closed           bool
	workerAccess     sync.Mutex
	outbound         adapter.DynamicOutboundManager
	endpoint         adapter.DynamicEndpointManager
	router           adapter.Router
	logFactory       log.Factory
	logger           log.ContextLogger
	providerType     string
	providerTag      string
	outboundsAccess  sync.RWMutex
	outbounds        []adapter.Outbound
	outboundsByTag   map[string]adapter.Outbound
	appliedOutbounds map[string]option.Outbound
	appliedEndpoints map[string]option.Endpoint
	endpoints        []adapter.Outbound
	endpointsByTag   map[string]adapter.Outbound
	ticker           *time.Ticker
	checking         atomic.Bool
	history          *urltest.HistoryStorage
	callbackAccess   sync.Mutex
	callbacks        list.List[adapter.ProviderUpdateCallback]

	link     string
	enabled  bool
	timeout  time.Duration
	interval time.Duration
}

func NewAdapter(ctx context.Context, router adapter.Router, outbound adapter.OutboundManager, endpoint adapter.EndpointManager, logFactory log.Factory, logger log.ContextLogger, providerTag string, providerType string, options option.ProviderHealthCheckOptions) Adapter {
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	interval := time.Duration(options.Interval)
	if interval == 0 {
		interval = 10 * time.Minute
	}
	if interval < time.Minute {
		interval = time.Minute
	}
	dynamicOutbound, _ := outbound.(adapter.DynamicOutboundManager)
	dynamicEndpoint, _ := endpoint.(adapter.DynamicEndpointManager)
	ctx, cancel := context.WithCancel(ctx)
	return Adapter{
		cancel:           cancel,
		appliedOutbounds: make(map[string]option.Outbound),
		appliedEndpoints: make(map[string]option.Endpoint),
		ctx:              ctx,
		outbound:         dynamicOutbound,
		endpoint:         dynamicEndpoint,
		router:           router,
		logFactory:       logFactory,
		logger:           logger,
		providerType:     providerType,
		providerTag:      providerTag,

		enabled:  options.Enabled,
		link:     options.URL,
		timeout:  timeout,
		interval: interval,
	}
}

func (a *Adapter) Start() error {
	a.history = service.PtrFromContext[urltest.HistoryStorage](a.ctx)
	if a.history == nil {
		return E.New("missing URL test history storage")
	}
	if a.enabled {
		a.ticker = time.NewTicker(a.interval)
		a.run(a.loopCheck)
	}
	return nil
}

func (a *Adapter) Type() string {
	return a.providerType
}

func (a *Adapter) Tag() string {
	return a.providerTag
}

func (a *Adapter) Outbounds() []adapter.Outbound {
	a.outboundsAccess.RLock()
	defer a.outboundsAccess.RUnlock()
	outbounds := make([]adapter.Outbound, 0, len(a.outbounds)+len(a.endpoints))
	outbounds = append(outbounds, a.outbounds...)
	outbounds = append(outbounds, a.endpoints...)
	return outbounds
}

func (a *Adapter) Outbound(tag string) (adapter.Outbound, bool) {
	a.outboundsAccess.RLock()
	defer a.outboundsAccess.RUnlock()
	if detour, ok := a.outboundsByTag[tag]; ok {
		return detour, true
	}
	detour, ok := a.endpointsByTag[tag]
	return detour, ok
}

func (a *Adapter) resolveOutboundTags(newOpts []option.Outbound) []string {
	tags := make([]string, len(newOpts))
	seen := make(map[string]bool)
	for i, opt := range newOpts {
		var baseTag string
		if opt.Tag != "" {
			baseTag = F.ToString(a.providerTag, "/", opt.Tag)
		} else {
			baseTag = F.ToString(a.providerTag, "/", i)
		}
		tag := baseTag
		for n := 2; seen[tag]; n++ {
			tag = F.ToString(baseTag, " (", n, ")")
		}
		if tag != baseTag {
			a.logger.Warn("duplicate outbound tag ", baseTag, " in provider, renamed to ", tag)
		}
		seen[tag] = true
		tags[i] = tag
	}
	return tags
}

func (a *Adapter) HealthCheck(ctx context.Context) (map[string]uint16, error) {
	if a.ticker != nil {
		a.ticker.Reset(a.interval)
	}
	return a.healthcheck(ctx)
}

func (a *Adapter) RegisterCallback(callback adapter.ProviderUpdateCallback) *list.Element[adapter.ProviderUpdateCallback] {
	a.callbackAccess.Lock()
	defer a.callbackAccess.Unlock()
	return a.callbacks.PushBack(callback)
}

func (a *Adapter) UnregisterCallback(element *list.Element[adapter.ProviderUpdateCallback]) {
	a.callbackAccess.Lock()
	defer a.callbackAccess.Unlock()
	a.callbacks.Remove(element)
}

func (a *Adapter) UpdateGroups() {
	a.callbackAccess.Lock()
	callbacks := make([]adapter.ProviderUpdateCallback, 0, a.callbacks.Len())
	for element := a.callbacks.Front(); element != nil; element = element.Next() {
		callbacks = append(callbacks, element.Value)
	}
	a.callbackAccess.Unlock()
	for _, callback := range callbacks {
		if err := callback(a.providerTag); err != nil {
			a.logger.Error(E.Cause(err, "update outbound group"))
		}
	}
}

func (a *Adapter) Close() error {
	a.workerAccess.Lock()
	a.closed = true
	a.cancel()
	a.workerAccess.Unlock()
	a.workers.Wait()
	if a.ticker != nil {
		a.ticker.Stop()
	}
	a.outboundsAccess.Lock()
	outbounds := a.outbounds
	endpoints := a.endpoints
	a.outbounds = nil
	a.outboundsByTag = nil
	a.endpoints = nil
	a.endpointsByTag = nil
	a.outboundsAccess.Unlock()
	var err error
	for _, ob := range outbounds {
		if err2 := a.outbound.Remove(ob.Tag()); err2 != nil {
			err = E.Append(err, err2, func(err error) error {
				return E.Cause(err, "close outbound [", ob.Tag(), "]")
			})
		}
	}
	for _, ep := range endpoints {
		if err2 := a.endpoint.Remove(ep.Tag()); err2 != nil {
			err = E.Append(err, err2, func(err error) error {
				return E.Cause(err, "close endpoint [", ep.Tag(), "]")
			})
		}
	}
	return err
}

func (a *Adapter) loopCheck() {
	a.healthcheck(a.ctx)
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-a.ticker.C:
			a.healthcheck(a.ctx)
		}
	}
}

func (a *Adapter) healthcheck(ctx context.Context) (map[string]uint16, error) {
	result := make(map[string]uint16)
	if a.checking.Swap(true) {
		return result, nil
	}
	defer a.checking.Store(false)
	outbounds := a.Outbounds()
	if len(outbounds) == 0 {
		return result, nil
	}
	batchCtx, cancelBatch := context.WithCancel(a.ctx)
	defer cancelBatch()
	if ctx != nil && ctx != a.ctx {
		if ctx.Err() != nil {
			cancelBatch()
		} else {
			stopCancel := context.AfterFunc(ctx, cancelBatch)
			defer stopCancel()
		}
	}
	if batchCtx.Err() != nil {
		return result, nil
	}
	b, _ := batch.New(batchCtx, batch.WithConcurrencyNum[any](10))
	var (
		resultAccess sync.Mutex
		stored       = make(map[string]*adapter.URLTestHistory)
		deleted      []string
	)
	checked := make(map[string]bool)
	for _, detour := range outbounds {
		tag := detour.Tag()
		if checked[tag] {
			continue
		}
		checked[tag] = true
		b.Go(tag, func() (any, error) {
			if batchCtx.Err() != nil {
				return nil, nil
			}
			probeCtx, cancelProbe := context.WithTimeout(batchCtx, a.timeout)
			defer cancelProbe()
			t, err := urltest.URLTest(probeCtx, a.link, detour)
			if err != nil {
				if batchCtx.Err() != nil {
					return nil, nil
				}
				a.logger.Debug("outbound ", tag, " unavailable: ", err)
				resultAccess.Lock()
				deleted = append(deleted, tag)
				resultAccess.Unlock()
			} else {
				a.logger.Debug("outbound ", tag, " available: ", t, "ms")
				history := &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: t,
				}
				resultAccess.Lock()
				result[tag] = t
				stored[tag] = history
				resultAccess.Unlock()
			}
			return nil, nil
		})
	}
	b.Wait()
	a.workerAccess.Lock()
	if !a.closed && a.ctx.Err() == nil && a.history != nil && (len(stored) > 0 || len(deleted) > 0) {
		a.history.UpdateURLTestHistory(stored, deleted)
		a.history.NotifyUpdated()
	}
	a.workerAccess.Unlock()
	return result, nil
}

func (a *Adapter) RewriteDetourForProvider(opts []option.Outbound, endpointOpts ...[]option.Endpoint) {
	tagMapping := make(map[string]string)
	for _, opt := range opts {
		if opt.Tag != "" {
			tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
		}
	}
	for _, endpoints := range endpointOpts {
		for _, opt := range endpoints {
			if opt.Tag != "" {
				tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
			}
		}
	}
	for _, opt := range opts {
		if dialerWrapper, ok := opt.Options.(option.DialerOptionsWrapper); ok {
			dialerOptions := dialerWrapper.TakeDialerOptions()
			if newDetour, found := tagMapping[dialerOptions.Detour.Tag]; found {
				dialerOptions.Detour.Tag = newDetour
				dialerWrapper.ReplaceDialerOptions(dialerOptions)
			}
		}
	}
}

func (a *Adapter) RewriteDetourForProviderEndpoints(opts []option.Endpoint, outboundOpts ...[]option.Outbound) {
	tagMapping := make(map[string]string)
	for _, opt := range opts {
		if opt.Tag != "" {
			tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
		}
	}
	for _, outbounds := range outboundOpts {
		for _, opt := range outbounds {
			if opt.Tag != "" {
				tagMapping[opt.Tag] = F.ToString(a.providerTag, "/", opt.Tag)
			}
		}
	}
	for _, opt := range opts {
		if dialerWrapper, ok := opt.Options.(option.DialerOptionsWrapper); ok {
			dialerOptions := dialerWrapper.TakeDialerOptions()
			if newDetour, found := tagMapping[dialerOptions.Detour.Tag]; found {
				dialerOptions.Detour.Tag = newDetour
				dialerWrapper.ReplaceDialerOptions(dialerOptions)
			}
		}
		switch epOptions := opt.Options.(type) {
		case *option.TailscaleEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.DERPDialer, epOptions.WireGuardDialer} {
					if nested != nil {
						if newDetour, found := tagMapping[nested.Detour.Tag]; found {
							nested.Detour.Tag = newDetour
						}
					}
				}
			}
		case *option.NetBirdEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.RelayDialer, epOptions.WireGuardDialer} {
					if nested != nil {
						if newDetour, found := tagMapping[nested.Detour.Tag]; found {
							nested.Detour.Tag = newDetour
						}
					}
				}
			}
		}
	}
}

func (a *Adapter) resolveEndpointTags(newOpts []option.Endpoint) []string {
	tags := make([]string, len(newOpts))
	seen := make(map[string]bool)
	for i, opt := range newOpts {
		var baseTag string
		if opt.Tag != "" {
			baseTag = F.ToString(a.providerTag, "/", opt.Tag)
		} else {
			baseTag = F.ToString(a.providerTag, "/endpoint-", i)
		}
		tag := baseTag
		for n := 2; seen[tag]; n++ {
			tag = F.ToString(baseTag, " (", n, ")")
		}
		if tag != baseTag {
			a.logger.Warn("duplicate endpoint tag ", baseTag, " in provider, renamed to ", tag)
		}
		seen[tag] = true
		tags[i] = tag
	}
	return tags
}

func (a *Adapter) removeUselessEndpoints(newTags []string) {
	exists := make(map[string]bool)
	for _, tag := range newTags {
		exists[tag] = true
	}
	a.outboundsAccess.RLock()
	snap := make([]adapter.Outbound, len(a.endpoints))
	copy(snap, a.endpoints)
	a.outboundsAccess.RUnlock()
	for _, ep := range snap {
		tag := ep.Tag()
		if !exists[tag] {
			if err := a.endpoint.Remove(tag); err != nil {
				a.logger.Error(err, "close endpoint [", tag, "]")
			}
		}
	}
}

func (a *Adapter) removeUseless(newTags []string) {
	a.outboundsAccess.RLock()
	if len(a.outbounds) == 0 {
		a.outboundsAccess.RUnlock()
		return
	}
	exists := make(map[string]bool)
	for _, tag := range newTags {
		exists[tag] = true
	}
	snap := make([]adapter.Outbound, len(a.outbounds))
	copy(snap, a.outbounds)
	a.outboundsAccess.RUnlock()
	for _, opt := range snap {
		if !exists[opt.Tag()] {
			if err := a.outbound.Remove(opt.Tag()); err != nil {
				a.logger.Error(err, "close outbound [", opt.Tag(), "]")
			}
		}
	}
}

func (a *Adapter) run(fn func()) {
	a.workerAccess.Lock()
	defer a.workerAccess.Unlock()
	if a.closed {
		return
	}
	a.workers.Add(1)
	go func() { defer a.workers.Done(); fn() }()
}
