package outbound

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundManager        = (*Manager)(nil)
	_ adapter.DynamicOutboundManager = (*Manager)(nil)
)

type Manager struct {
	mutation         sync.Mutex
	lifecycle        *adapter.LifecycleGroup
	stage            adapter.StartStage
	referenceTracker adapter.DomainResolverReferenceTracker

	registry           adapter.OutboundRegistry
	endpointRegistry   adapter.EndpointRegistry
	defaultReference   option.OutboundReference
	references         map[referenceKey]*referenceBinding
	pending            []*referenceBinding
	referencesResolved bool
	derivedTags        map[string]bool
	access             sync.RWMutex
	outbounds          []adapter.Outbound
	outboundByTag      map[string]adapter.Outbound
	firstOutbound      adapter.Outbound
	defaultOutbound    adapter.Outbound
	compatibleOutbound adapter.Outbound
}

func NewManager(registry adapter.OutboundRegistry, endpointRegistry adapter.EndpointRegistry, defaultReference option.OutboundReference) *Manager {
	return &Manager{
		registry:         registry,
		endpointRegistry: endpointRegistry,
		defaultReference: defaultReference,
		references:       make(map[referenceKey]*referenceBinding),
		derivedTags:      make(map[string]bool),
		outboundByTag:    make(map[string]adapter.Outbound),
	}
}

func (m *Manager) RegisterCompatible(outbound adapter.Outbound) {
	m.access.Lock()
	m.compatibleOutbound = outbound
	m.access.Unlock()
}

func (m *Manager) Initialize(defaultOutboundFallback func() (adapter.Outbound, error)) error {
	m.access.Lock()
	defaultTag := m.defaultReference.Tag
	if len(m.defaultReference.Parameters) > 0 {
		m.registerReference(m.defaultReference, &defaultTag)
	}
	if defaultTag == "" {
		if m.firstOutbound != nil {
			m.defaultOutbound = m.firstOutbound
		} else {
			directOutbound, err := defaultOutboundFallback()
			if err != nil {
				m.access.Unlock()
				return E.Cause(err, "create direct outbound for fallback")
			}
			if _, loaded := m.outboundByTag[directOutbound.Tag()]; loaded {
				m.access.Unlock()
				return E.New("duplicate outbound tag: ", directOutbound.Tag())
			}
			m.outbounds = append(m.outbounds, directOutbound)
			m.outboundByTag[directOutbound.Tag()] = directOutbound
			m.firstOutbound = directOutbound
			m.defaultOutbound = directOutbound
		}
	}
	if len(m.pending) > 0 {
		err := m.resolveReferences()
		if err != nil {
			m.access.Unlock()
			return err
		}
	}
	m.referencesResolved = true
	if defaultTag != "" {
		defaultOutbound, loaded := m.lookup(defaultTag)
		if !loaded {
			m.access.Unlock()
			return E.New("default outbound not found: ", defaultTag)
		}
		m.defaultOutbound = defaultOutbound
	}
	m.access.Unlock()
	_, err := sortOutbounds(m.collectOutboundsForSort())
	return err
}

func (m *Manager) collectOutboundsForSort() []adapter.Outbound {
	m.access.RLock()
	outbounds := slices.Clone(m.outbounds)
	compatible := m.compatibleOutbound
	_, hasCompatible := m.outboundByTag["Compatible"]
	m.access.RUnlock()
	if compatible != nil && !hasCompatible {
		outbounds = append(outbounds, compatible)
	}
	return outbounds
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	m.stage = stage
	if stage == adapter.StartStateInitialize {
		m.lifecycle = adapter.NewLifecycleGroup(scope)
		m.referenceTracker = service.FromContext[adapter.DomainResolverReferenceTracker](scope.Context())
	}
	sortedOutbounds, err := sortOutbounds(m.collectOutboundsForSort())
	if err != nil {
		return err
	}
	for _, outbound := range sortedOutbounds {
		lifecycle, isLifecycle := outbound.(adapter.Lifecycle)
		if !isLifecycle {
			continue
		}
		prefix := "outbound/"
		if _, isEndpoint := outbound.(adapter.Endpoint); isEndpoint {
			prefix = "endpoint/"
		}
		name := prefix + outbound.Type() + "[" + outbound.Tag() + "]"
		err = m.lifecycle.Start(name, lifecycle, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

func sortOutbounds(outbounds []adapter.Outbound) ([]adapter.Outbound, error) {
	sortedOutbounds := make([]adapter.Outbound, 0, len(outbounds))
	sorted := make(map[string]bool)
	for {
		canContinue := false
	sortOne:
		for _, outboundToSort := range outbounds {
			outboundTag := outboundToSort.Tag()
			if sorted[outboundTag] {
				continue
			}
			dependencies := outboundToSort.Dependencies()
			for _, dependency := range dependencies {
				if !sorted[dependency] {
					continue sortOne
				}
			}
			sorted[outboundTag] = true
			canContinue = true
			sortedOutbounds = append(sortedOutbounds, outboundToSort)
		}
		if len(sorted) == len(outbounds) {
			break
		}
		if canContinue {
			continue
		}
		currentOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
			return !sorted[it.Tag()]
		})
		var lintOutbound func(oTree []string, oCurrent adapter.Outbound) error
		lintOutbound = func(oTree []string, oCurrent adapter.Outbound) error {
			problemOutboundTag := common.Find(oCurrent.Dependencies(), func(it string) bool {
				return !sorted[it]
			})
			if common.Contains(oTree, problemOutboundTag) {
				return E.New("circular outbound dependency: ", strings.Join(oTree, " -> "), " -> ", problemOutboundTag)
			}
			problemOutbound := common.Find(outbounds, func(it adapter.Outbound) bool {
				return it.Tag() == problemOutboundTag
			})
			if problemOutbound == nil {
				return E.New("dependency[", problemOutboundTag, "] not found for outbound[", oCurrent.Tag(), "]")
			}
			return lintOutbound(append(oTree, problemOutboundTag), problemOutbound)
		}
		return nil, lintOutbound([]string{currentOutbound.Tag()}, currentOutbound)
	}
	return sortedOutbounds, nil
}

func (m *Manager) Outbounds() []adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return slices.Clone(m.outbounds)
}

func (m *Manager) Outbound(tag string) (adapter.Outbound, bool) {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.lookup(tag)
}

func (m *Manager) lookup(tag string) (adapter.Outbound, bool) {
	if outbound, found := m.outboundByTag[tag]; found {
		return outbound, true
	}
	if tag == "Compatible" && m.compatibleOutbound != nil {
		return m.compatibleOutbound, true
	}
	return nil, false
}

func (m *Manager) Default() adapter.Outbound {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.defaultOutbound
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	outbound, err := m.registry.CreateOutbound(ctx, router, logger, tag, outboundType, options)
	if err != nil {
		return err
	}
	return m.add(tag, outbound, false)
}

func (m *Manager) CreateEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, endpointType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}
	endpoint, err := m.endpointRegistry.Create(ctx, router, logger, tag, endpointType, options)
	if err != nil {
		return err
	}
	return m.add(tag, endpoint, true)
}

func (m *Manager) add(tag string, outbound adapter.Outbound, isEndpoint bool) error {
	m.access.Lock()
	defer m.access.Unlock()
	if _, loaded := m.outboundByTag[tag]; loaded {
		if isEndpoint {
			return E.New("duplicate endpoint tag: ", tag)
		}
		return E.New("duplicate outbound tag: ", tag)
	}
	m.outbounds = append(m.outbounds, outbound)
	m.outboundByTag[tag] = outbound
	if !isEndpoint && m.firstOutbound == nil {
		m.firstOutbound = outbound
	}
	return nil
}

// Replace prepares a provider outbound before publishing it. Static Create
// retains its duplicate-tag validation.
func (m *Manager) Replace(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, outboundType string, options any) error {
	return m.replace(ctx, router, logger, tag, outboundType, options, false)
}

// ReplaceEndpoint prepares a provider endpoint before publishing it. Static
// CreateEndpoint retains its duplicate-tag validation.
func (m *Manager) ReplaceEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, endpointType string, options any) error {
	return m.replace(ctx, router, logger, tag, endpointType, options, true)
}

func (m *Manager) replace(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, componentType string, options any, isEndpoint bool) error {
	if tag == "" {
		return os.ErrInvalid
	}
	m.mutation.Lock()
	defer m.mutation.Unlock()
	m.access.RLock()
	isDerived := m.derivedTags[tag]
	m.access.RUnlock()
	if isDerived {
		return E.New("cannot replace derived outbound tag: ", tag)
	}
	var (
		node adapter.Outbound
		err  error
	)
	if isEndpoint {
		node, err = m.endpointRegistry.Create(ctx, router, logger, tag, componentType, options)
	} else {
		node, err = m.registry.CreateOutbound(ctx, router, logger, tag, componentType, options)
	}
	if err != nil {
		return err
	}
	if lifecycle, ok := node.(adapter.Lifecycle); ok && m.lifecycle != nil {
		prefix := "outbound/"
		if isEndpoint {
			prefix = "endpoint/"
		}
		name := prefix + node.Type() + "[" + tag + "]"
		for _, stage := range adapter.ListStartStages {
			if stage > m.stage {
				break
			}
			if err = m.lifecycle.Start(name, lifecycle, stage); err != nil {
				return E.Errors(err, m.lifecycle.Remove(lifecycle))
			}
		}
	}
	m.access.Lock()
	old := m.outboundByTag[tag]
	if old == nil {
		m.outbounds = append(m.outbounds, node)
	} else {
		for i, item := range m.outbounds {
			if item == old {
				m.outbounds[i] = node
				break
			}
		}
	}
	m.outboundByTag[tag] = node
	if old != nil && m.firstOutbound == old {
		if !isEndpoint {
			m.firstOutbound = node
		} else {
			m.firstOutbound = nil
			for _, item := range m.outbounds {
				if _, ep := item.(adapter.Endpoint); !ep {
					m.firstOutbound = item
					break
				}
			}
		}
	}
	if m.defaultOutbound == old && old != nil {
		m.defaultOutbound = node
	}
	m.access.Unlock()
	if m.referenceTracker == nil {
		m.referenceTracker = service.FromContext[adapter.DomainResolverReferenceTracker](ctx)
	}
	if m.referenceTracker != nil {
		m.referenceTracker.UpdateDomainResolvers(tag, isEndpoint, options)
		if old != nil {
			_, oldIsEndpoint := old.(adapter.Endpoint)
			if oldIsEndpoint != isEndpoint {
				m.referenceTracker.RemoveDomainResolvers(tag, oldIsEndpoint)
			}
		}
	}
	if lifecycle, ok := old.(adapter.Lifecycle); ok && m.lifecycle != nil {
		if closeErr := m.lifecycle.Remove(lifecycle); closeErr != nil {
			if _, oldIsEndpoint := old.(adapter.Endpoint); oldIsEndpoint {
				logger.Error(closeErr, "close replaced endpoint ", tag)
			} else {
				logger.Error(closeErr, "close replaced outbound ", tag)
			}
		}
	}
	return nil
}

func (m *Manager) Remove(tag string) error {
	m.mutation.Lock()
	defer m.mutation.Unlock()
	m.access.Lock()
	if m.derivedTags[tag] {
		m.access.Unlock()
		return E.New("cannot remove derived outbound tag: ", tag)
	}
	old := m.outboundByTag[tag]
	if old == nil {
		m.access.Unlock()
		return nil
	}
	_, oldIsEndpoint := old.(adapter.Endpoint)
	delete(m.outboundByTag, tag)
	for i, item := range m.outbounds {
		if item == old {
			m.outbounds = slices.Delete(m.outbounds, i, i+1)
			break
		}
	}
	if m.firstOutbound == old {
		m.firstOutbound = nil
		for _, item := range m.outbounds {
			if _, isEndpoint := item.(adapter.Endpoint); !isEndpoint {
				m.firstOutbound = item
				break
			}
		}
	}
	if m.defaultOutbound == old {
		m.defaultOutbound = m.firstOutbound
		if m.defaultOutbound == nil {
			for _, item := range m.outbounds {
				if _, isEndpoint := item.(adapter.Endpoint); !isEndpoint {
					m.defaultOutbound = item
					break
				}
			}
		}
	}
	m.access.Unlock()
	if m.referenceTracker != nil {
		m.referenceTracker.RemoveDomainResolvers(tag, oldIsEndpoint)
	}
	if lifecycle, ok := old.(adapter.Lifecycle); ok && m.lifecycle != nil {
		return m.lifecycle.Remove(lifecycle)
	}
	return nil
}
