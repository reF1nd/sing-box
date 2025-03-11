package provider

import (
	"context"
	"io"
	"maps"
	"os"
	"slices"
	"sync"

	"github.com/sagernet/fswatch"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

var (
	_ adapter.ProviderManager       = (*Manager)(nil)
	_ adapter.ProviderStartNotifier = (*Manager)(nil)
)

type Manager struct {
	ctx                 context.Context
	logger              log.ContextLogger
	registry            adapter.ProviderRegistry
	watcherAccess       sync.Mutex
	access              sync.Mutex
	started             bool
	stage               adapter.StartStage
	providers           []adapter.Provider
	providerByTag       map[string]adapter.Provider
	watcher             *fswatch.Watcher
	initialLoadComplete bool
	onStarted           []func()
}

func NewManager(ctx context.Context, logger logger.ContextLogger, registry adapter.ProviderRegistry) *Manager {
	return &Manager{
		ctx:           ctx,
		logger:        logger,
		registry:      registry,
		providerByTag: make(map[string]adapter.Provider),
	}
}

func (m *Manager) Initialize() {
}

func (m *Manager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(m.Close)
	}
	m.access.Lock()
	if m.started && m.stage >= stage {
		panic("already started")
	}
	m.started = true
	m.stage = stage
	providers := m.providers
	m.access.Unlock()
	if stage == adapter.StartStateStart {
		startContext := adapter.NewHTTPStartContext()
		defer startContext.Close()
		for _, provider := range providers {
			if contextStarter, ok := provider.(interface {
				StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error
			}); ok {
				err := contextStarter.StartContext(scope.Context(), startContext)
				if err != nil {
					return E.Cause(err, stage, " provider/", provider.Type(), "[", provider.Tag(), "]")
				}
			}
		}
		m.syncWatcher()
		m.access.Lock()
		m.initialLoadComplete = true
		callbacks := m.onStarted
		m.onStarted = nil
		m.access.Unlock()
		for _, callback := range callbacks {
			callback()
		}
	}
	if stage == adapter.StartStatePostStart {
		for _, provider := range providers {
			if postStartHook, ok := provider.(interface {
				OnPostStart()
			}); ok {
				postStartHook.OnPostStart()
			}
		}
	}
	if stage == adapter.StartStateStarted {
		for _, provider := range providers {
			if startedHook, ok := provider.(interface {
				OnStarted()
			}); ok {
				startedHook.OnStarted()
			}
		}
	}
	return nil
}

func (m *Manager) MarkStartupFailed() {
	m.access.Lock()
	providers := slices.Clone(m.providers)
	m.access.Unlock()
	for _, provider := range providers {
		if failHook, ok := provider.(interface {
			MarkStartFailed()
		}); ok {
			failHook.MarkStartFailed()
		}
	}
}

func (m *Manager) syncWatcher() {
	var providersToCheck []adapter.LocalFileProvider
	func() {
		m.watcherAccess.Lock()
		defer m.watcherAccess.Unlock()
		m.access.Lock()
		oldWatcher := m.watcher
		m.watcher = nil
		var watchedProviders map[string][]adapter.LocalFileProvider
		if m.started && m.stage >= adapter.StartStateStart {
			for _, p := range m.providers {
				localProvider, isLocal := p.(adapter.LocalFileProvider)
				if !isLocal {
					continue
				}
				watchPath := localProvider.WatchPath()
				if watchPath == "" {
					continue
				}
				if watchedProviders == nil {
					watchedProviders = make(map[string][]adapter.LocalFileProvider)
				}
				watchedProviders[watchPath] = append(watchedProviders[watchPath], localProvider)
			}
		}
		m.access.Unlock()
		if oldWatcher != nil {
			_ = oldWatcher.Close()
		}
		if len(watchedProviders) == 0 {
			return
		}
		watcher, err := fswatch.NewWatcher(fswatch.Options{
			Path: slices.Collect(maps.Keys(watchedProviders)),
			Callback: func(path string) {
				for _, p := range watchedProviders[path] {
					p.ReloadFile()
				}
			},
			Logger: m.logger,
		})
		if err != nil {
			m.logger.Error(E.Cause(err, "create provider file watcher"))
			return
		}
		err = watcher.Start()
		if err != nil {
			m.logger.Error(E.Cause(err, "watch provider files"))
			return
		}
		m.access.Lock()
		if !m.started {
			m.access.Unlock()
			_ = watcher.Close()
			return
		}
		m.watcher = watcher
		m.access.Unlock()
		for _, providers := range watchedProviders {
			providersToCheck = append(providersToCheck, providers...)
		}
	}()
	for _, p := range providersToCheck {
		p.ReloadFileIfChanged()
	}
}

func (m *Manager) OnProvidersStarted(callback func()) {
	m.access.Lock()
	if !m.initialLoadComplete {
		m.onStarted = append(m.onStarted, callback)
		m.access.Unlock()
		return
	}
	m.access.Unlock()
	callback()
}

func (m *Manager) Close() error {
	monitor := taskmonitor.New(m.logger, C.StopTimeout)
	m.watcherAccess.Lock()
	m.access.Lock()
	if !m.started {
		m.access.Unlock()
		m.watcherAccess.Unlock()
		return nil
	}
	m.started = false
	m.initialLoadComplete = false
	m.onStarted = nil
	oldWatcher := m.watcher
	m.watcher = nil
	providers := m.providers
	m.providers = nil
	m.access.Unlock()
	var err error
	if oldWatcher != nil {
		err = E.Append(err, oldWatcher.Close(), func(err error) error {
			return E.Cause(err, "close provider file watcher")
		})
	}
	m.watcherAccess.Unlock()
	for _, provider := range providers {
		if closer, isCloser := provider.(io.Closer); isCloser {
			monitor.Start("close provider/", provider.Type(), "[", provider.Tag(), "]")
			err = E.Append(err, closer.Close(), func(err error) error {
				return E.Cause(err, "close provider/", provider.Type(), "[", provider.Tag(), "]")
			})
			monitor.Finish()
		}
	}
	return err
}

func (m *Manager) Providers() []adapter.Provider {
	m.access.Lock()
	defer m.access.Unlock()
	return m.providers
}

func (m *Manager) Get(tag string) (adapter.Provider, bool) {
	m.access.Lock()
	provider, found := m.providerByTag[tag]
	m.access.Unlock()
	return provider, found
}

func (m *Manager) Remove(tag string) error {
	m.access.Lock()
	provider, found := m.providerByTag[tag]
	if !found {
		m.access.Unlock()
		return os.ErrInvalid
	}
	delete(m.providerByTag, tag)
	index := common.Index(m.providers, func(it adapter.Provider) bool {
		return it == provider
	})
	if index == -1 {
		panic("invalid provider index")
	}
	m.providers = append(m.providers[:index], m.providers[index+1:]...)
	started := m.started
	needSyncWatcher := started && m.stage >= adapter.StartStateStart
	m.access.Unlock()
	if needSyncWatcher {
		if localProvider, isLocal := provider.(adapter.LocalFileProvider); isLocal && localProvider.WatchPath() != "" {
			m.syncWatcher()
		}
	}
	if started {
		return common.Close(provider)
	}
	return nil
}

func (m *Manager) Create(ctx context.Context, router adapter.Router, logFactory log.Factory, tag string, providerType string, options any) error {
	if tag == "" {
		return os.ErrInvalid
	}

	provider, err := m.registry.CreateProvider(ctx, router, logFactory, tag, providerType, options)
	if err != nil {
		return err
	}
	m.access.Lock()
	if m.started {
		if m.stage >= adapter.StartStateStart {
			if contextStarter, ok := provider.(interface {
				StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error
			}); ok {
				startContext := adapter.NewHTTPStartContext()
				err = contextStarter.StartContext(m.ctx, startContext)
				startContext.Close()
				if err != nil {
					m.access.Unlock()
					_ = common.Close(provider)
					return E.Cause(err, "start provider/", provider.Type(), "[", provider.Tag(), "]")
				}
			}
		}
		if m.stage >= adapter.StartStatePostStart {
			if postStartHook, ok := provider.(interface {
				OnPostStart()
			}); ok {
				postStartHook.OnPostStart()
			}
		}
		if m.stage >= adapter.StartStateStarted {
			if startedHook, ok := provider.(interface {
				OnStarted()
			}); ok {
				startedHook.OnStarted()
			}
		}
	}
	var replacedLocal bool
	if existsProvider, loaded := m.providerByTag[tag]; loaded {
		if localProvider, isLocal := existsProvider.(adapter.LocalFileProvider); isLocal && localProvider.WatchPath() != "" {
			replacedLocal = true
		}
		if m.started {
			err = common.Close(existsProvider)
			if err != nil {
				m.access.Unlock()
				_ = common.Close(provider)
				return E.Cause(err, "close provider", provider.Type(), "[", existsProvider.Tag(), "]")
			}
		}
		existsIndex := common.Index(m.providers, func(it adapter.Provider) bool {
			return it == existsProvider
		})
		if existsIndex == -1 {
			panic("invalid provider index")
		}
		m.providers = append(m.providers[:existsIndex], m.providers[existsIndex+1:]...)
	}
	m.providers = append(m.providers, provider)
	m.providerByTag[tag] = provider
	needSyncWatcher := m.started && m.stage >= adapter.StartStateStart
	m.access.Unlock()
	if needSyncWatcher {
		if localProvider, isLocal := provider.(adapter.LocalFileProvider); replacedLocal || (isLocal && localProvider.WatchPath() != "") {
			m.syncWatcher()
		}
	}
	return nil
}
