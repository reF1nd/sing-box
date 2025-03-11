package provider

import (
	"context"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/sagernet/fswatch"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/provider"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func RegisterProviderLocal(registry *provider.Registry) {
	provider.Register[option.ProviderLocalOptions](registry, C.ProviderTypeLocal, NewProviderLocal)
}

func RegisterProviderInline(registry *provider.Registry) {
	provider.Register[option.ProviderInlineOptions](registry, C.ProviderTypeInline, NewProviderInline)
}

var _ adapter.Provider = (*ProviderLocal)(nil)

type ProviderLocal struct {
	provider.Adapter
	ctx         context.Context
	logger      log.ContextLogger
	provider    adapter.ProviderManager
	path        string
	mu          sync.Mutex
	lastOutOpts []option.Outbound
	lastEPOpts  []option.Endpoint
	lastUpdated time.Time
	watcher     *fswatch.Watcher
	closed      bool

	overrideDialer   *option.OverrideDialerOptions
	overrideEndpoint *option.OverrideEndpointOptions
	overrideTLS      *option.OverrideTLSOptions
	overrideAnyTLS   *option.OverrideAnyTLSOptions
}

func NewProviderInline(ctx context.Context, router adapter.Router, logFactory log.Factory, tag string, options option.ProviderInlineOptions) (adapter.Provider, error) {
	var (
		outbound    = service.FromContext[adapter.OutboundManager](ctx)
		endpointMgr = service.FromContext[adapter.EndpointManager](ctx)
		logger      = logFactory.NewLogger(F.ToString("provider/inline", "[", tag, "]"))
	)
	provider := &ProviderLocal{
		Adapter: provider.NewAdapter(ctx, router, outbound, endpointMgr, logFactory, logger, tag, C.ProviderTypeInline, options.HealthCheck),
		ctx:     ctx,
		logger:  logger,
	}
	provider.RewriteDetourForProvider(options.Outbounds, options.Endpoints)
	if len(options.Endpoints) > 0 {
		provider.RewriteDetourForProviderEndpoints(options.Endpoints, options.Outbounds)
	}
	if err := provider.UpdateNodes(options.Outbounds, options.Endpoints); err != nil {
		return nil, err
	}
	return provider, nil
}

func NewProviderLocal(ctx context.Context, router adapter.Router, logFactory log.Factory, tag string, options option.ProviderLocalOptions) (adapter.Provider, error) {
	if options.Path == "" {
		return nil, E.New("provider path is required")
	}
	var (
		outbound    = service.FromContext[adapter.OutboundManager](ctx)
		endpointMgr = service.FromContext[adapter.EndpointManager](ctx)
		logger      = logFactory.NewLogger(F.ToString("provider/local", "[", tag, "]"))
	)
	provider := &ProviderLocal{
		Adapter:  provider.NewAdapter(ctx, router, outbound, endpointMgr, logFactory, logger, tag, C.ProviderTypeLocal, options.HealthCheck),
		ctx:      ctx,
		logger:   logger,
		provider: service.FromContext[adapter.ProviderManager](ctx),

		overrideDialer:   options.OverrideDialer,
		overrideEndpoint: options.OverrideEndpoint,
		overrideTLS:      options.OverrideTLS,
		overrideAnyTLS:   options.OverrideAnyTLS,
	}
	filePath := filemanager.BasePath(ctx, options.Path)
	provider.path, _ = filepath.Abs(filePath)
	watcher, err := fswatch.NewWatcher(fswatch.Options{
		Path: []string{filePath},
		Callback: func(path string) {
			uErr := provider.reloadFile(path)
			if uErr != nil {
				logger.Error(E.Cause(uErr, "reload provider ", tag))
			}
		},
	})
	if err != nil {
		return nil, err
	}
	provider.watcher = watcher
	return provider, nil
}

func (s *ProviderLocal) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	if err := s.Adapter.Start(); err != nil {
		return err
	}
	if s.path != "" {
		err := s.reloadFile(s.path)
		if err != nil {
			return err
		}
		if s.watcher != nil {
			err := s.watcher.Start()
			if err != nil {
				s.logger.Error(E.Cause(err, "watch provider file"))
			}
		}
	}
	s.UpdateGroups()
	return nil
}

func (s *ProviderLocal) UpdatedAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUpdated
}

func (s *ProviderLocal) reloadFile(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	file, err := filemanager.Open(s.ctx, path)
	if err != nil {
		return err
	}
	content, err := io.ReadAll(file)
	if err != nil {
		file.Close()
		return err
	}
	fileInfo, err := file.Stat()
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	s.lastUpdated = fileInfo.ModTime()
	outboundOpts, endpointOpts, err := parser.ParseSubscription(s.ctx, string(content), s.overrideDialer, s.overrideTLS, s.overrideAnyTLS, s.overrideEndpoint, s.Tag())
	if err != nil {
		return err
	}
	updateErr := s.UpdateNodes(outboundOpts, endpointOpts)
	s.UpdateGroups()
	if updateErr != nil {
		return updateErr
	}
	s.lastOutOpts = outboundOpts
	s.lastEPOpts = endpointOpts
	return nil
}

func (s *ProviderLocal) Close() error {
	err := common.Close(common.PtrOrNil(s.watcher))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return E.Errors(err, s.Adapter.Close())
}
