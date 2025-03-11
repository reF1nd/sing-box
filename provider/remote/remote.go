package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/hash"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/provider/parser"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func RegisterProvider(registry *provider.Registry) {
	provider.Register[option.ProviderRemoteOptions](registry, C.ProviderTypeRemote, NewProviderRemote)
}

var _ adapter.Provider = (*ProviderRemote)(nil)

const (
	defaultProviderFetchTimeout = time.Minute
	maxProviderResponseBytes    = 32 << 20
)

type ProviderRemote struct {
	provider.Adapter
	ctx                   context.Context
	fetchAccess           sync.Mutex
	workers               sync.WaitGroup
	cancel                context.CancelFunc
	logger                log.ContextLogger
	outbound              adapter.OutboundManager
	provider              adapter.ProviderManager
	cacheFile             adapter.CacheFile
	httpClient            *http.Client
	fetchTimeout          time.Duration
	maxResponseBytes      int64
	hash                  hash.HashType
	infoMu                sync.RWMutex
	lastEtag              string
	lastRawContent        string
	hasCachedContent      bool
	pendingGeneration     uint64
	pendingPromotion      *pendingCachePromotion
	discardPendingOnClose atomic.Bool
	started               bool
	updateLoopStarted     bool
	lastUpdated           time.Time
	hasSubscriptionInfo   bool
	subscriptionInfo      adapter.SubscriptionInfo
	tickerAccess          sync.Mutex
	ticker                *time.Ticker
	updating              atomic.Bool

	httpClientOptions *option.HTTPClientOptions
	downloadDetour    string
	url               string
	urlHash           [32]byte
	path              string
	initialPath       string
	userAgent         string
	updateInterval    time.Duration
	exclude           *regexp.Regexp
	include           *regexp.Regexp

	overrideDialer   *option.OverrideDialerOptions
	overrideEndpoint *option.OverrideEndpointOptions
	overrideTLS      *option.OverrideTLSOptions
	overrideAnyTLS   *option.OverrideAnyTLSOptions
}

type pendingCachePromotion struct {
	generation uint64
	hasInfo    bool
	info       adapter.SubscriptionInfo
	rawContent string
	etag       string
	updatedAt  time.Time
}

func NewProviderRemote(ctx context.Context, router adapter.Router, logFactory log.Factory, tag string, options option.ProviderRemoteOptions) (adapter.Provider, error) {
	if options.URL == "" {
		return nil, E.New("provider URL is required")
	}
	if options.Path != "" && options.InitialPath != "" {
		return nil, E.New("provider path and initial_path are mutually exclusive")
	}
	var (
		path        string
		initialPath string
	)
	if options.Path != "" {
		path = filemanager.BasePath(ctx, options.Path)
		path, _ = filepath.Abs(path)
	}
	if options.InitialPath != "" {
		initialPath = filemanager.BasePath(ctx, options.InitialPath)
		initialPath, _ = filepath.Abs(initialPath)
	}
	if path != "" {
		info, err := filemanager.Stat(ctx, path)
		if err == nil && info.IsDir() {
			return nil, E.New("provider path is a directory: ", path)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, E.Cause(err, "check provider path")
		}
	}
	if initialPath != "" {
		info, err := filemanager.Stat(ctx, initialPath)
		if err == nil && info.IsDir() {
			return nil, E.New("provider initial_path is a directory: ", initialPath)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, E.Cause(err, "check provider initial_path")
		}
	}
	updateInterval := time.Duration(options.UpdateInterval)
	if updateInterval <= 0 {
		updateInterval = 24 * time.Hour
	}
	if updateInterval < time.Hour {
		updateInterval = time.Hour
	}
	if options.UserAgent != "" && options.HTTPClient != nil && !options.HTTPClient.IsEmpty() {
		return nil, E.New("user_agent conflicts with http_client: configure User-Agent via http_client.headers instead")
	}
	var userAgent string
	if options.UserAgent == "" {
		userAgent = "sing-box " + C.Version
	} else {
		userAgent = options.UserAgent
	}
	ctx, cancel := context.WithCancel(ctx)
	outbound := service.FromContext[adapter.OutboundManager](ctx)
	logger := logFactory.NewLogger(F.ToString("provider/remote", "[", tag, "]"))
	url := options.URL
	p := &ProviderRemote{
		Adapter:  provider.NewAdapter(ctx, router, outbound, logFactory, logger, tag, C.ProviderTypeRemote, options.HealthCheck),
		ctx:      ctx,
		cancel:   cancel,
		logger:   logger,
		outbound: outbound,
		provider: service.FromContext[adapter.ProviderManager](ctx),

		httpClientOptions: options.HTTPClient,
		fetchTimeout:      defaultProviderFetchTimeout,
		maxResponseBytes:  maxProviderResponseBytes,
		url:               url,
		urlHash:           sha256.Sum256([]byte(url)),
		path:              path,
		initialPath:       initialPath,
		userAgent:         userAgent,
		updateInterval:    updateInterval,
		exclude:           (*regexp.Regexp)(options.Exclude),
		include:           (*regexp.Regexp)(options.Include),

		overrideDialer:   options.OverrideDialer,
		overrideEndpoint: options.OverrideEndpoint,
		overrideTLS:      options.OverrideTLS,
		overrideAnyTLS:   options.OverrideAnyTLS,
	}
	//nolint:staticcheck
	if err := adapter.BindOutboundReference(ctx, options.DownloadDetour, &p.downloadDetour); err != nil {
		cancel()
		return nil, err
	}
	if options.HTTPClient != nil {
		if err := adapter.BindOutboundReference(ctx, options.HTTPClient.Detour, nil); err != nil {
			cancel()
			return nil, err
		}
	}
	if options.OverrideDialer != nil && options.OverrideDialer.Detour != nil {
		if err := adapter.BindOutboundReference(ctx, *options.OverrideDialer.Detour, nil); err != nil {
			cancel()
			return nil, err
		}
	}
	return p, nil
}

func (s *ProviderRemote) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	s.cacheFile = service.FromContext[adapter.CacheFile](s.ctx)
	if s.initialPath != "" && s.cacheFile == nil {
		return E.New("provider initial_path requires cache_file")
	}
	loadedFromCache, err := s.loadCacheFile()
	if err != nil {
		s.logger.Warn(E.Cause(err, "restore cached outbound provider, will refetch"))
	}
	var loadedFromInitialPath bool
	if !loadedFromCache && s.initialPath != "" {
		err = s.loadInitialPath()
		if err != nil {
			s.logger.Warn(E.Cause(err, "load initial outbound provider from ", s.initialPath))
		} else {
			loadedFromInitialPath = true
		}
	}
	transport, err := s.resolveTransport()
	if err != nil {
		return E.Cause(err, "create provider http client")
	}
	startContext.Register(transport)
	s.httpClient = newProviderHTTPClient(transport)
	if !loadedFromCache && !loadedFromInitialPath {
		ctx = interrupt.ContextWithIsProviderConnection(ctx)
		err = s.fetch(ctx, true)
		if err != nil {
			return E.Cause(err, "initial outbound provider: ", s.Tag())
		}
	}
	if err := s.Adapter.Start(); err != nil {
		return err
	}
	s.fetchAccess.Lock()
	s.started = true
	s.fetchAccess.Unlock()
	s.UpdateGroups()
	return nil
}

func (s *ProviderRemote) Update() error {
	s.tickerAccess.Lock()
	if s.ticker != nil {
		s.ticker.Reset(s.updateInterval)
	}
	s.tickerAccess.Unlock()
	ctx := interrupt.ContextWithIsProviderConnection(s.ctx)
	return s.fetch(ctx, false)
}

func (s *ProviderRemote) UpdatedAt() time.Time {
	s.infoMu.RLock()
	defer s.infoMu.RUnlock()
	return s.lastUpdated
}

func (s *ProviderRemote) SubscriptionInfo() adapter.SubscriptionInfo {
	s.infoMu.RLock()
	defer s.infoMu.RUnlock()
	return s.subscriptionInfo
}

func (s *ProviderRemote) Close() error {
	s.cancel()
	s.workers.Wait()
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if s.pendingPromotion != nil {
		if s.discardPendingOnClose.Load() && s.pendingGeneration == s.pendingPromotion.generation {
			s.clearPendingCache()
		}
		s.pendingPromotion = nil
	}
	s.tickerAccess.Lock()
	if s.ticker != nil {
		s.ticker.Stop()
		s.ticker = nil
	}
	s.tickerAccess.Unlock()
	return common.Close(&s.Adapter)
}

func (s *ProviderRemote) OnPostStart() {
	s.discardPendingOnClose.Store(true)
}

func (s *ProviderRemote) MarkStartFailed() {
	s.discardPendingOnClose.Store(true)
}

func (s *ProviderRemote) OnStarted() {
	s.fetchAccess.Lock()
	promo := s.pendingPromotion
	if promo != nil {
		s.pendingPromotion = nil
		if err := s.persistCacheWithMode(promo.hasInfo, promo.info, []byte(promo.rawContent), promo.etag, promo.updatedAt, true); err != nil {
			s.logger.Warn(E.Cause(err, "promote pending outbound provider cache"))
		} else if s.pendingGeneration == promo.generation {
			s.clearPendingCache()
		}
	}
	if s.started && !s.updateLoopStarted && s.ctx.Err() == nil {
		s.updateLoopStarted = true
		ticker := time.NewTicker(s.updateInterval)
		s.tickerAccess.Lock()
		s.ticker = ticker
		s.tickerAccess.Unlock()
		s.workers.Add(1)
		go func() {
			defer s.workers.Done()
			s.loopUpdate(ticker)
		}()
	}
	s.fetchAccess.Unlock()
}

func (s *ProviderRemote) resolveTransport() (adapter.HTTPTransport, error) {
	httpClientManager := service.FromContext[adapter.HTTPClientManager](s.ctx)
	if s.httpClientOptions != nil && !s.httpClientOptions.IsEmpty() {
		if s.downloadDetour != "" {
			return nil, E.New("http_client conflicts with deprecated download_detour field")
		}
		return httpClientManager.ResolveTransport(s.ctx, s.logger, *s.httpClientOptions)
	}
	if s.downloadDetour != "" {
		deprecated.Report(s.ctx, deprecated.OptionLegacyProviderDownloadDetour)
		return httpClientManager.ResolveTransport(s.ctx, s.logger, option.HTTPClientOptions{
			DialerOptions: option.DialerOptions{
				Detour: option.OutboundReference{Tag: s.downloadDetour},
			},
			DisableEmptyDirectCheck: true,
		})
	}
	defaultTransport := httpClientManager.DefaultTransport()
	if defaultTransport == nil {
		return nil, E.New("default http client transport is not initialized")
	}
	return defaultTransport, nil
}

func (s *ProviderRemote) updateOnce() {
	ctx := interrupt.ContextWithIsProviderConnection(s.ctx)
	if err := s.fetch(ctx, false); err != nil {
		s.logger.Error("update outbound provider: ", err)
	}
}

func (s *ProviderRemote) fetch(ctx context.Context, isStart bool) error {
	if s.updating.Swap(true) {
		return E.New("provider is updating")
	}
	defer s.updating.Store(false)
	s.fetchAccess.Lock()
	defer s.fetchAccess.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	s.logger.Debug("updating outbound provider ", s.Tag(), " from ", redactURL(s.url))
	req, err := http.NewRequest(http.MethodGet, s.url, nil)
	if err != nil {
		return redactURLError(err)
	}
	if s.lastEtag != "" {
		req.Header.Set("If-None-Match", s.lastEtag)
	}
	req.Header.Set("User-Agent", s.userAgent)
	if !isStart {
		defer s.httpClient.CloseIdleConnections()
	}
	fetchTimeout := s.fetchTimeout
	if fetchTimeout <= 0 {
		fetchTimeout = defaultProviderFetchTimeout
	}
	fetchCtx, cancelFetch := context.WithTimeout(ctx, fetchTimeout)
	defer cancelFetch()
	if ctx != s.ctx {
		stop := context.AfterFunc(s.ctx, cancelFetch)
		defer stop()
	}
	fetchCtx = context.WithValue(fetchCtx, providerRedirectStateKey{}, &providerRedirectState{
		initialOrigin: req.URL,
	})
	resp, err := s.httpClient.Do(req.WithContext(fetchCtx))
	if err != nil {
		return redactURLError(err)
	}
	defer resp.Body.Close()
	infoStr := resp.Header.Get("subscription-userinfo")
	info, hasInfo := parseInfo(infoStr)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		if !s.hasCachedContent {
			return E.New("unexpected status: ", resp.Status)
		}
		now := time.Now()
		if !hasInfo {
			s.infoMu.RLock()
			if s.hasSubscriptionInfo {
				info = s.subscriptionInfo
				hasInfo = true
			}
			s.infoMu.RUnlock()
		}
		if s.pendingPromotion != nil {
			s.infoMu.Lock()
			s.subscriptionInfo = info
			s.hasSubscriptionInfo = hasInfo
			s.lastUpdated = now
			s.infoMu.Unlock()
			s.pendingPromotion.hasInfo = hasInfo
			s.pendingPromotion.info = info
			s.pendingPromotion.updatedAt = now
			s.logger.Info("update outbound provider ", s.Tag(), ": not modified")
			return nil
		}
		if s.path != "" {
			if err := s.saveCacheFile(hasInfo, info, []byte(s.lastRawContent)); err != nil {
				return E.Cause(err, "save outbound provider cache file")
			}
		}
		s.infoMu.Lock()
		s.subscriptionInfo = info
		s.hasSubscriptionInfo = hasInfo
		s.lastUpdated = now
		s.infoMu.Unlock()
		if s.cacheFile != nil {
			saveSub := &adapter.SavedBinary{
				LastUpdated: now,
				LastEtag:    s.lastEtag,
				URLHash:     s.urlHash[:],
			}
			if s.path != "" {
				saveSub.Hash = s.hash
			} else {
				saveSub.Content = encodeCachedContent(hasInfo, info, []byte(s.lastRawContent))
			}
			if err := s.cacheFile.SaveSubscription(s.Tag(), saveSub); err != nil {
				s.logger.Error("save outbound provider cache file: ", err)
			}
		}
		s.clearPendingCache()
		s.logger.Info("update outbound provider ", s.Tag(), ": not modified")
		return nil
	default:
		return E.New("unexpected status: ", resp.Status)
	}
	maxBytes := s.maxResponseBytes
	if maxBytes <= 0 {
		maxBytes = maxProviderResponseBytes
	}
	if resp.ContentLength > maxBytes {
		return E.New("provider response too large: ", resp.ContentLength, " bytes")
	}
	contentRaw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return redactURLError(err)
	}
	if int64(len(contentRaw)) > maxBytes {
		return E.New("provider response exceeds limit of ", maxBytes, " bytes")
	}
	content, _ := parser.DecodeBase64URLSafe(string(contentRaw))
	if !hasInfo {
		firstLine, others := getFirstLine(content)
		if info, hasInfo = parseInfo(firstLine); hasInfo {
			content, _ = parser.DecodeBase64URLSafe(others)
		}
	}
	if err := s.updateProviderFromContent(content); err != nil {
		if errors.Is(err, provider.ErrRestartRequired) {
			if cacheErr := s.savePendingCache(hasInfo, info, []byte(content), resp.Header.Get("Etag"), time.Now()); cacheErr != nil {
				return E.Errors(err, E.Cause(cacheErr, "save pending outbound provider cache"))
			}
		}
		return err
	}
	s.lastRawContent = content
	s.hasCachedContent = true
	s.UpdateGroups()
	s.infoMu.Lock()
	s.lastEtag = resp.Header.Get("Etag")
	s.subscriptionInfo = info
	s.hasSubscriptionInfo = hasInfo
	s.lastUpdated = time.Now()
	lastEtag := s.lastEtag
	lastUpdated := s.lastUpdated
	s.infoMu.Unlock()
	if s.pendingPromotion != nil {
		if err = s.savePendingCache(hasInfo, info, []byte(content), lastEtag, lastUpdated); err != nil {
			return E.Cause(err, "save pending outbound provider cache")
		}
		s.pendingPromotion = &pendingCachePromotion{
			generation: s.pendingGeneration,
			hasInfo:    hasInfo,
			info:       info,
			rawContent: content,
			etag:       lastEtag,
			updatedAt:  lastUpdated,
		}
		s.logger.Info("updated pending outbound provider ", s.Tag())
		return nil
	}
	if err = s.persistCache(hasInfo, info, []byte(content), lastEtag, lastUpdated); err != nil {
		return E.Cause(err, "save outbound provider cache file")
	}
	s.clearPendingCache()
	s.logger.Info("updated outbound provider ", s.Tag())
	return nil
}

func (s *ProviderRemote) loadCacheFile() (bool, error) {
	if s.loadPendingCacheFile() {
		return true, nil
	}
	var content []byte
	var lastUpdated time.Time
	var lastEtag string
	var saveSub *adapter.SavedBinary
	if s.cacheFile != nil {
		if saveSub = s.cacheFile.LoadSubscription(s.Tag()); saveSub != nil {
			if len(saveSub.URLHash) > 0 && !bytes.Equal(saveSub.URLHash, s.urlHash[:]) {
				s.logger.Info("cached outbound provider was downloaded from another URL, will refetch")
				return false, nil
			}
			s.hash = saveSub.Hash
		}
	}
	if s.path != "" {
		exists, err := pathExists(s.ctx, s.path)
		if err != nil {
			return false, err
		}
		if !exists {
			return false, nil
		}
		file, err := filemanager.Open(s.ctx, s.path)
		if err != nil {
			return false, err
		}
		content, err = io.ReadAll(file)
		if err != nil {
			file.Close()
			return false, err
		}
		fileInfo, err := file.Stat()
		closeErr := file.Close()
		if err != nil {
			return false, err
		}
		if closeErr != nil {
			return false, closeErr
		}
		if saveSub != nil {
			if !s.hash.Equal(hash.MakeHash(content)) {
				return false, E.New("load outbound provider cache file failed: validation failed")
			}
			lastUpdated = saveSub.LastUpdated
			lastEtag = saveSub.LastEtag
		} else {
			lastUpdated = fileInfo.ModTime()
		}
	} else if saveSub != nil && len(saveSub.Content) > 0 {
		content = saveSub.Content
		lastUpdated = saveSub.LastUpdated
		lastEtag = saveSub.LastEtag
	} else {
		return false, nil
	}
	isRaw, _, _, err := s.loadFromContent(content)
	if err != nil {
		return false, err
	}
	s.UpdateGroups()
	if isRaw {
		s.lastUpdated, s.lastEtag = lastUpdated, lastEtag
	} else {
		// Legacy processed cache lacks raw subscription bytes; force an
		// unconditional refresh so updated overrides/filters replace it.
		s.lastUpdated = time.Time{}
		s.lastEtag = ""
	}
	return true, nil
}

func (s *ProviderRemote) loadInitialPath() error {
	contentRaw, err := filemanager.ReadFile(s.ctx, s.initialPath)
	if err != nil {
		return err
	}
	if _, _, _, err = s.loadFromContent(contentRaw); err != nil {
		return err
	}
	s.UpdateGroups()
	return nil
}

func (s *ProviderRemote) loadFromContent(contentRaw []byte) (bool, adapter.SubscriptionInfo, bool, error) {
	content, isRaw, info, hasInfo := parseCachedContent(contentRaw)
	if err := s.updateProviderFromContent(content); err != nil {
		return false, adapter.SubscriptionInfo{}, false, err
	}
	s.infoMu.Lock()
	if hasInfo {
		s.subscriptionInfo = info
		s.hasSubscriptionInfo = true
	} else {
		s.subscriptionInfo = adapter.SubscriptionInfo{}
		s.hasSubscriptionInfo = false
	}
	s.infoMu.Unlock()
	s.lastRawContent = content
	s.hasCachedContent = true
	return isRaw, info, hasInfo, nil
}

type providerRedirectStateKey struct{}

type providerRedirectState struct {
	initialOrigin *url.URL
	crossOrigin   atomic.Bool
}

type providerRedirectTransport struct {
	base http.RoundTripper
}

func (t *providerRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if state, ok := req.Context().Value(providerRedirectStateKey{}).(*providerRedirectState); ok && state != nil {
		if state.crossOrigin.Load() || !sameOrigin(state.initialOrigin, req.URL) {
			state.crossOrigin.Store(true)
			req = req.Clone(httpclient.ContextWithSkipManagedHeaders(req.Context()))
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Referer")
			req.Host = ""
		}
	}
	return t.base.RoundTrip(req)
}

func (t *providerRedirectTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func newProviderHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: &providerRedirectTransport{base: transport},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			// Never send Referer across redirects so subscription path/query tokens are not leaked.
			req.Header.Del("Referer")
			if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
				if state, ok := req.Context().Value(providerRedirectStateKey{}).(*providerRedirectState); ok && state != nil {
					state.crossOrigin.Store(true)
				}
				req.Header.Del("Authorization")
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
				req.Host = ""
			}
			return nil
		},
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectiveURLPort(a) == effectiveURLPort(b)
}

func effectiveURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

const (
	rawCacheHeader           = "# sing-box-provider-raw: v1"
	pendingCacheHeaderPrefix = "# sing-box-provider-pending: v1 "
)

func parseCachedContent(contentRaw []byte) (string, bool, adapter.SubscriptionInfo, bool) {
	content, _ := parser.DecodeBase64URLSafe(string(contentRaw))
	isRaw := false
	firstLine, others := getFirstLine(content)
	if firstLine == rawCacheHeader {
		isRaw = true
		content = others
		firstLine, others = getFirstLine(content)
	}
	var info adapter.SubscriptionInfo
	var hasInfo bool
	if parsedInfo, ok := parseInfo(firstLine); ok {
		info = parsedInfo
		hasInfo = true
		content, _ = parser.DecodeBase64URLSafe(others)
	}
	return content, isRaw, info, hasInfo
}

func pathExists(ctx context.Context, path string) (bool, error) {
	info, err := filemanager.Stat(ctx, path)
	if err == nil {
		if info.IsDir() {
			return false, E.New("provider path is a directory: ", path)
		}
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func (s *ProviderRemote) loopUpdate(ticker *time.Ticker) {
	ticker.Stop()
	select {
	case <-ticker.C:
	default:
	}
	if remaining := time.Until(func() time.Time {
		s.infoMu.RLock()
		defer s.infoMu.RUnlock()
		return s.lastUpdated
	}().Add(s.updateInterval)); remaining > 0 {
		ticker.Reset(remaining)
	} else {
		s.updateOnce()
		ticker.Reset(s.updateInterval)
	}
	for {
		runtime.GC()
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.updateOnce()
			ticker.Reset(s.updateInterval)
		}
	}
}

func encodeCachedContent(hasInfo bool, info adapter.SubscriptionInfo, contentRaw []byte) []byte {
	var prefix strings.Builder
	prefix.WriteString(rawCacheHeader)
	prefix.WriteByte('\n')
	if hasInfo {
		fmt.Fprintf(
			&prefix,
			"# upload=%d; download=%d; total=%d; expire=%d;\n",
			info.Upload,
			info.Download,
			info.Total,
			info.Expire,
		)
	}
	return append([]byte(prefix.String()), contentRaw...)
}

func (s *ProviderRemote) pendingCacheTagPrefix() string {
	tagHash := sha256.Sum256([]byte(s.Tag()))
	return pendingCacheHeaderPrefix + hex.EncodeToString(tagHash[:]) + " "
}

func (s *ProviderRemote) pendingCacheHeader() string {
	return s.pendingCacheTagPrefix() + hex.EncodeToString(s.urlHash[:])
}

func encodePendingCacheFile(headerLine string, encodedRaw []byte) []byte {
	var buffer bytes.Buffer
	buffer.Grow(len(headerLine) + 1 + len(encodedRaw))
	buffer.WriteString(headerLine)
	buffer.WriteByte('\n')
	buffer.Write(encodedRaw)
	return buffer.Bytes()
}

func (s *ProviderRemote) classifyPendingFile(pendingPath string) (exists bool, ownedByTag bool, ownedByURL bool, err error) {
	exists, err = pathExists(s.ctx, pendingPath)
	if err != nil || !exists {
		return exists, false, false, err
	}
	file, err := filemanager.Open(s.ctx, pendingPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, false, false, nil
		}
		return true, false, false, err
	}
	header := s.pendingCacheHeader()
	probe := make([]byte, len(header)+2)
	n, readErr := io.ReadFull(file, probe)
	_ = file.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return true, false, false, readErr
	}
	firstLine, _ := getFirstLine(string(probe[:n]))
	if firstLine == header {
		return true, true, true, nil
	}
	if strings.HasPrefix(firstLine, s.pendingCacheTagPrefix()) {
		return true, true, false, nil
	}
	return true, false, false, nil
}

func (s *ProviderRemote) pendingCachePath() string {
	if s.path == "" {
		return ""
	}
	return s.path + ".pending"
}

func (s *ProviderRemote) pendingCacheTag() string {
	return "\x00pending:" + s.Tag()
}

func hasPendingSubscription(sub *adapter.SavedBinary) bool {
	return sub != nil && (len(sub.Content) > 0 || !sub.Hash.Equal(hash.HashType{}))
}

func (s *ProviderRemote) savePendingCache(hasInfo bool, info adapter.SubscriptionInfo, rawBytes []byte, etag string, updatedAt time.Time) error {
	if s.path == "" && s.cacheFile == nil {
		return nil
	}
	encoded := encodeCachedContent(hasInfo, info, rawBytes)
	var contentHash hash.HashType
	pendingPath := s.pendingCachePath()
	if pendingPath != "" {
		exists, ownedByTag, _, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			return err
		}
		if exists && !ownedByTag {
			return E.New("refusing to overwrite unrelated pending file: ", pendingPath)
		}
		pendingFileBytes := encodePendingCacheFile(s.pendingCacheHeader(), encoded)
		if err := filemanager.MkdirAll(s.ctx, filepath.Dir(pendingPath), 0o755); err != nil {
			return err
		}
		if err := filemanager.WriteFileAtomic(s.ctx, pendingPath, pendingFileBytes, 0o600); err != nil {
			return err
		}
		contentHash = hash.MakeHash(pendingFileBytes)
	}
	if s.cacheFile != nil {
		pendingSub := &adapter.SavedBinary{
			LastUpdated: updatedAt,
			LastEtag:    etag,
			URLHash:     s.urlHash[:],
		}
		if pendingPath != "" {
			pendingSub.Hash = contentHash
		} else {
			pendingSub.Content = encoded
		}
		if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), pendingSub); err != nil {
			if pendingPath != "" {
				_ = filemanager.Remove(s.ctx, pendingPath)
			}
			return err
		}
	}
	s.pendingGeneration++
	return nil
}

func (s *ProviderRemote) clearPendingCache() {
	if pendingPath := s.pendingCachePath(); pendingPath != "" {
		exists, ownedByTag, _, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "inspect pending outbound provider cache file"))
		} else if exists && ownedByTag {
			if err := filemanager.Remove(s.ctx, pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				s.logger.Warn(E.Cause(err, "remove pending outbound provider cache file"))
			}
		}
	}
	if s.cacheFile != nil && hasPendingSubscription(s.cacheFile.LoadSubscription(s.pendingCacheTag())) {
		if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), &adapter.SavedBinary{}); err != nil {
			s.logger.Warn(E.Cause(err, "clear pending outbound provider cache"))
		}
	}
}

func (s *ProviderRemote) loadPendingCacheFile() bool {
	pendingPath := s.pendingCachePath()
	var pendingSub *adapter.SavedBinary
	if s.cacheFile != nil {
		pendingSub = s.cacheFile.LoadSubscription(s.pendingCacheTag())
	}
	var content []byte
	var lastUpdated time.Time
	var lastEtag string
	if pendingPath != "" {
		exists, ownedByTag, ownedByURL, err := s.classifyPendingFile(pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "inspect pending outbound provider cache file"))
			return false
		}
		if !exists {
			if hasPendingSubscription(pendingSub) {
				s.clearPendingCache()
			}
			return false
		}
		if !ownedByTag {
			// Foreign file at <path>.pending; never read or delete it.
			if hasPendingSubscription(pendingSub) {
				if err := s.cacheFile.SaveSubscription(s.pendingCacheTag(), &adapter.SavedBinary{}); err != nil {
					s.logger.Warn(E.Cause(err, "clear orphaned pending outbound provider cache"))
				}
			}
			return false
		}
		if !ownedByURL {
			s.clearPendingCache()
			return false
		}
		if s.cacheFile != nil {
			if !hasPendingSubscription(pendingSub) {
				s.clearPendingCache()
				return false
			}
			if len(pendingSub.URLHash) > 0 && !bytes.Equal(pendingSub.URLHash, s.urlHash[:]) {
				s.clearPendingCache()
				return false
			}
		}
		file, err := filemanager.Open(s.ctx, pendingPath)
		if err != nil {
			s.logger.Warn(E.Cause(err, "open pending outbound provider cache file"))
			s.clearPendingCache()
			return false
		}
		rawFileBytes, err := io.ReadAll(file)
		var fileInfo fs.FileInfo
		if err == nil {
			fileInfo, err = file.Stat()
		}
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			s.logger.Warn(E.Cause(E.Errors(err, closeErr), "read pending outbound provider cache file"))
			s.clearPendingCache()
			return false
		}
		if s.cacheFile != nil {
			if !pendingSub.Hash.Equal(hash.MakeHash(rawFileBytes)) {
				s.logger.Warn("pending outbound provider cache file validation failed, falling back to last good cache")
				s.clearPendingCache()
				return false
			}
			lastUpdated = pendingSub.LastUpdated
			lastEtag = pendingSub.LastEtag
		} else {
			lastUpdated = fileInfo.ModTime()
		}
		firstLine, payload := getFirstLine(string(rawFileBytes))
		if firstLine != s.pendingCacheHeader() {
			s.clearPendingCache()
			return false
		}
		content = []byte(payload)
	} else if hasPendingSubscription(pendingSub) && len(pendingSub.Content) > 0 {
		if len(pendingSub.URLHash) > 0 && !bytes.Equal(pendingSub.URLHash, s.urlHash[:]) {
			s.clearPendingCache()
			return false
		}
		content = pendingSub.Content
		lastUpdated = pendingSub.LastUpdated
		lastEtag = pendingSub.LastEtag
	} else {
		return false
	}
	isRaw, info, hasInfo, err := s.loadFromContent(content)
	if err != nil {
		_ = s.Adapter.UpdateNodes(nil, nil)
		s.clearPendingCache()
		s.logger.Warn(E.Cause(err, "apply pending cached outbound provider, falling back to last good cache"))
		return false
	}
	s.UpdateGroups()
	if isRaw {
		s.lastUpdated, s.lastEtag = lastUpdated, lastEtag
	} else {
		s.lastUpdated = time.Time{}
		s.lastEtag = ""
	}
	s.pendingGeneration++
	s.pendingPromotion = &pendingCachePromotion{
		generation: s.pendingGeneration,
		hasInfo:    hasInfo,
		info:       info,
		rawContent: s.lastRawContent,
		etag:       s.lastEtag,
		updatedAt:  s.lastUpdated,
	}
	return true
}

func (s *ProviderRemote) persistCache(hasInfo bool, info adapter.SubscriptionInfo, rawBytes []byte, etag string, updatedAt time.Time) error {
	return s.persistCacheWithMode(hasInfo, info, rawBytes, etag, updatedAt, false)
}

func (s *ProviderRemote) persistCacheWithMode(hasInfo bool, info adapter.SubscriptionInfo, rawBytes []byte, etag string, updatedAt time.Time, strictCacheFile bool) error {
	if s.path == "" && s.cacheFile == nil {
		return nil
	}
	encoded := encodeCachedContent(hasInfo, info, rawBytes)
	var contentHash hash.HashType
	if s.path != "" {
		if err := filemanager.MkdirAll(s.ctx, filepath.Dir(s.path), 0o755); err != nil {
			return err
		}
		if err := filemanager.WriteFileAtomic(s.ctx, s.path, encoded, 0o600); err != nil {
			return err
		}
		contentHash = hash.MakeHash(encoded)
		s.hash = contentHash
	}
	if s.cacheFile != nil {
		saveSub := &adapter.SavedBinary{
			LastUpdated: updatedAt,
			LastEtag:    etag,
			URLHash:     s.urlHash[:],
		}
		if s.path != "" {
			saveSub.Hash = contentHash
		} else {
			saveSub.Content = encoded
		}
		if err := s.cacheFile.SaveSubscription(s.Tag(), saveSub); err != nil {
			if strictCacheFile {
				return err
			}
			s.logger.Error("save outbound provider cache file: ", err)
		}
	}
	return nil
}

func (s *ProviderRemote) saveCacheFile(hasInfo bool, info adapter.SubscriptionInfo, contentRaw []byte) error {
	content := encodeCachedContent(hasInfo, info, contentRaw)
	if err := filemanager.MkdirAll(s.ctx, filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	if err := filemanager.WriteFileAtomic(s.ctx, s.path, content, 0o600); err != nil {
		return err
	}
	s.hash = hash.MakeHash(content)
	return nil
}

var rawURLPattern = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"<>]+`)

type redactedError struct {
	message string
	orig    error
}

func (e *redactedError) Error() string {
	return e.message
}

func (e *redactedError) Is(target error) bool {
	return errors.Is(e.orig, target)
}

func redactErrorString(message string) string {
	if strings.Contains(message, "failed to parse Location header") {
		return "failed to parse redirect Location header"
	}
	if strings.Contains(message, "malformed MIME header") {
		return "malformed HTTP response header"
	}
	return rawURLPattern.ReplaceAllStringFunc(message, redactURL)
}

func redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "<redacted>"
	}
	redacted := parsed.Scheme + "://" + parsed.Host
	if parsed.Path != "" && parsed.Path != "/" {
		redacted += "/<redacted>"
	}
	return redacted
}

func redactURLError(err error) error {
	if err == nil {
		return nil
	}
	if urlErr, ok := err.(*url.Error); ok {
		return &url.Error{
			Op:  urlErr.Op,
			URL: redactURL(urlErr.URL),
			Err: redactURLError(urlErr.Err),
		}
	}
	if urlErr, ok := errors.AsType[*url.Error](err); ok {
		redactedInner := &url.Error{
			Op:  urlErr.Op,
			URL: redactURL(urlErr.URL),
			Err: redactURLError(urlErr.Err),
		}
		return &redactedError{
			message: redactedInner.Error(),
			orig:    err,
		}
	}
	msg := err.Error()
	sanitized := redactErrorString(msg)
	if sanitized == msg {
		return err
	}
	return &redactedError{
		message: sanitized,
		orig:    err,
	}
}

func (s *ProviderRemote) updateProviderFromContent(content string) error {
	outboundOpts, endpointOpts, err := parser.ParseSubscription(parser.WithRejectSubscriptionCertPaths(s.ctx), content, s.overrideDialer, s.overrideTLS, s.overrideAnyTLS, s.overrideEndpoint, s.Tag())
	if err != nil {
		return err
	}
	outboundOpts, endpointOpts = s.filterProviderNodes(outboundOpts, endpointOpts)
	updateErr := s.UpdateNodes(outboundOpts, endpointOpts)
	s.UpdateGroups()
	if updateErr != nil {
		return updateErr
	}
	return nil
}

func (s *ProviderRemote) filterProviderNodes(outboundOpts []option.Outbound, endpointOpts []option.Endpoint) ([]option.Outbound, []option.Endpoint) {
	if s.exclude == nil && s.include == nil {
		return outboundOpts, endpointOpts
	}
	matchesFilter := func(tag string) bool {
		return (s.exclude == nil || !s.exclude.MatchString(tag)) && (s.include == nil || s.include.MatchString(tag))
	}
	fullTag := func(rawTag string) string {
		if rawTag == "" {
			return ""
		}
		if s.Tag() != "" {
			return s.Tag() + "/" + rawTag
		}
		return rawTag
	}

	shadowTLSByFullTag := make(map[string]int)
	for i, it := range outboundOpts {
		if it.Type != C.TypeShadowTLS {
			continue
		}
		if key := fullTag(it.Tag); key != "" {
			if _, exists := shadowTLSByFullTag[key]; !exists {
				shadowTLSByFullTag[key] = i
			}
		}
	}

	keepOutbound := make([]bool, len(outboundOpts))
	var queue []string
	enqueueDialer := func(options any) {
		if wrapper, ok := options.(option.DialerOptionsWrapper); ok {
			if detourTag := wrapper.TakeDialerOptions().Detour.Tag; detourTag != "" {
				queue = append(queue, detourTag)
			}
		}
		switch epOptions := options.(type) {
		case *option.TailscaleEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.DERPDialer, epOptions.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						queue = append(queue, nested.Detour.Tag)
					}
				}
			}
		case *option.NetBirdEndpointOptions:
			if epOptions != nil {
				for _, nested := range []*option.DialerOptions{epOptions.RelayDialer, epOptions.WireGuardDialer} {
					if nested != nil && nested.Detour.Tag != "" {
						queue = append(queue, nested.Detour.Tag)
					}
				}
			}
		}
	}

	for i, it := range outboundOpts {
		if it.Type == C.TypeShadowTLS {
			continue
		}
		if matchesFilter(it.Tag) {
			keepOutbound[i] = true
			enqueueDialer(it.Options)
		}
	}

	filteredEndpoints := make([]option.Endpoint, 0, len(endpointOpts))
	for _, it := range endpointOpts {
		if matchesFilter(it.Tag) {
			filteredEndpoints = append(filteredEndpoints, it)
			enqueueDialer(it.Options)
		}
	}

	for head := 0; head < len(queue); head++ {
		depTag := queue[head]
		idx, ok := shadowTLSByFullTag[depTag]
		if !ok || keepOutbound[idx] {
			continue
		}
		keepOutbound[idx] = true
		enqueueDialer(outboundOpts[idx].Options)
	}

	filteredOutbounds := make([]option.Outbound, 0, len(outboundOpts))
	for i, it := range outboundOpts {
		if keepOutbound[i] {
			filteredOutbounds = append(filteredOutbounds, it)
		}
	}
	return filteredOutbounds, filteredEndpoints
}

func getFirstLine(content string) (string, string) {
	lines := strings.Split(content, "\n")
	if len(lines) == 1 {
		return lines[0], ""
	}
	others := strings.Join(lines[1:], "\n")
	return lines[0], others
}

func parseInfo(infoStr string) (adapter.SubscriptionInfo, bool) {
	info := adapter.SubscriptionInfo{}
	if infoStr == "" {
		return info, false
	}
	reg := regexp.MustCompile(`(upload|download|total|expire)[\s\t]*=[\s\t]*(-?\d*);?`)
	matches := reg.FindAllStringSubmatch(infoStr, 4)
	if len(matches) == 0 {
		return info, false
	}
	for _, match := range matches {
		key, value := match[1], match[2]
		switch key {
		case "upload":
			info.Upload = parser.StringToType[int64](value)
		case "download":
			info.Download = parser.StringToType[int64](value)
		case "total":
			info.Total = parser.StringToType[int64](value)
		case "expire":
			info.Expire = parser.StringToType[int64](value)
		default:
			return info, false
		}
	}
	return info, true
}
