package remote

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	providerAdapter "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type subscriptionCacheStub struct {
	adapter.CacheFile
	saved      *adapter.SavedBinary
	savedByTag map[string]*adapter.SavedBinary
}

func (c *subscriptionCacheStub) LoadSubscription(tag string) *adapter.SavedBinary {
	if c.savedByTag != nil {
		if value, ok := c.savedByTag[tag]; ok {
			return value
		}
	}
	if !strings.HasPrefix(tag, "\x00") {
		return c.saved
	}
	return nil
}

func (c *subscriptionCacheStub) SaveSubscription(tag string, value *adapter.SavedBinary) error {
	cp := *value
	cp.Content = append([]byte(nil), value.Content...)
	cp.URLHash = append([]byte(nil), value.URLHash...)
	if c.savedByTag == nil {
		c.savedByTag = make(map[string]*adapter.SavedBinary)
	}
	c.savedByTag[tag] = &cp
	if !strings.HasPrefix(tag, "\x00") {
		c.saved = &cp
	}
	return nil
}

func TestProviderRemoteURLHash(t *testing.T) {
	t.Parallel()

	const providerURL = "https://example.com/provider"
	provider, err := NewProviderRemote(
		context.Background(),
		nil,
		log.NewNOPFactory(),
		"test",
		option.ProviderRemoteOptions{URL: providerURL},
	)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256([]byte(providerURL)), provider.(*ProviderRemote).urlHash)
}

func TestProviderRemoteRejectsCacheFromDifferentURL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	logFactory := log.NewNOPFactory()
	logger := logFactory.NewLogger("test")
	providerURLHash := sha256.Sum256([]byte("https://example.com/new-provider"))
	provider := &ProviderRemote{
		Adapter: providerAdapter.NewAdapter(
			ctx,
			nil,
			nil,
			nil,
			logFactory,
			logger,
			"test",
			C.ProviderTypeRemote,
			option.ProviderHealthCheckOptions{},
		),
		ctx:     ctx,
		logger:  logger,
		urlHash: providerURLHash,
		cacheFile: &subscriptionCacheStub{saved: &adapter.SavedBinary{
			Content: []byte("invalid provider content must not be parsed"),
			URLHash: []byte("different URL hash"),
		}},
	}

	loaded, err := provider.loadCacheFile()
	require.NoError(t, err)
	require.False(t, loaded)
}

func newTestRemoteProviderEnv(t *testing.T, cache adapter.CacheFile) (context.Context, *outbound.Manager, map[string]*option.TrojanOutboundOptions) {
	t.Helper()
	captured := make(map[string]*option.TrojanOutboundOptions)
	outReg := outbound.NewRegistry()
	outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrojanOutboundOptions) (adapter.Outbound, error) {
		optsCopy := options
		captured[tag] = &optsCopy
		return trojan.NewOutbound(ctx, router, logger, tag, options)
	})
	epReg := endpoint.NewRegistry()
	epMgr := endpoint.NewManager(epReg)
	outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
	ctx := context.Background()
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
	ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
	if cache != nil {
		ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
	}
	return ctx, outMgr, captured
}

func TestProviderRemoteCacheReappliesOverridesAndFilters(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[` +
		`{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}},` +
		`{"type":"trojan","tag":"beta","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"b.example.com"}}` +
		`]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		_, _ = io.WriteString(w, subBody)
	}))
	defer server.Close()

	for _, withPath := range []bool{false, true} {
		name := "cache_file_only"
		if withPath {
			name = "path_and_cache_file"
		}
		t.Run(name, func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			var cachePath string
			if withPath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// First run: insecure=true, include=alpha.
			ctx1, _, captured1 := newTestRemoteProviderEnv(t, cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:         server.URL,
				Path:        cachePath,
				Include:     (*badoption.Regexp)(regexp.MustCompile("^alpha$")),
				OverrideTLS: &option.OverrideTLSOptions{Insecure: common.Ptr(true)},
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			p1.cacheFile = cache
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Contains(t, captured1, "sub/alpha")
			require.NotContains(t, captured1, "sub/beta")
			require.True(t, captured1["sub/alpha"].TLS.Insecure)

			// Second run (offline cache restore): insecure=false, include=beta.
			ctx2, _, captured2 := newTestRemoteProviderEnv(t, cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:         server.URL,
				Path:        cachePath,
				Include:     (*badoption.Regexp)(regexp.MustCompile("^beta$")),
				OverrideTLS: &option.OverrideTLSOptions{Insecure: common.Ptr(false)},
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			p2.cacheFile = cache
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.NotContains(t, captured2, "sub/alpha")
			require.Contains(t, captured2, "sub/beta")
			require.False(t, captured2["sub/beta"].TLS.Insecure)
		})
	}
}

type stubOutbound struct {
	outbound.Adapter
}

func (s *stubOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (s *stubOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

type stubEndpoint struct {
	endpoint.Adapter
	postStartErr error
}

func (s *stubEndpoint) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStatePostStart && s.postStartErr != nil {
		return s.postStartErr
	}
	return nil
}

func (s *stubEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (s *stubEndpoint) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestProviderRemoteCacheReappliesEndpointOverride(t *testing.T) {
	t.Parallel()
	const subBody = `{"endpoints":[{"type":"masque-client","tag":"mq","server":"192.0.2.1","server_port":443,"on_demand":true,"tls":{"enabled":true,"server_name":"masque.example.com"}}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		_, _ = io.WriteString(w, subBody)
	}))
	defer server.Close()

	newEndpointEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.MASQUEClientEndpointOptions) {
		captured := make(map[string]*option.MASQUEClientEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.MASQUEClientEndpointOptions](epReg, C.TypeMASQUEClient, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.MASQUEClientEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeMASQUEClient, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := context.Background()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, withPath := range []bool{false, true} {
		name := "cache_file_only"
		if withPath {
			name = "path_and_cache_file"
		}
		t.Run(name, func(t *testing.T) {
			cache := &subscriptionCacheStub{}
			var cachePath string
			if withPath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// First fetch: override on_demand=false and attempt override_tls (must be ignored on endpoints).
			ctx1, captured1 := newEndpointEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:              server.URL,
				Path:             cachePath,
				OverrideEndpoint: &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
				OverrideTLS:      &option.OverrideTLSOptions{Insecure: common.Ptr(true)},
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			p1.cacheFile = cache
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Contains(t, captured1, "sub/mq")
			require.False(t, captured1["sub/mq"].OnDemand)
			require.NotNil(t, captured1["sub/mq"].TLS)
			require.False(t, captured1["sub/mq"].TLS.Insecure)

			// Offline cache restore with omitted override preserves subscription's original on_demand=true.
			ctx2, captured2 := newEndpointEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			p2.cacheFile = cache
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Contains(t, captured2, "sub/mq")
			require.True(t, captured2["sub/mq"].OnDemand)

			// Offline cache restore with explicit override_endpoint.on_demand=false reapplies false.
			ctx3, captured3 := newEndpointEnv(cache)
			p3Iface, err := NewProviderRemote(ctx3, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:              server.URL,
				Path:             cachePath,
				OverrideEndpoint: &option.OverrideEndpointOptions{OnDemand: common.Ptr(false)},
			})
			require.NoError(t, err)
			p3 := p3Iface.(*ProviderRemote)
			p3.cacheFile = cache
			loaded, err = p3.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Contains(t, captured3, "sub/mq")
			require.False(t, captured3["sub/mq"].OnDemand)
		})
	}
}

func TestProviderRemoteNotModifiedUpdatesPathAndHashTogether(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	var step atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch step.Add(1) {
		case 1:
			w.Header().Set("Etag", `"v1"`)
			w.Header().Set("subscription-userinfo", "upload=1; download=2; total=100; expire=999")
			_, _ = io.WriteString(w, subBody)
		case 2:
			require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
			w.Header().Set("subscription-userinfo", "upload=50; download=60; total=100; expire=999")
			w.WriteHeader(http.StatusNotModified)
		default:
			require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
			// Intentionally omit subscription-userinfo header on 304.
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{}
	cachePath := filepath.Join(t.TempDir(), "sub.json")
	ctx, _, _ := newTestRemoteProviderEnv(t, cache)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.cacheFile = cache
	p.httpClient = server.Client()

	// 1. Initial 200 OK.
	require.NoError(t, p.fetch(ctx, true))
	// 2. 304 with updated subscription-userinfo.
	require.NoError(t, p.fetch(ctx, false))
	require.Equal(t, int64(50), p.SubscriptionInfo().Upload)

	// Restart & reload from disk + cache must validate hash cleanly.
	ctxReload1, _, _ := newTestRemoteProviderEnv(t, cache)
	pReload1Iface, err := NewProviderRemote(ctxReload1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	pReload1 := pReload1Iface.(*ProviderRemote)
	pReload1.cacheFile = cache
	loaded, err := pReload1.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(50), pReload1.SubscriptionInfo().Upload)

	// 3. 304 with omitted subscription-userinfo preserves prior subscription info.
	pReload1.httpClient = server.Client()
	require.NoError(t, pReload1.fetch(ctxReload1, false))
	require.Equal(t, int64(50), pReload1.SubscriptionInfo().Upload)

	// Restart & reload again must still validate hash cleanly and preserve subscription info.
	ctxReload2, _, _ := newTestRemoteProviderEnv(t, cache)
	pReload2Iface, err := NewProviderRemote(ctxReload2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	pReload2 := pReload2Iface.(*ProviderRemote)
	pReload2.cacheFile = cache
	loaded, err = pReload2.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(50), pReload2.SubscriptionInfo().Upload)
}

func TestProviderRemoteNotModifiedWithoutPathPreservesSubscriptionInfo(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	var step atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if step.Add(1) == 1 {
			w.Header().Set("Etag", `"v1"`)
			w.Header().Set("subscription-userinfo", "upload=7; download=8; total=100; expire=999")
			_, _ = io.WriteString(w, subBody)
			return
		}
		require.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{}
	ctx1, _, _ := newTestRemoteProviderEnv(t, cache)
	p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
	require.NoError(t, err)
	p1 := p1Iface.(*ProviderRemote)
	p1.cacheFile = cache
	p1.httpClient = server.Client()
	require.NoError(t, p1.fetch(ctx1, true))
	require.NoError(t, p1.fetch(ctx1, false))
	require.Equal(t, int64(7), p1.SubscriptionInfo().Upload)

	ctx2, _, _ := newTestRemoteProviderEnv(t, cache)
	p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
	require.NoError(t, err)
	p2 := p2Iface.(*ProviderRemote)
	p2.cacheFile = cache
	loaded, err := p2.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	require.Equal(t, int64(7), p2.SubscriptionInfo().Upload)
}

func TestProviderRemoteLegacyProcessedCacheForcesUnconditionalRefresh(t *testing.T) {
	t.Parallel()
	const rawBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`
	const legacyProcessed = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true,"server_name":"a.example.com"}}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"old-etag"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", `"old-etag"`)
		_, _ = io.WriteString(w, rawBody)
	}))
	defer server.Close()

	cache := &subscriptionCacheStub{
		saved: &adapter.SavedBinary{
			Content:     []byte(legacyProcessed),
			LastEtag:    `"old-etag"`,
			LastUpdated: time.Now(),
		},
	}
	ctx, _, captured := newTestRemoteProviderEnv(t, cache)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL: server.URL,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.cacheFile = cache
	p.httpClient = server.Client()

	loaded, err := p.loadCacheFile()
	require.NoError(t, err)
	require.True(t, loaded)
	// Legacy processed cache must drop ETag and lastUpdated so next fetch is unconditional.
	require.Empty(t, p.lastEtag)
	require.True(t, p.lastUpdated.IsZero())

	require.NoError(t, p.fetch(ctx, false))
	require.False(t, captured["sub/alpha"].TLS.Insecure)
	require.Equal(t, `"old-etag"`, p.lastEtag)
}

func TestProviderRemoteRedactURL(t *testing.T) {
	t.Parallel()
	got := redactURL("https://user:secret-pass@sub.example.com:8443/private/token-123?token=abc#frag")
	require.Equal(t, "https://sub.example.com:8443/<redacted>", got)
	require.NotContains(t, got, "secret-pass")
	require.NotContains(t, got, "token-123")
	require.NotContains(t, got, "token=abc")
	require.NotContains(t, got, "frag")
	require.Equal(t, "https://sub.example.com", redactURL("https://sub.example.com"))
	require.Equal(t, "<redacted>", redactURL("://bad-url"))

	// S1: redactURLError must not mutate the original *url.Error and must preserve errors.Is.
	orig := &url.Error{
		Op:  "Get",
		URL: "https://user:pass@sub.example.com/secret/sub?token=orig123",
		Err: context.DeadlineExceeded,
	}
	redacted := redactURLError(orig)
	require.ErrorIs(t, redacted, context.DeadlineExceeded)
	require.Equal(t, "https://user:pass@sub.example.com/secret/sub?token=orig123", orig.URL, "original url.Error must not be mutated")
	require.NotContains(t, redacted.Error(), "pass")
	require.NotContains(t, redacted.Error(), "orig123")

	// Wrapped relative *url.Error and composite error identity.
	sentinelOuter := errors.New("outer failure")
	relURLErr := &url.Error{
		Op:  "Get",
		URL: "/private/sub?token=rel-secret",
		Err: context.DeadlineExceeded,
	}
	wrappedRel := fmt.Errorf("%w: %w", sentinelOuter, relURLErr)
	redactedRel := redactURLError(wrappedRel)
	require.ErrorIs(t, redactedRel, sentinelOuter)
	require.ErrorIs(t, redactedRel, context.DeadlineExceeded)
	require.NotContains(t, redactedRel.Error(), "private/sub")
	require.NotContains(t, redactedRel.Error(), "rel-secret")
	require.Equal(t, "/private/sub?token=rel-secret", relURLErr.URL)

	// Embedded absolute URL containing a legal RFC 3986 single quote in path.
	singleQuoteErr := fmt.Errorf("%w: upstream https://user:pw@sub.example.com/bob's/secret?token=sq-secret failed", sentinelOuter)
	redactedSQ := redactURLError(singleQuoteErr)
	require.ErrorIs(t, redactedSQ, sentinelOuter)
	require.NotContains(t, redactedSQ.Error(), "pw")
	require.NotContains(t, redactedSQ.Error(), "bob's")
	require.NotContains(t, redactedSQ.Error(), "sq-secret")
}

func TestProviderRemoteFetchLimitsTimeoutAndCachePermissions(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer func() {
			close(release)
			server.Close()
		}()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/secret-path?token=topsecret",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.fetchTimeout = 50 * time.Millisecond
		err = p.fetch(ctx, false)
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NotContains(t, err.Error(), "secret-path")
		require.NotContains(t, err.Error(), "topsecret")
	})

	t.Run("invalid_redirect_location_redacted", func(t *testing.T) {
		for _, loc := range []string{
			"http://[::1:secret-redirect-path?token=redir-secret",
			"/relative/secret-redirect%ZZ?token=redir-secret",
			"/relative/secret-redirect?token=redir-secret\x7f",
		} {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
			}))
			ctx, _, _ := newTestRemoteProviderEnv(t, nil)
			pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL: server.URL + "/sub-path?token=sub-secret",
			})
			require.NoError(t, err)
			p := pIface.(*ProviderRemote)
			p.httpClient = server.Client()
			err = p.fetch(ctx, false)
			server.Close()
			require.Error(t, err)
			require.NotContains(t, err.Error(), "sub-path")
			require.NotContains(t, err.Error(), "sub-secret")
			require.NotContains(t, err.Error(), "secret-redirect")
			require.NotContains(t, err.Error(), "redir-secret")
		}
	})

	t.Run("content_length_exceeds_limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("a", 2048))
		}))
		defer server.Close()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.maxResponseBytes = 512
		err = p.fetch(ctx, false)
		require.ErrorContains(t, err, "too large")
	})

	t.Run("chunked_body_exceeds_limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flusher, ok := w.(http.Flusher)
			require.True(t, ok)
			for range 10 {
				_, _ = io.WriteString(w, strings.Repeat("b", 128))
				flusher.Flush()
			}
		}))
		defer server.Close()
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{URL: server.URL})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		p.maxResponseBytes = 512
		err = p.fetch(ctx, false)
		require.ErrorContains(t, err, "exceeds limit")
	})

	t.Run("cache_file_atomic_mode_0600", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, subBody)
		}))
		defer server.Close()
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "sub.json")
		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:  server.URL,
			Path: cachePath,
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))
		info, err := os.Stat(cachePath)
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
	})
}

type testProviderNetworkManager struct {
	adapter.NetworkManager
}

func (m *testProviderNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (m *testProviderNetworkManager) AutoDetectInterface() bool {
	return false
}

func (m *testProviderNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}

func (m *testProviderNetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return nil
}

type testProviderDNSTransportManager struct {
	adapter.DNSTransportManager
}

func (m *testProviderDNSTransportManager) Transports() []adapter.DNSTransport {
	return nil
}

func (m *testProviderDNSTransportManager) Default() adapter.DNSTransport {
	return nil
}

func TestProviderRemoteRedirectStripsSensitiveHeadersAndReferer(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"a.example.com"}}]}`

	t.Run("cross_origin_redirect_strips_referer_and_managed_headers", func(t *testing.T) {
		var (
			originAuth   string
			originCookie string
			originAPIKey string
			originHost   string

			targetReferer   string
			targetAuth      string
			targetProxyAuth string
			targetCookie    string
			targetAPIKey    string
			targetHost      string
			targetHit       atomic.Bool
		)
		targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHit.Store(true)
			targetReferer = r.Header.Get("Referer")
			targetAuth = r.Header.Get("Authorization")
			targetProxyAuth = r.Header.Get("Proxy-Authorization")
			targetCookie = r.Header.Get("Cookie")
			targetAPIKey = r.Header.Get("X-Api-Key")
			targetHost = r.Host
			_, _ = io.WriteString(w, subBody)
		}))
		defer targetServer.Close()

		originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originAuth = r.Header.Get("Authorization")
			originCookie = r.Header.Get("Cookie")
			originAPIKey = r.Header.Get("X-Api-Key")
			originHost = r.Host
			http.Redirect(w, r, targetServer.URL+"/public-sub.json", http.StatusFound)
		}))
		defer originServer.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		ctx = service.ContextWith[adapter.NetworkManager](ctx, &testProviderNetworkManager{})
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &testProviderDNSTransportManager{})
		transport, err := httpclient.NewTransport(ctx, log.NewNOPFactory().NewLogger("http-client"), "sub-client", option.HTTPClientOptions{
			DisableEmptyDirectCheck: true,
			Headers: badoption.HTTPHeader{
				"Authorization": badoption.Listable[string]{"Bearer super-secret-token"},
				"Cookie":        badoption.Listable[string]{"session=secret-cookie"},
				"X-Api-Key":     badoption.Listable[string]{"secret-api-key"},
				"Host":          badoption.Listable[string]{"origin.example"},
			},
		})
		require.NoError(t, err)
		defer transport.CloseIdleConnections()

		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: originServer.URL + "/secret-sub?token=url-secret-token",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(transport)

		require.NoError(t, p.fetch(ctx, true))
		require.Equal(t, "Bearer super-secret-token", originAuth)
		require.Equal(t, "session=secret-cookie", originCookie)
		require.Equal(t, "secret-api-key", originAPIKey)
		require.Equal(t, "origin.example", originHost)

		require.True(t, targetHit.Load())
		require.Empty(t, targetReferer, "cross-origin redirect must not leak Referer")
		require.Empty(t, targetAuth, "cross-origin redirect must not re-inject managed Authorization")
		require.Empty(t, targetProxyAuth, "cross-origin redirect must not leak Proxy-Authorization")
		require.Empty(t, targetCookie, "cross-origin redirect must not re-inject managed Cookie")
		require.Empty(t, targetAPIKey, "cross-origin redirect must not re-inject managed custom headers")
		require.NotEqual(t, "origin.example", targetHost, "cross-origin redirect must not force origin Host header")
	})

	t.Run("same_origin_redirect_strips_referer_keeps_managed_headers", func(t *testing.T) {
		var (
			finalReferer string
			finalAuth    string
			finalAPIKey  string
		)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/final", http.StatusFound)
				return
			}
			finalReferer = r.Header.Get("Referer")
			finalAuth = r.Header.Get("Authorization")
			finalAPIKey = r.Header.Get("X-Api-Key")
			_, _ = io.WriteString(w, subBody)
		}))
		defer server.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		ctx = service.ContextWith[adapter.NetworkManager](ctx, &testProviderNetworkManager{})
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &testProviderDNSTransportManager{})
		transport, err := httpclient.NewTransport(ctx, log.NewNOPFactory().NewLogger("http-client"), "sub-client", option.HTTPClientOptions{
			DisableEmptyDirectCheck: true,
			Headers: badoption.HTTPHeader{
				"Authorization": badoption.Listable[string]{"Bearer same-origin-token"},
				"X-Api-Key":     badoption.Listable[string]{"same-origin-key"},
			},
		})
		require.NoError(t, err)
		defer transport.CloseIdleConnections()

		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/start?token=url-secret",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(transport)

		require.NoError(t, p.fetch(ctx, true))
		require.Empty(t, finalReferer, "same-origin redirect must still strip Referer")
		require.Equal(t, "Bearer same-origin-token", finalAuth)
		require.Equal(t, "same-origin-key", finalAPIKey)
	})

	t.Run("redirect_loop_limit_enforced_and_redacted", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/loop?token=secret-loop-token", http.StatusFound)
		}))
		defer server.Close()

		ctx, _, _ := newTestRemoteProviderEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL + "/loop?token=secret-loop-token",
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = newProviderHTTPClient(server.Client().Transport)

		err = p.fetch(ctx, false)
		require.Error(t, err)
		require.ErrorContains(t, err, "stopped after 10 redirects")
		require.NotContains(t, err.Error(), "secret-loop-token")
	})
}

func TestProviderRemoteRejectsUnexpectedNotModifiedWithoutCache(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub.json")
	ctx, _, _ := newTestRemoteProviderEnv(t, nil)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.httpClient = newProviderHTTPClient(server.Client().Transport)

	err = p.fetch(ctx, true)
	require.Error(t, err)
	require.ErrorContains(t, err, "304")
	_, statErr := os.Stat(cachePath)
	require.ErrorIs(t, statErr, os.ErrNotExist, "anomalous 304 without cached content must not create empty cache file")
	require.True(t, p.UpdatedAt().IsZero(), "anomalous 304 must not advance lastUpdated")
}

func TestProviderRemoteSameStateDirectoryRestartAppliesCachedUpdate(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "nb-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	subV2 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v2"}]}`, stateDir)

	var currentBody atomic.Value
	var currentEtag atomic.Value
	currentBody.Store(subV1)
	currentEtag.Store(`"v1"`)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := currentEtag.Load().(string)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", etag)
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newNetBirdEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.NetBirdEndpointOptions) {
		captured := make(map[string]*option.NetBirdEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeNetBird, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			currentEtag.Store(`"v1"`)

			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// First boot: load v1 from server and populate cache.
			ctx1, captured1 := newNetBirdEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			if cache != nil {
				p1.cacheFile = cache
			}
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Equal(t, "host-v1", captured1["sub/mesh"].Hostname)

			// Server publishes v2 with same state_directory: hot update is rejected with ErrRestartRequired,
			// live instance keeps host-v1, and pending cache is persisted for the next cold start.
			currentBody.Store(subV2)
			currentEtag.Store(`"v2"`)
			err = p1.fetch(ctx1, false)
			require.ErrorIs(t, err, providerAdapter.ErrRestartRequired)
			require.Equal(t, "host-v1", captured1["sub/mesh"].Hostname)

			// Cold restart: restoring from cache loads v2 without hitting the hot-replace loop.
			ctx2, captured2 := newNetBirdEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			if cache != nil {
				p2.cacheFile = cache
			}
			p2.httpClient = server.Client()
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-v2", captured2["sub/mesh"].Hostname)
			// Pending cache must NOT be promoted before OnStarted() (after endpoint PostStart succeeds).
			if tc.usePath {
				_, statErr := os.Stat(p2.pendingCachePath())
				require.NoError(t, statErr, "pending cache file must remain until OnStarted promotes it")
				primaryBytes, readErr := os.ReadFile(cachePath)
				require.NoError(t, readErr)
				require.Contains(t, string(primaryBytes), "host-v1", "primary cache must remain intact before OnStarted")
			}
			if tc.useCache {
				require.True(t, hasPendingSubscription(cache.LoadSubscription(p2.pendingCacheTag())), "pending cache entry must remain until OnStarted promotes it")
				require.Equal(t, `"v1"`, cache.LoadSubscription("sub").LastEtag)
			}

			// StartStateStarted promotes pending v2 into primary cache and clears pending slot.
			p2.OnStarted()
			if tc.usePath {
				_, statErr := os.Stat(p2.pendingCachePath())
				require.ErrorIs(t, statErr, os.ErrNotExist, "pending cache file must be cleared after promotion")
			}
			if tc.useCache {
				require.False(t, hasPendingSubscription(cache.LoadSubscription(p2.pendingCacheTag())), "pending cache entry must be cleared after promotion")
				require.Equal(t, `"v2"`, p2.lastEtag)
				require.Equal(t, `"v2"`, cache.LoadSubscription("sub").LastEtag)
			}

			// Third cold restart loads promoted v2 from primary cache cleanly.
			ctx3, captured3 := newNetBirdEnv(cache)
			p3Iface, err := NewProviderRemote(ctx3, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p3 := p3Iface.(*ProviderRemote)
			if cache != nil {
				p3.cacheFile = cache
			}
			p3.httpClient = server.Client()
			loaded, err = p3.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-v2", captured3["sub/mesh"].Hostname)
		})
	}
}

func TestProviderRemoteSameStateDirectoryInvalidPendingFallsBackToLastGoodCache(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "nb-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	// Invalid at endpoint construction time: listen_port conflicts with wireguard_dialer.detour,
	// plus an extra outbound before the failing endpoint to verify rollback cleans partial nodes.
	subBadV2 := fmt.Sprintf(`{"outbounds":[{"type":"trojan","tag":"relay","server":"192.0.2.10","server_port":443,"password":"p"}],"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-bad","listen_port":51820,"wireguard_dialer":{"detour":"relay"}}]}`, stateDir)

	var currentBody atomic.Value
	var currentEtag atomic.Value
	var currentInfo atomic.Value
	currentBody.Store(subV1)
	currentEtag.Store(`"v1"`)
	currentInfo.Store("upload=10; download=20; total=100; expire=1000")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", currentEtag.Load().(string))
		w.Header().Set("subscription-userinfo", currentInfo.Load().(string))
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newValidatingNetBirdEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.NetBirdEndpointOptions, adapter.OutboundManager) {
		captured := make(map[string]*option.NetBirdEndpointOptions)
		outReg := outbound.NewRegistry()
		outbound.Register[option.TrojanOutboundOptions](outReg, C.TypeTrojan, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.TrojanOutboundOptions) (adapter.Outbound, error) {
			return &stubOutbound{Adapter: outbound.NewAdapter(C.TypeTrojan, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
			if options.ListenPort != 0 && options.WireGuardDialer != nil && options.WireGuardDialer.Detour.Tag != "" {
				return nil, errors.New("listen_port cannot be used with wireguard_dialer.detour")
			}
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeNetBird, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured, outMgr
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			currentEtag.Store(`"v1"`)
			currentInfo.Store("upload=10; download=20; total=100; expire=1000")

			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			ctx1, captured1, _ := newValidatingNetBirdEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			if cache != nil {
				p1.cacheFile = cache
			}
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Equal(t, "host-v1", captured1["sub/mesh"].Hostname)

			// Stage constructor-invalid pending update with same state_directory.
			currentBody.Store(subBadV2)
			currentEtag.Store(`"v2-bad"`)
			currentInfo.Store("upload=999; download=999; total=999; expire=9999")
			err = p1.fetch(ctx1, false)
			require.ErrorIs(t, err, providerAdapter.ErrRestartRequired)

			// Cold restart (without contacting server): pending update fails constructor validation,
			// cleans up partial nodes & pending cache, and falls back to intact last-good v1 cache.
			ctx2, captured2, outMgr2 := newValidatingNetBirdEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			if cache != nil {
				p2.cacheFile = cache
			}
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-v1", captured2["sub/mesh"].Hostname)
			_, leakedRelay := outMgr2.Outbound("sub/relay")
			require.False(t, leakedRelay, "partial outbound created while applying invalid pending cache must be cleaned up")
			require.Equal(t, int64(10), p2.SubscriptionInfo().Upload, "subscription-userinfo from failed pending cache must not leak")
			if tc.usePath {
				_, statErr := os.Stat(p2.pendingCachePath())
				require.ErrorIs(t, statErr, os.ErrNotExist)
			}
			if tc.useCache {
				require.False(t, hasPendingSubscription(cache.LoadSubscription(p2.pendingCacheTag())))
				require.Equal(t, `"v1"`, p2.lastEtag)
			}
		})
	}
}

func TestProviderRemoteNotModifiedAfterPendingRestartPreservesCacheConsistency(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "nb-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subA := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-A"}]}`, stateDir)
	subB := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-B"}]}`, stateDir)

	var currentBody atomic.Value
	var currentEtag atomic.Value
	var lastIfNoneMatch atomic.Value
	lastIfNoneMatch.Store("")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inm := r.Header.Get("If-None-Match")
		lastIfNoneMatch.Store(inm)
		etag := currentEtag.Load().(string)
		if inm != "" && inm == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", etag)
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newNetBirdEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.NetBirdEndpointOptions) {
		captured := make(map[string]*option.NetBirdEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeNetBird, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subA)
			currentEtag.Store(`"etag-A"`)

			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// Step 1: Boot 1 loads A ("etag-A").
			ctx1, captured1 := newNetBirdEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			if cache != nil {
				p1.cacheFile = cache
			}
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.Equal(t, "host-A", captured1["sub/mesh"].Hostname)

			// Step 2: Server publishes B ("etag-B") -> ErrRestartRequired stages B in pending slot.
			currentBody.Store(subB)
			currentEtag.Store(`"etag-B"`)
			require.ErrorIs(t, p1.fetch(ctx1, false), providerAdapter.ErrRestartRequired)

			// Step 3: Server reverts to A ("etag-A") -> client sends "etag-A", receives 304, clears pending B.
			currentBody.Store(subA)
			currentEtag.Store(`"etag-A"`)
			require.NoError(t, p1.fetch(ctx1, false))
			require.Equal(t, `"etag-A"`, lastIfNoneMatch.Load())
			if tc.useCache {
				require.Equal(t, `"etag-A"`, cache.LoadSubscription("sub").LastEtag)
				require.False(t, hasPendingSubscription(cache.LoadSubscription(p1.pendingCacheTag())))
			}

			// Step 4: Boot 2 restarts -> must load A ("etag-A"), NOT stale B or mismatched "etag-B".
			ctx2, captured2 := newNetBirdEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			if cache != nil {
				p2.cacheFile = cache
			}
			p2.httpClient = server.Client()
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-A", captured2["sub/mesh"].Hostname)
			if tc.useCache {
				require.Equal(t, `"etag-A"`, p2.lastEtag)
			}

			// Step 5: Server publishes B ("etag-B") again -> Boot 2 must NOT get a false 304.
			currentBody.Store(subB)
			currentEtag.Store(`"etag-B"`)
			require.ErrorIs(t, p2.fetch(ctx2, false), providerAdapter.ErrRestartRequired)
			if tc.useCache {
				require.Equal(t, `"etag-A"`, lastIfNoneMatch.Load())
			}

			// Step 6: Boot 3 restarts -> applies B cleanly.
			ctx3, captured3 := newNetBirdEnv(cache)
			p3Iface, err := NewProviderRemote(ctx3, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p3 := p3Iface.(*ProviderRemote)
			if cache != nil {
				p3.cacheFile = cache
			}
			loaded, err = p3.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-B", captured3["sub/mesh"].Hostname)
			p3.OnStarted()
			if tc.useCache {
				require.Equal(t, `"etag-B"`, cache.LoadSubscription("sub").LastEtag)
			}
		})
	}
}

func TestProviderRemoteSameStateDirectoryPostStartFailurePreservesLastGoodCache(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "nb-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	// Simulates a config error detected only at StartStatePostStart (e.g. missing wireguard_dialer.domain_resolver).
	subPostStartFail := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-bad-poststart"}]}`, stateDir)

	var currentBody atomic.Value
	var currentEtag atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", currentEtag.Load().(string))
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newLifecycleEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.NetBirdEndpointOptions, *endpoint.Manager) {
		captured := make(map[string]*option.NetBirdEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			var postStartErr error
			if options.Hostname == "host-bad-poststart" {
				postStartErr = errors.New("domain resolver not found: missing-dns")
			}
			return &stubEndpoint{
				Adapter:      endpoint.NewAdapter(C.TypeNetBird, tag, []string{"tcp", "udp"}, nil),
				postStartErr: postStartErr,
			}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured, epMgr
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			currentEtag.Store(`"v1"`)

			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// Boot 1: load v1 and stage PostStart-failing v2 into pending cache.
			ctx1, captured1, epMgr1 := newLifecycleEnv(cache)
			scope1 := adapter.NewScope(ctx1, log.NewNOPFactory().Logger())
			t.Cleanup(func() { _ = scope1.Close() })
			require.NoError(t, epMgr1.Start(adapter.StartStateInitialize, scope1))
			require.NoError(t, epMgr1.Start(adapter.StartStateStart, scope1))
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			if cache != nil {
				p1.cacheFile = cache
			}
			p1.httpClient = server.Client()
			require.NoError(t, p1.fetch(ctx1, true))
			require.NoError(t, epMgr1.Start(adapter.StartStatePostStart, scope1))
			require.NoError(t, epMgr1.Start(adapter.StartStateStarted, scope1))
			p1.OnStarted()
			require.Equal(t, "host-v1", captured1["sub/mesh"].Hostname)

			currentBody.Store(subPostStartFail)
			currentEtag.Store(`"v2-bad-poststart"`)
			require.ErrorIs(t, p1.fetch(ctx1, false), providerAdapter.ErrRestartRequired)
			require.NoError(t, p1.Close())

			// Boot 2: loadCacheFile loads pending v2 at StartStateStart, then endpoint PostStart fails.
			// Box aborts and closes provider before StartStateStarted -> broken pending v2 is cleared,
			// while last-good primary cache v1 remains completely intact.
			ctx2, captured2, epMgr2 := newLifecycleEnv(cache)
			scope2 := adapter.NewScope(ctx2, log.NewNOPFactory().Logger())
			require.NoError(t, epMgr2.Start(adapter.StartStateInitialize, scope2))
			require.NoError(t, epMgr2.Start(adapter.StartStateStart, scope2))
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			if cache != nil {
				p2.cacheFile = cache
			}
			loaded, err := p2.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.Equal(t, "host-bad-poststart", captured2["sub/mesh"].Hostname)
			p2.OnPostStart()
			err = epMgr2.Start(adapter.StartStatePostStart, scope2)
			require.ErrorContains(t, err, "domain resolver not found")
			require.NoError(t, p2.Close())
			require.NoError(t, scope2.Close())

			if tc.usePath {
				_, statErr := os.Stat(p2.pendingCachePath())
				require.ErrorIs(t, statErr, os.ErrNotExist, "failed pending file must be cleared on abort before StartStateStarted")
			}
			if tc.useCache {
				require.False(t, hasPendingSubscription(cache.LoadSubscription(p2.pendingCacheTag())))
				require.Equal(t, `"v1"`, cache.LoadSubscription("sub").LastEtag)
			}

			// Boot 3 (offline): restores intact primary cache v1 and completes full startup including PostStart + Started.
			ctx3, captured3, epMgr3 := newLifecycleEnv(cache)
			scope3 := adapter.NewScope(ctx3, log.NewNOPFactory().Logger())
			t.Cleanup(func() { _ = scope3.Close() })
			require.NoError(t, epMgr3.Start(adapter.StartStateInitialize, scope3))
			require.NoError(t, epMgr3.Start(adapter.StartStateStart, scope3))
			p3Iface, err := NewProviderRemote(ctx3, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p3 := p3Iface.(*ProviderRemote)
			if cache != nil {
				p3.cacheFile = cache
			}
			loaded, err = p3.loadCacheFile()
			require.NoError(t, err)
			require.True(t, loaded)
			require.NoError(t, epMgr3.Start(adapter.StartStatePostStart, scope3))
			require.NoError(t, epMgr3.Start(adapter.StartStateStarted, scope3))
			p3.OnStarted()
			require.Equal(t, "host-v1", captured3["sub/mesh"].Hostname)
		})
	}
}

func TestProviderRemotePendingForeignFileNotLoadedOrDeleted(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "nb-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	subV2 := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"host-v2"}]}`, stateDir)
	foreignContent := fmt.Sprintf(`{"endpoints":[{"type":"netbird","tag":"mesh","state_directory":%q,"hostname":"foreign-host"}]}`, stateDir)

	var currentBody atomic.Value
	var currentEtag atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag := currentEtag.Load().(string)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", etag)
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newNetBirdEnv := func(cache adapter.CacheFile) (context.Context, map[string]*option.NetBirdEndpointOptions) {
		captured := make(map[string]*option.NetBirdEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.NetBirdEndpointOptions](epReg, C.TypeNetBird, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.NetBirdEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeNetBird, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, tc := range []struct {
		name     string
		useCache bool
	}{
		{name: "path_only", useCache: false},
		{name: "path_and_cache_file", useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			currentEtag.Store(`"v1"`)

			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			cachePath := filepath.Join(t.TempDir(), "sub.json")
			foreignPendingPath := cachePath + ".pending"
			require.NoError(t, os.WriteFile(foreignPendingPath, []byte(foreignContent), 0o600))

			ctx, captured := newNetBirdEnv(cache)
			pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p := pIface.(*ProviderRemote)
			if cache != nil {
				p.cacheFile = cache
			}
			p.httpClient = server.Client()

			// Cold start must ignore foreign <path>.pending and leave it untouched.
			loaded, err := p.loadCacheFile()
			require.NoError(t, err)
			require.False(t, loaded)
			require.Empty(t, captured)
			gotForeign, err := os.ReadFile(foreignPendingPath)
			require.NoError(t, err)
			require.Equal(t, foreignContent, string(gotForeign))

			// Normal 200 OK fetch and 304 Not Modified must leave foreign <path>.pending untouched.
			require.NoError(t, p.fetch(ctx, true))
			require.Equal(t, "host-v1", captured["sub/mesh"].Hostname)
			require.NoError(t, p.fetch(ctx, false))
			gotForeign, err = os.ReadFile(foreignPendingPath)
			require.NoError(t, err)
			require.Equal(t, foreignContent, string(gotForeign))

			// ErrRestartRequired must refuse to overwrite foreign <path>.pending.
			currentBody.Store(subV2)
			currentEtag.Store(`"v2"`)
			err = p.fetch(ctx, false)
			require.ErrorIs(t, err, providerAdapter.ErrRestartRequired)
			require.ErrorContains(t, err, "unrelated pending file")
			gotForeign, err = os.ReadFile(foreignPendingPath)
			require.NoError(t, err)
			require.Equal(t, foreignContent, string(gotForeign))
		})
	}
}

type stubProviderHTTPClientManager struct {
	adapter.HTTPClientManager
	transport adapter.HTTPTransport
}

func (m *stubProviderHTTPClientManager) DefaultTransport() adapter.HTTPTransport {
	return m.transport
}

type stubProviderHTTPTransport struct {
	adapter.HTTPTransport
	roundTripper http.RoundTripper
}

func (t *stubProviderHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.roundTripper.RoundTrip(req)
}

func (t *stubProviderHTTPTransport) CloseIdleConnections() {}

func TestProviderRemoteExpiredPending200DoesNotPrematurelyPromote(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "ts-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	subV2 := fmt.Sprintf(`{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":%q,"hostname":"host-v2"}]}`, stateDir)

	var currentBody atomic.Value
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		// Deliberately return HTTP 200 with no ETag every time.
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newEnv := func(cache *subscriptionCacheStub) (context.Context, map[string]*option.TailscaleEndpointOptions) {
		captured := make(map[string]*option.TailscaleEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.TailscaleEndpointOptions](epReg, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeTailscale, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		ctx = service.ContextWith[adapter.HTTPClientManager](ctx, &stubProviderHTTPClientManager{
			transport: &stubProviderHTTPTransport{roundTripper: server.Client().Transport},
		})
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// 1. Seed formal cache V1 and save pending V2.
			ctx1, _ := newEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:            server.URL,
				Path:           cachePath,
				UpdateInterval: badoption.Duration(20 * time.Millisecond),
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			startCtx1 := adapter.NewHTTPStartContext()
			require.NoError(t, p1.StartContext(ctx1, startCtx1))
			startCtx1.Close()
			p1.OnPostStart()
			p1.OnStarted()
			currentBody.Store(subV2)
			require.ErrorIs(t, p1.fetch(ctx1, false), providerAdapter.ErrRestartRequired)
			require.NoError(t, p1.Close())

			// Backdate pending cache timestamp so it is stale relative to updateInterval (default 24h).
			staleTime := time.Now().Add(-25 * time.Hour)
			if tc.usePath {
				require.NoError(t, os.Chtimes(p1.pendingCachePath(), staleTime, staleTime))
			}
			if tc.useCache {
				cache.savedByTag[p1.pendingCacheTag()].LastUpdated = staleTime
			}

			// 2. Restart: StartContext loads expired pending V2. Before OnStarted,
			// background loopUpdate must NOT fire, and even a manual Update()
			// returning HTTP 200 with identical V2 must NOT overwrite formal V1.
			reqsBefore := requests.Load()
			ctx2, captured2 := newEnv(cache)
			p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p2 := p2Iface.(*ProviderRemote)
			startCtx2 := adapter.NewHTTPStartContext()
			require.NoError(t, p2.StartContext(ctx2, startCtx2))
			startCtx2.Close()
			require.Equal(t, "host-v2", captured2["sub/ts"].Hostname)
			time.Sleep(60 * time.Millisecond)
			require.Equal(t, reqsBefore, requests.Load(), "background refresh must not run before OnStarted")

			// Even an explicit Update() before OnStarted must keep formal V1 intact.
			require.NoError(t, p2.Update())
			require.Equal(t, reqsBefore+1, requests.Load())

			// Abort startup during PostStart: pending V2 is discarded, formal V1 survives.
			p2.OnPostStart()
			require.NoError(t, p2.Close())

			if tc.usePath {
				_, statErr := os.Stat(p2.pendingCachePath())
				require.ErrorIs(t, statErr, os.ErrNotExist)
				rawV1, readErr := os.ReadFile(cachePath)
				require.NoError(t, readErr)
				require.Contains(t, string(rawV1), "host-v1")
			}
			if tc.useCache {
				require.False(t, hasPendingSubscription(cache.LoadSubscription(p2.pendingCacheTag())))
				if !tc.usePath {
					require.Contains(t, string(cache.LoadSubscription("sub").Content), "host-v1")
				}
			}
		})
	}
}

func TestProviderRemoteStaleCacheDoesNotBlockOnStarted(t *testing.T) {
	t.Parallel()
	const subBody = `{"outbounds":[{"type":"trojan","tag":"alpha","server":"127.0.0.1","server_port":443,"password":"p"}]}`
	releaseSlow := make(chan struct{})
	slowStarted := make(chan struct{}, 1)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) >= 2 {
			select {
			case slowStarted <- struct{}{}:
			default:
			}
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, subBody)
	}))
	defer func() {
		close(releaseSlow)
		server.Close()
	}()

	cache := &subscriptionCacheStub{}
	cachePath := filepath.Join(t.TempDir(), "sub.json")

	// Seed formal cache.
	ctx1, _, _ := newTestRemoteProviderEnv(t, cache)
	ctx1 = service.ContextWithPtr(ctx1, urltest.NewHistoryStorage())
	ctx1 = service.ContextWith[adapter.HTTPClientManager](ctx1, &stubProviderHTTPClientManager{
		transport: &stubProviderHTTPTransport{roundTripper: server.Client().Transport},
	})
	p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:            server.URL,
		Path:           cachePath,
		UpdateInterval: badoption.Duration(20 * time.Millisecond),
	})
	require.NoError(t, err)
	p1 := p1Iface.(*ProviderRemote)
	startCtx1 := adapter.NewHTTPStartContext()
	require.NoError(t, p1.StartContext(ctx1, startCtx1))
	startCtx1.Close()
	require.NoError(t, p1.Close())

	// Backdate formal cache so it is expired relative to default 24h updateInterval.
	staleTime := time.Now().Add(-25 * time.Hour)
	require.NoError(t, os.Chtimes(cachePath, staleTime, staleTime))
	cache.savedByTag["sub"].LastUpdated = staleTime

	// Second start with stale cache: OnStarted must return promptly without
	// waiting on the slow subscription server, and background refresh starts after.
	ctx2, _, _ := newTestRemoteProviderEnv(t, cache)
	ctx2 = service.ContextWithPtr(ctx2, urltest.NewHistoryStorage())
	ctx2 = service.ContextWith[adapter.HTTPClientManager](ctx2, &stubProviderHTTPClientManager{
		transport: &stubProviderHTTPTransport{roundTripper: server.Client().Transport},
	})
	p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:  server.URL,
		Path: cachePath,
	})
	require.NoError(t, err)
	p2 := p2Iface.(*ProviderRemote)
	t.Cleanup(func() { _ = p2.Close() })
	startCtx2 := adapter.NewHTTPStartContext()
	require.NoError(t, p2.StartContext(ctx2, startCtx2))
	startCtx2.Close()

	time.Sleep(50 * time.Millisecond)
	select {
	case <-slowStarted:
		t.Fatal("stale cache refresh started before OnStarted")
	default:
	}

	startedAt := time.Now()
	p2.OnStarted()
	require.Less(t, time.Since(startedAt), 100*time.Millisecond)

	select {
	case <-slowStarted:
	case <-time.After(time.Second):
		t.Fatal("background refresh did not start after OnStarted")
	}
}

func TestProviderRemotePreStartClosePreservesPending(t *testing.T) {
	t.Parallel()
	stateDir := filepath.Join(t.TempDir(), "ts-state")
	require.NoError(t, os.MkdirAll(stateDir, 0o700))

	subV1 := fmt.Sprintf(`{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":%q,"hostname":"host-v1"}]}`, stateDir)
	subV2 := fmt.Sprintf(`{"endpoints":[{"type":"tailscale","tag":"ts","state_directory":%q,"hostname":"host-v2"}]}`, stateDir)

	var currentBody atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, currentBody.Load().(string))
	}))
	defer server.Close()

	newEnv := func(cache *subscriptionCacheStub) (context.Context, map[string]*option.TailscaleEndpointOptions) {
		captured := make(map[string]*option.TailscaleEndpointOptions)
		outReg := outbound.NewRegistry()
		epReg := endpoint.NewRegistry()
		endpoint.Register[option.TailscaleEndpointOptions](epReg, C.TypeTailscale, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
			optsCopy := options
			captured[tag] = &optsCopy
			return &stubEndpoint{Adapter: endpoint.NewAdapter(C.TypeTailscale, tag, []string{"tcp", "udp"}, nil)}, nil
		})
		epMgr := endpoint.NewManager(epReg)
		outMgr := outbound.NewManager(outReg, epMgr, option.OutboundReference{})
		ctx := t.Context()
		ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
		ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
		ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
		ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
		ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
		ctx = service.ContextWith[adapter.EndpointManager](ctx, epMgr)
		ctx = service.ContextWith[adapter.HTTPClientManager](ctx, &stubProviderHTTPClientManager{
			transport: &stubProviderHTTPTransport{roundTripper: server.Client().Transport},
		})
		if cache != nil {
			ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
		}
		return ctx, captured
	}

	for _, tc := range []struct {
		name     string
		usePath  bool
		useCache bool
	}{
		{name: "cache_file_only", useCache: true},
		{name: "path_only", usePath: true},
		{name: "path_and_cache_file", usePath: true, useCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			currentBody.Store(subV1)
			var cache *subscriptionCacheStub
			if tc.useCache {
				cache = &subscriptionCacheStub{}
			}
			var cachePath string
			if tc.usePath {
				cachePath = filepath.Join(t.TempDir(), "sub.json")
			}

			// 1. Seed formal V1 and save pending V2.
			ctx1, _ := newEnv(cache)
			p1Iface, err := NewProviderRemote(ctx1, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			p1 := p1Iface.(*ProviderRemote)
			startCtx1 := adapter.NewHTTPStartContext()
			require.NoError(t, p1.StartContext(ctx1, startCtx1))
			startCtx1.Close()
			p1.OnPostStart()
			p1.OnStarted()
			currentBody.Store(subV2)
			require.ErrorIs(t, p1.fetch(ctx1, false), providerAdapter.ErrRestartRequired)
			require.NoError(t, p1.Close())

			// 2. Simulate tools command (PreStart only -> normal Close, never enters PostStart).
			ctxTools, capturedTools := newEnv(cache)
			pToolsIface, err := NewProviderRemote(ctxTools, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			pTools := pToolsIface.(*ProviderRemote)
			startCtxTools := adapter.NewHTTPStartContext()
			require.NoError(t, pTools.StartContext(ctxTools, startCtxTools))
			startCtxTools.Close()
			require.Equal(t, "host-v2", capturedTools["sub/ts"].Hostname)
			require.NoError(t, pTools.Close())

			// Pending must still exist after PreStart-only close!
			if tc.usePath {
				_, statErr := os.Stat(pTools.pendingCachePath())
				require.NoError(t, statErr, "PreStart-only close must preserve pending file")
			}
			if tc.useCache {
				require.True(t, hasPendingSubscription(cache.LoadSubscription(pTools.pendingCacheTag())), "PreStart-only close must preserve pending cache_file slot")
			}

			// 3. Real daemon startup loads and promotes pending V2.
			ctxDaemon, capturedDaemon := newEnv(cache)
			pDaemonIface, err := NewProviderRemote(ctxDaemon, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
				URL:  server.URL,
				Path: cachePath,
			})
			require.NoError(t, err)
			pDaemon := pDaemonIface.(*ProviderRemote)
			startCtxDaemon := adapter.NewHTTPStartContext()
			require.NoError(t, pDaemon.StartContext(ctxDaemon, startCtxDaemon))
			startCtxDaemon.Close()
			require.Equal(t, "host-v2", capturedDaemon["sub/ts"].Hostname)
			pDaemon.OnPostStart()
			pDaemon.OnStarted()
			require.NoError(t, pDaemon.Close())

			if tc.usePath {
				_, statErr := os.Stat(pDaemon.pendingCachePath())
				require.ErrorIs(t, statErr, os.ErrNotExist)
				rawPromoted, readErr := os.ReadFile(cachePath)
				require.NoError(t, readErr)
				require.Contains(t, string(rawPromoted), "host-v2")
			}
			if tc.useCache {
				require.False(t, hasPendingSubscription(cache.LoadSubscription(pDaemon.pendingCacheTag())))
				if !tc.usePath {
					require.Contains(t, string(cache.LoadSubscription("sub").Content), "host-v2")
				}
			}
		})
	}
}
