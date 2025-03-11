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
	saved *adapter.SavedBinary
}

func (c *subscriptionCacheStub) LoadSubscription(string) *adapter.SavedBinary {
	return c.saved
}

func (c *subscriptionCacheStub) SaveSubscription(_ string, value *adapter.SavedBinary) error {
	cp := *value
	cp.Content = append([]byte(nil), value.Content...)
	cp.URLHash = append([]byte(nil), value.URLHash...)
	c.saved = &cp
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

type stubEndpoint struct {
	endpoint.Adapter
}

func (s *stubEndpoint) Start(adapter.StartStage, *adapter.Scope) error {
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
