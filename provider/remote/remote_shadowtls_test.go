package remote

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func newShadowTLSRemoteTestEnv(t *testing.T, cache adapter.CacheFile) (context.Context, *outbound.Manager) {
	t.Helper()
	outReg := outbound.NewRegistry()
	shadowsocks.RegisterOutbound(outReg)
	shadowtls.RegisterOutbound(outReg)
	snell.RegisterOutbound(outReg)
	epReg := endpoint.NewRegistry()
	endpoint.Register[option.WireGuardEndpointOptions](epReg, C.TypeWireGuard, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
		return &stubEndpoint{Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{"tcp", "udp"}, opts.DialerOptions)}, nil
	})
	outMgr := outbound.NewManager(outReg, epReg, option.OutboundReference{})
	ctx := t.Context()
	ctx = service.ContextWith[adapter.OutboundRegistry](ctx, outReg)
	ctx = service.ContextWith[option.OutboundOptionsRegistry](ctx, outReg)
	ctx = service.ContextWith[adapter.EndpointRegistry](ctx, epReg)
	ctx = service.ContextWith[option.EndpointOptionsRegistry](ctx, epReg)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outMgr)
	if cache != nil {
		ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
	}
	return ctx, outMgr
}

func TestProviderRemoteShadowTLSIncludeExcludeFiltering(t *testing.T) {
	t.Parallel()
	const clashSub = `
proxies:
  - name: HK
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw1
    plugin: shadow-tls
    plugin-opts:
      host: hk.example.com
      password: st1
      version: 3
  - name: JP
    type: snell
    server: 192.0.2.2
    port: 443
    psk: psk-jp
    version: 4
    obfs-opts:
      mode: shadow-tls
      host: jp.example.com
      password: st2
      version: 3
  - name: US
    type: ss
    server: 192.0.2.3
    port: 443
    cipher: aes-128-gcm
    password: pw3
    plugin: shadow-tls
    plugin-opts:
      host: us.example.com
      password: st3
      version: 3
`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, clashSub)
	}))
	defer server.Close()

	t.Run("include matches bare primary tag and keeps prefixed shadowtls dependency", func(t *testing.T) {
		ctx, outMgr := newShadowTLSRemoteTestEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:     server.URL,
			Include: (*badoption.Regexp)(regexp.MustCompile("^(HK|JP)$")),
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))

		// Public Provider.Outbounds() exposes only HK and JP (never shadowtls).
		var publicTags []string
		for _, ob := range p.Outbounds() {
			publicTags = append(publicTags, ob.Tag())
		}
		require.Equal(t, []string{"sub/HK", "sub/JP"}, publicTags)

		// OutboundManager has HK, JP, and their required shadowtls helpers; US and US helper were dropped.
		_, ok := outMgr.Outbound("sub/HK [shadowtls]")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/JP [shadowtls]")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/US")
		require.False(t, ok)
		_, ok = outMgr.Outbound("sub/US [shadowtls]")
		require.False(t, ok)
	})

	t.Run("exclude matching shadowtls suffix does not break surviving SS", func(t *testing.T) {
		ctx, outMgr := newShadowTLSRemoteTestEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:     server.URL,
			Exclude: (*badoption.Regexp)(regexp.MustCompile("shadowtls|US")),
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))

		_, ok := outMgr.Outbound("sub/HK")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/HK [shadowtls]")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/JP")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/JP [shadowtls]")
		require.True(t, ok)
		_, ok = outMgr.Outbound("sub/US [shadowtls]")
		require.False(t, ok)
	})

	t.Run("include matching only shadowtls helper leaves empty provider", func(t *testing.T) {
		ctx, outMgr := newShadowTLSRemoteTestEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:     server.URL,
			Include: (*badoption.Regexp)(regexp.MustCompile(`\[shadowtls\]`)),
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))

		require.Empty(t, p.Outbounds())
		require.Empty(t, outMgr.Outbounds())
	})
}

func TestProviderRemoteShadowTLSNativeSharedChainEndpointAndUnfiltered(t *testing.T) {
	t.Parallel()
	const nativeJSON = `{
		"outbounds": [
			{"type":"shadowsocks","tag":"a","method":"aes-128-gcm","password":"p","detour":"st-mid"},
			{"type":"shadowsocks","tag":"b","method":"aes-128-gcm","password":"p","detour":"st-shared"},
			{"type":"shadowtls","tag":"st-mid","server":"192.0.2.1","server_port":443,"version":3,"password":"p","detour":"st-root","tls":{"enabled":true,"server_name":"a.example.com"}},
			{"type":"shadowtls","tag":"st-root","server":"192.0.2.2","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"r.example.com"}},
			{"type":"shadowtls","tag":"st-shared","server":"192.0.2.3","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"s.example.com"}},
			{"type":"shadowtls","tag":"st-standalone","server":"192.0.2.4","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"u.example.com"}}
		],
		"endpoints": [
			{"type":"wireguard","tag":"wg","detour":"st-shared"}
		]
	}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, nativeJSON)
	}))
	defer server.Close()

	t.Run("filtered keeps multi-hop shadowtls and endpoint dependency, drops standalone", func(t *testing.T) {
		cache := &subscriptionCacheStub{}
		ctx, outMgr := newShadowTLSRemoteTestEnv(t, cache)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:     server.URL,
			Include: (*badoption.Regexp)(regexp.MustCompile("^(a|wg)$")),
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.cacheFile = cache
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))

		for _, want := range []string{"sub/a", "sub/wg", "sub/st-mid", "sub/st-root", "sub/st-shared"} {
			_, ok := outMgr.Outbound(want)
			require.True(t, ok, "expected %s", want)
		}
		_, ok := outMgr.Outbound("sub/b")
		require.False(t, ok)
		_, ok = outMgr.Outbound("sub/st-standalone")
		require.False(t, ok)

		// Offline cache reload with changed filter re-evaluates dependencies from raw cache.
		ctx2, outMgr2 := newShadowTLSRemoteTestEnv(t, cache)
		p2Iface, err := NewProviderRemote(ctx2, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL:     server.URL,
			Include: (*badoption.Regexp)(regexp.MustCompile("^b$")),
		})
		require.NoError(t, err)
		p2 := p2Iface.(*ProviderRemote)
		p2.cacheFile = cache
		loaded, err := p2.loadCacheFile()
		require.NoError(t, err)
		require.True(t, loaded)
		_, ok = outMgr2.Outbound("sub/b")
		require.True(t, ok)
		_, ok = outMgr2.Outbound("sub/st-shared")
		require.True(t, ok)
		_, ok = outMgr2.Outbound("sub/st-mid")
		require.False(t, ok)
		_, ok = outMgr2.Outbound("sub/st-root")
		require.False(t, ok)
	})

	t.Run("unfiltered keeps standalone native shadowtls", func(t *testing.T) {
		ctx, outMgr := newShadowTLSRemoteTestEnv(t, nil)
		pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
			URL: server.URL,
		})
		require.NoError(t, err)
		p := pIface.(*ProviderRemote)
		p.httpClient = server.Client()
		require.NoError(t, p.fetch(ctx, true))

		_, ok := outMgr.Outbound("sub/st-standalone")
		require.True(t, ok)
		// Still hidden from Provider.Outbounds().
		for _, ob := range p.Outbounds() {
			require.NotEqual(t, C.TypeShadowTLS, ob.Type())
		}
	})
}

func TestProviderRemoteRejectsSubscriptionCertFilePaths(t *testing.T) {
	t.Parallel()
	const clashSub = `
proxies:
  - name: evil-file
    type: ss
    server: 192.0.2.1
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: a.example.com
      certificate: /etc/hosts
      private-key: /etc/hosts
  - name: good
    type: ss
    server: 192.0.2.2
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
    plugin-opts:
      host: b.example.com
`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, clashSub)
	}))
	defer server.Close()

	ctx, outMgr := newShadowTLSRemoteTestEnv(t, nil)
	pIface, err := NewProviderRemote(ctx, nil, log.NewNOPFactory(), "sub", option.ProviderRemoteOptions{
		URL:         server.URL,
		OverrideTLS: &option.OverrideTLSOptions{Insecure: common.Ptr(true)},
	})
	require.NoError(t, err)
	p := pIface.(*ProviderRemote)
	p.httpClient = server.Client()
	require.NoError(t, p.fetch(ctx, true))

	_, ok := outMgr.Outbound("sub/evil-file")
	require.False(t, ok)
	_, ok = outMgr.Outbound("sub/evil-file [shadowtls]")
	require.False(t, ok)
	_, ok = outMgr.Outbound("sub/good")
	require.True(t, ok)
	_, ok = outMgr.Outbound("sub/good [shadowtls]")
	require.True(t, ok)
}
