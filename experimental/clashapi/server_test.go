package clashapi

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestExternalUICacheMatchesURL(t *testing.T) {
	currentURLHash := sha256.Sum256([]byte("https://example.com/current.zip"))
	otherURLHash := sha256.Sum256([]byte("https://example.com/other.zip"))

	require.True(t, externalUICacheMatchesURL(&adapter.SavedBinary{}, currentURLHash))
	require.True(t, externalUICacheMatchesURL(&adapter.SavedBinary{URLHash: currentURLHash[:]}, currentURLHash))
	require.False(t, externalUICacheMatchesURL(&adapter.SavedBinary{URLHash: otherURLHash[:]}, currentURLHash))
}

func TestWebSocketOriginAndExternalUI(t *testing.T) {
	ctx := t.Context()
	logFactory := log.NewNOPFactory()
	ctx = service.ContextWithPtr(ctx, trafficcontrol.NewManager())
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))

	rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
		ExternalController:       "127.0.0.1:9090",
		ExternalUI:               t.TempDir(),
		Secret:                   "s3cr3t",
		AccessControlAllowOrigin: badoption.Listable[string]{"https://panel.example.com"},
	})
	require.NoError(t, err)
	handler := rawServer.(*Server).httpServer.Handler

	// Disallowed cross-origin WebSocket upgrade must be rejected with 403 before authentication.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/traffic", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Explicit CORS-allowed cross-origin WebSocket upgrade passes webSocketOrigin and reaches secret check (401).
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/traffic", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "https://panel.example.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	// Same-host Origin WebSocket upgrade also passes webSocketOrigin even when not listed in CORS.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/traffic", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Origin", "http://127.0.0.1:9090")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	// External UI route remains reachable on ordinary HTTP requests.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/", nil)
	req.Header.Set("Authorization", "Bearer s3cr3t")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusTemporaryRedirect, rec.Code)
	require.Equal(t, "/ui/", rec.Header().Get("Location"))
}
