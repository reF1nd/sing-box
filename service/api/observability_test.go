package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestObservabilityAuthenticationAndRouting(t *testing.T) {
	target := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		require.Equal(t, "/status", request.URL.Path)
		writer.WriteHeader(http.StatusNoContent)
	})
	handler := &webBridge{
		observability: authenticateObservability("secret", http.StripPrefix("/observability/v1", target)),
	}

	request := httptest.NewRequest(http.MethodGet, "/observability/v1/status", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusUnauthorized, response.Code)
	var errorResponse struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &errorResponse))
	require.Equal(t, "unauthorized", errorResponse.Error.Code)

	request = httptest.NewRequest(http.MethodGet, "/observability/v1/status", nil)
	request.Header.Set("Authorization", "Bearer secret")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestObservabilityCoexistsWithWebSocketOriginPolicy(t *testing.T) {
	target := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		require.Equal(t, "/status", request.URL.Path)
		writer.WriteHeader(http.StatusNoContent)
	})
	grpcServer := grpc.NewServer()
	t.Cleanup(grpcServer.Stop)

	handler := newHTTPHandler(
		log.NewNOPFactory().Logger(),
		grpcServer,
		option.APIServiceOptions{
			Secret:                   "secret",
			AccessControlAllowOrigin: badoption.Listable[string]{"https://dashboard.example.com"},
		},
		nil,
		authenticateObservability("secret", http.StripPrefix("/observability/v1", target)),
	)

	// Observability prefix still enforces Bearer auth under full CORS+webBridge chain.
	obsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/observability/v1/status", nil)
	obsReq.Header.Set("Origin", "https://evil.example")
	obsRec := httptest.NewRecorder()
	handler.ServeHTTP(obsRec, obsReq)
	require.Equal(t, http.StatusUnauthorized, obsRec.Code)

	obsReq = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/observability/v1/status", nil)
	obsReq.Header.Set("Authorization", "Bearer secret")
	obsRec = httptest.NewRecorder()
	handler.ServeHTTP(obsRec, obsReq)
	require.Equal(t, http.StatusNoContent, obsRec.Code)

	// Disallowed cross-origin gRPC-WebSocket upgrade must be rejected with 403 by websocket.Accept.
	wsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/daemon.StartedService/GetStatus", nil)
	wsReq.Host = "127.0.0.1:8080"
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	wsReq.Header.Set("Sec-WebSocket-Version", "13")
	wsReq.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	wsReq.Header.Set("Sec-WebSocket-Protocol", webSocketSubprotocol)
	wsReq.Header.Set("Origin", "https://evil.example")
	wsRec := httptest.NewRecorder()
	handler.ServeHTTP(wsRec, wsReq)
	require.Equal(t, http.StatusForbidden, wsRec.Code)
}
