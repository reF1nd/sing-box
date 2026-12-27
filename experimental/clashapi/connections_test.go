package clashapi

import (
	"bufio"
	"bytes"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

type panicOnHijackWriter struct {
	header   http.Header
	code     int
	body     bytes.Buffer
	hijacked bool
}

func (w *panicOnHijackWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *panicOnHijackWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *panicOnHijackWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.body.Write(p)
}

func (w *panicOnHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return nil, nil, http.ErrNotSupported
}

func TestConnectionsIntervalValidation(t *testing.T) {
	maxValidMillis := math.MaxInt64 / int64(time.Millisecond)
	invalidCases := []struct {
		name  string
		query string
	}{
		{name: "zero", query: "interval=0"},
		{name: "negative", query: "interval=-1"},
		{name: "non_numeric", query: "interval=abc"},
		{name: "float", query: "interval=1.5"},
		{name: "int64_overflow", query: "interval=999999999999999999999999"},
		{name: "duration_overflow", query: "interval=" + strconv.FormatInt(maxValidMillis+1, 10)},
	}

	handler := getConnections(trafficcontrol.NewManager())
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			rec := &panicOnHijackWriter{}
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/connections?"+tc.query, nil)
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			require.NotPanics(t, func() {
				handler(rec, req)
			})
			require.False(t, rec.hijacked, "invalid interval must be rejected before Hijack")
			require.Equal(t, http.StatusBadRequest, rec.code)
			require.Contains(t, rec.body.String(), ErrBadRequest.Message)
		})
	}

	t.Run("non_websocket_ignores_interval", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/connections?interval=0", nil)
		handler(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		require.Contains(t, rec.Body.String(), `"connections"`)
	})

	t.Run("auth_precedes_interval_validation", func(t *testing.T) {
		ctx := t.Context()
		logFactory := log.NewNOPFactory()
		ctx = service.ContextWithPtr(ctx, trafficcontrol.NewManager())
		ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
		ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))
		rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
			ExternalController: "127.0.0.1:9090",
			Secret:             "s3cr3t",
		})
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/connections?interval=0", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		rawServer.(*Server).httpServer.Handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	validQueries := []string{
		"",
		"?interval=",
		"?interval=1",
		"?interval=1000",
		"?interval=" + strconv.FormatInt(maxValidMillis, 10),
	}
	server, _, _, _ := newStartedTestClashServer(t, t.Context(), "127.0.0.1:0")
	for _, query := range validQueries {
		t.Run("valid_"+query, func(t *testing.T) {
			client := dialTestWS(t, ws.Dialer{}, "ws://"+server.listenerAddr.String()+"/connections"+query)

			_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
			msg, err := wsutil.ReadServerText(client)
			require.NoError(t, err)
			require.Contains(t, string(msg), `"connections"`)
		})
	}
}
