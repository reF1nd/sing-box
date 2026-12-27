package clashapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

type observedConn struct {
	net.Conn
	writeStarted     chan struct{}
	writeStartedOnce sync.Once
	inWrite          atomic.Int32
	writeCalls       atomic.Int64
	closeCount       atomic.Int32
	deadlineMu       sync.Mutex
	writeDeadlines   []time.Time
}

func (c *observedConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadlines = append(c.writeDeadlines, t)
	c.deadlineMu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *observedConn) snapshotWriteDeadlines() []time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	out := make([]time.Time, len(c.writeDeadlines))
	copy(out, c.writeDeadlines)
	return out
}

type testWSClient struct {
	net.Conn
	reader io.Reader
}

func (c *testWSClient) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func dialTestWS(t *testing.T, dialer ws.Dialer, rawURL string) *testWSClient {
	t.Helper()
	conn, br, _, err := dialer.Dial(t.Context(), rawURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	var reader io.Reader = conn
	if br != nil {
		reader = br
	}
	return &testWSClient{
		Conn:   conn,
		reader: reader,
	}
}

func (c *observedConn) Write(p []byte) (int, error) {
	c.writeCalls.Add(1)
	c.inWrite.Add(1)
	if c.writeStarted != nil {
		c.writeStartedOnce.Do(func() {
			close(c.writeStarted)
		})
	}
	defer c.inWrite.Add(-1)
	return c.Conn.Write(p)
}

func (c *observedConn) Close() error {
	c.closeCount.Add(1)
	return c.Conn.Close()
}

type hijackingResponseWriter struct {
	header http.Header
	code   int
	conn   net.Conn
	rw     *bufio.ReadWriter
}

func (w *hijackingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *hijackingResponseWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *hijackingResponseWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return len(p), nil
}

func (w *hijackingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, w.rw, nil
}

type trackingLogFactory struct {
	log.ObservableFactory
	subscribed   chan struct{}
	unsubscribed chan struct{}
	activeSubs   atomic.Int32
}

func newTrackingLogFactory(t *testing.T, ctx context.Context) *trackingLogFactory {
	t.Helper()
	base := log.NewDefaultFactory(ctx, log.Formatter{}, io.Discard, "", nil, true)
	require.NoError(t, base.Start())
	return &trackingLogFactory{
		ObservableFactory: base,
		subscribed:        make(chan struct{}, 16),
		unsubscribed:      make(chan struct{}, 16),
	}
}

func (f *trackingLogFactory) Subscribe() (observable.Subscription[log.Entry], <-chan struct{}, error) {
	sub, done, err := f.ObservableFactory.Subscribe()
	if err == nil {
		f.activeSubs.Add(1)
		select {
		case f.subscribed <- struct{}{}:
		default:
		}
	}
	return sub, done, err
}

func (f *trackingLogFactory) UnSubscribe(sub observable.Subscription[log.Entry]) {
	f.ObservableFactory.UnSubscribe(sub)
	f.activeSubs.Add(-1)
	select {
	case f.unsubscribed <- struct{}{}:
	default:
	}
}

func newStartedTestClashServer(t *testing.T, parentCtx context.Context, addr string) (*Server, *adapter.Scope, *trafficcontrol.Manager, *trackingLogFactory) {
	t.Helper()
	logFactory := newTrackingLogFactory(t, parentCtx)
	trafficManager := trafficcontrol.NewManager()
	ctx := service.ContextWithPtr(parentCtx, trafficManager)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))

	rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
		ExternalController: addr,
	})
	require.NoError(t, err)
	server := rawServer.(*Server)
	scope := adapter.NewScope(ctx, logFactory.Logger())
	require.NoError(t, server.Start(adapter.StartStateStarted, scope))
	t.Cleanup(func() {
		_ = scope.Close()
		_ = logFactory.Close()
	})
	return server, scope, trafficManager, logFactory
}

type stubStreamOutbound struct {
	adapter.Outbound
}

func (stubStreamOutbound) Type() string { return "direct" }
func (stubStreamOutbound) Tag() string  { return "direct" }

type observingTCPListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*observedConn
}

func (l *observingTCPListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := raw.(*net.TCPConn); ok {
		_ = tcpConn.SetWriteBuffer(4096)
		_ = tcpConn.SetReadBuffer(4096)
	}
	obs := &observedConn{Conn: raw}
	l.mu.Lock()
	l.conns = append(l.conns, obs)
	l.mu.Unlock()
	return obs, nil
}

func (l *observingTCPListener) snapshotConns() []*observedConn {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*observedConn, len(l.conns))
	copy(out, l.conns)
	return out
}

func TestWSStreamWriteInterruptedByContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()

		obs := &observedConn{
			Conn:         serverRaw,
			writeStarted: make(chan struct{}),
		}
		ctx, cancel := context.WithCancel(t.Context())
		stream, err := newWSStream(ctx, obs, bufio.NewReadWriter(bufio.NewReader(obs), bufio.NewWriter(obs)))
		require.NoError(t, err)

		writeErr := make(chan error, 1)
		go func() {
			writeErr <- stream.WriteText([]byte(`{"status":"blocked"}`))
		}()

		<-obs.writeStarted
		synctest.Wait()
		select {
		case err = <-writeErr:
			t.Fatalf("WriteText returned prematurely: %v", err)
		default:
		}

		canceledAt := time.Now()
		cancel()
		err = <-writeErr
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Less(t, time.Since(canceledAt), time.Second, "cancel must interrupt blocked write immediately rather than waiting for TCPTimeout")
		stream.Close()
		require.Equal(t, int32(1), obs.closeCount.Load())
	})
}

func TestWSStreamWriteDeadlineAndReset(t *testing.T) {
	t.Run("stalled write times out at TCPTimeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			serverRaw, clientRaw := net.Pipe()
			defer clientRaw.Close()

			obs := &observedConn{
				Conn:         serverRaw,
				writeStarted: make(chan struct{}),
			}
			stream, err := newWSStream(t.Context(), obs, bufio.NewReadWriter(bufio.NewReader(obs), bufio.NewWriter(obs)))
			require.NoError(t, err)
			defer stream.Close()

			writeErr := make(chan error, 1)
			go func() {
				writeErr <- stream.WriteText([]byte(`{"status":"stalled"}`))
			}()

			<-obs.writeStarted
			synctest.Wait()
			blockStart := time.Now()

			time.Sleep(C.TCPTimeout - time.Millisecond)
			synctest.Wait()
			select {
			case err = <-writeErr:
				t.Fatalf("WriteText returned before TCPTimeout: %v", err)
			default:
			}

			time.Sleep(time.Millisecond)
			synctest.Wait()
			select {
			case err = <-writeErr:
			default:
				t.Fatal("WriteText did not time out immediately at TCPTimeout")
			}
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			require.Equal(t, C.TCPTimeout, time.Since(blockStart))
		})
	})

	t.Run("successful write clears deadline across long idle gap", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			serverRaw, clientRaw := net.Pipe()
			defer clientRaw.Close()

			obs := &observedConn{Conn: serverRaw}
			stream, err := newWSStream(t.Context(), obs, bufio.NewReadWriter(bufio.NewReader(obs), bufio.NewWriter(obs)))
			require.NoError(t, err)
			defer stream.Close()

			received := make(chan string, 2)
			readErr := make(chan error, 1)
			go func() {
				for range 2 {
					msg, err := wsutil.ReadServerText(clientRaw)
					if err != nil {
						readErr <- err
						return
					}
					received <- string(msg)
				}
				readErr <- nil
			}()

			require.NoError(t, stream.WriteText([]byte("first")))
			require.Equal(t, "first", <-received)

			time.Sleep(C.TCPTimeout * 2)
			synctest.Wait()

			require.NoError(t, stream.WriteText([]byte("second")))
			require.Equal(t, "second", <-received)
			require.NoError(t, <-readErr)

			deadlines := obs.snapshotWriteDeadlines()
			require.Len(t, deadlines, 4)
			require.False(t, deadlines[0].IsZero())
			require.True(t, deadlines[1].IsZero(), "first write must clear write deadline")
			require.False(t, deadlines[2].IsZero())
			require.True(t, deadlines[3].IsZero(), "second write must clear write deadline")
		})
	})
}

func TestUpgradeWebSocketFailureClosesConn(t *testing.T) {
	serverRaw, clientRaw := net.Pipe()
	defer clientRaw.Close()

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.Copy(io.Discard, clientRaw)
	}()

	obs := &observedConn{Conn: serverRaw}
	writer := &hijackingResponseWriter{
		conn: obs,
		rw:   bufio.NewReadWriter(bufio.NewReader(obs), bufio.NewWriter(obs)),
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/logs", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	// Missing Sec-WebSocket-Key / Sec-WebSocket-Version causes ws.HTTPUpgrader.Upgrade to fail after Hijack.

	stream, err := upgradeWebSocket(writer, req)
	require.Error(t, err)
	require.Nil(t, stream)
	require.Equal(t, int32(1), obs.closeCount.Load())
	<-drained
}

func TestClashServerStartLifecycleGuards(t *testing.T) {
	t.Run("canceled scope does not start listener", func(t *testing.T) {
		ctx := t.Context()
		logFactory := newTrackingLogFactory(t, ctx)
		t.Cleanup(func() { _ = logFactory.Close() })
		ctx = service.ContextWithPtr(ctx, trafficcontrol.NewManager())
		ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
		ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))

		rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
			ExternalController: "127.0.0.1:0",
		})
		require.NoError(t, err)
		server := rawServer.(*Server)
		scope := adapter.NewScope(ctx, logFactory.Logger())
		require.NoError(t, scope.Close())

		err = server.Start(adapter.StartStateStarted, scope)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, server.listenerAddr)
	})

	t.Run("duplicate StartStateStarted returns error", func(t *testing.T) {
		server, scope, _, _ := newStartedTestClashServer(t, t.Context(), "127.0.0.1:0")
		err := server.Start(adapter.StartStateStarted, scope)
		require.Error(t, err)
	})
}

func TestClashStreamingEndpointsScopeClose(t *testing.T) {
	// Parent context is never canceled; only scope.Close() shuts down the server.
	parentCtx := context.Background()
	server, scope, _, logFactory := newStartedTestClashServer(t, parentCtx, "127.0.0.1:0")
	require.NotNil(t, server.listenerAddr)
	baseWSURL := "ws://" + server.listenerAddr.String()

	dialWS := func(path string) *testWSClient {
		return dialTestWS(t, ws.Dialer{}, baseWSURL+path)
	}

	connWS := dialWS("/connections?interval=20")
	logsWS := dialWS("/logs?level=info")
	trafficWS := dialWS("/traffic")
	memoryWS := dialWS("/memory")

	// Verify /connections delivers initial snapshot.
	_ = connWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err := wsutil.ReadServerText(connWS)
	require.NoError(t, err)
	require.Contains(t, string(msg), `"connections"`)

	// Verify /logs receives emitted entry.
	<-logFactory.subscribed
	logFactory.Logger().Info("hello-ws-log")
	_ = logsWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err = wsutil.ReadServerText(logsWS)
	require.NoError(t, err)
	require.Contains(t, string(msg), "hello-ws-log")

	// Verify /memory first message reports zero inuse (preserving Clash.Meta chart behavior).
	_ = memoryWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err = wsutil.ReadServerText(memoryWS)
	require.NoError(t, err)
	var mem Memory
	require.NoError(t, json.Unmarshal(msg, &mem))
	require.Equal(t, uint64(0), mem.Inuse)

	// Verify /traffic delivers a frame.
	_ = trafficWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	msg, err = wsutil.ReadServerText(trafficWS)
	require.NoError(t, err)
	require.Contains(t, string(msg), `"up"`)

	// Close only scope (parentCtx remains uncanceled).
	require.NoError(t, scope.Close())

	for name, client := range map[string]*testWSClient{
		"connections": connWS,
		"logs":        logsWS,
		"traffic":     trafficWS,
		"memory":      memoryWS,
	} {
		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			_, err = wsutil.ReadServerText(client)
			if err != nil {
				break
			}
		}
		require.Error(t, err, "endpoint %s should close on scope.Close()", name)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "endpoint %s timed out instead of closing", name)
	}

	require.Eventually(t, func() bool {
		return logFactory.activeSubs.Load() == 0
	}, 3*time.Second, 10*time.Millisecond)
}

func TestClashWebSocketTCPBackpressureInterruptedByScopeClose(t *testing.T) {
	parentCtx := context.Background()
	logFactory := newTrackingLogFactory(t, parentCtx)
	t.Cleanup(func() { _ = logFactory.Close() })
	trafficManager := trafficcontrol.NewManager()
	ctx := service.ContextWithPtr(parentCtx, trafficManager)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))

	rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
		ExternalController: "127.0.0.1:0",
	})
	require.NoError(t, err)
	server := rawServer.(*Server)
	scope := adapter.NewScope(ctx, logFactory.Logger())
	t.Cleanup(func() { _ = scope.Close() })

	// Add a tracked connection with a large host payload so periodic /connections snapshots fill TCP buffers rapidly.
	p1, p2 := net.Pipe()
	tracked := trafficManager.RoutedConnection(parentCtx, p1, adapter.InboundContext{
		Network:       "tcp",
		Source:        M.ParseSocksaddr("192.0.2.1:12345"),
		Destination:   M.ParseSocksaddr("198.51.100.2:443"),
		Domain:        strings.Repeat("a", 8192) + ".example",
		OutboundChain: []adapter.Outbound{stubStreamOutbound{}},
	}, nil, stubStreamOutbound{})
	t.Cleanup(func() {
		_ = tracked.Close()
		_ = p2.Close()
	})

	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listener := &observingTCPListener{Listener: rawListener}

	serveCtx := scope.Context()
	server.httpServer.BaseContext = func(net.Listener) context.Context {
		return serveCtx
	}
	scope.Add(server.httpServer.Close)
	var serveWG sync.WaitGroup
	serveWG.Go(func() {
		_ = server.httpServer.Serve(listener)
	})
	t.Cleanup(func() {
		_ = scope.Close()
		serveWG.Wait()
	})

	dialSmallBufWS := func(path string) *testWSClient {
		dialer := ws.Dialer{
			NetDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, addr)
				if tcpConn, ok := conn.(*net.TCPConn); ok {
					_ = tcpConn.SetReadBuffer(4096)
					_ = tcpConn.SetWriteBuffer(4096)
				}
				return conn, err
			},
		}
		return dialTestWS(t, dialer, "ws://"+listener.Addr().String()+path)
	}

	// 1) /connections: read initial snapshot, then stop reading so periodic tick fills TCP send buffer.
	connWS := dialSmallBufWS("/connections?interval=5")
	_ = connWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	firstSnap, err := wsutil.ReadServerText(connWS)
	require.NoError(t, err)
	require.Contains(t, string(firstSnap), `"connections"`)

	// 2) /logs: read first log, then stop reading while emitting large log lines until Write blocks.
	logsWS := dialSmallBufWS("/logs?level=info")
	<-logFactory.subscribed
	logFactory.Logger().Info("initial-log")
	_ = logsWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	firstLog, err := wsutil.ReadServerText(logsWS)
	require.NoError(t, err)
	require.Contains(t, string(firstLog), "initial-log")

	var serverConnObs, serverLogsObs *observedConn
	require.Eventually(t, func() bool {
		conns := listener.snapshotConns()
		if len(conns) >= 2 {
			serverConnObs = conns[0]
			serverLogsObs = conns[1]
			return true
		}
		return false
	}, 3*time.Second, 5*time.Millisecond)

	stopEmit := make(chan struct{})
	var emitWG sync.WaitGroup
	largePayload := strings.Repeat("x", 16384)
	emitWG.Go(func() {
		for {
			select {
			case <-stopEmit:
				return
			default:
				logFactory.Logger().Info(largePayload)
				time.Sleep(time.Millisecond)
			}
		}
	})
	t.Cleanup(func() {
		select {
		case <-stopEmit:
		default:
			close(stopEmit)
		}
		emitWG.Wait()
	})

	// Wait until BOTH server-side connections are genuinely blocked inside Write (no further write calls completing).
	require.Eventually(t, func() bool {
		if serverConnObs.inWrite.Load() == 0 || serverLogsObs.inWrite.Load() == 0 {
			return false
		}
		c1 := serverConnObs.writeCalls.Load()
		l1 := serverLogsObs.writeCalls.Load()
		time.Sleep(50 * time.Millisecond)
		return serverConnObs.inWrite.Load() > 0 && serverLogsObs.inWrite.Load() > 0 &&
			serverConnObs.writeCalls.Load() == c1 && serverLogsObs.writeCalls.Load() == l1
	}, 5*time.Second, 20*time.Millisecond, "both /connections and /logs should block in TCP Write")

	close(stopEmit)
	emitWG.Wait()

	// Close scope while BOTH clients remain open and stalled.
	closedAt := time.Now()
	require.NoError(t, scope.Close())

	require.Eventually(t, func() bool {
		return serverConnObs.inWrite.Load() == 0 &&
			serverLogsObs.inWrite.Load() == 0 &&
			serverConnObs.closeCount.Load() >= 1 &&
			serverLogsObs.closeCount.Load() >= 1 &&
			logFactory.activeSubs.Load() == 0
	}, 3*time.Second, 10*time.Millisecond)
	require.Less(t, time.Since(closedAt), C.TCPTimeout/2, "scope.Close must interrupt blocked writes immediately, not wait for TCPTimeout")
}

type controllableHTTPStreamWriter struct {
	mu           sync.Mutex
	header       http.Header
	code         int
	body         bytes.Buffer
	deadlines    []time.Time
	deadline     time.Time
	writeErrAt   int
	flushErrAt   int
	deadlineErr  error
	writeCalls   int
	flushCalls   int
	blockWriteAt int
	blockFlushAt int
}

func (w *controllableHTTPStreamWriter) Header() http.Header {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *controllableHTTPStreamWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		w.code = code
	}
}

func (w *controllableHTTPStreamWriter) SetWriteDeadline(deadline time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, deadline)
	if w.deadlineErr != nil {
		return w.deadlineErr
	}
	w.deadline = deadline
	return nil
}

func (w *controllableHTTPStreamWriter) waitDeadline() error {
	w.mu.Lock()
	deadline := w.deadline
	w.mu.Unlock()
	if deadline.IsZero() {
		select {}
	}
	wait := time.Until(deadline)
	if wait > 0 {
		time.Sleep(wait)
	}
	return os.ErrDeadlineExceeded
}

func (w *controllableHTTPStreamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	if w.code == 0 {
		w.code = http.StatusOK
	}
	w.writeCalls++
	call := w.writeCalls
	block := w.blockWriteAt == call
	fail := w.writeErrAt == call
	deadline := w.deadline
	w.mu.Unlock()

	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if block {
		return 0, w.waitDeadline()
	}
	if fail {
		return 0, errors.New("write failed")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}

func (w *controllableHTTPStreamWriter) FlushError() error {
	w.mu.Lock()
	w.flushCalls++
	call := w.flushCalls
	block := w.blockFlushAt == call
	fail := w.flushErrAt == call
	deadline := w.deadline
	w.mu.Unlock()

	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	if block {
		return w.waitDeadline()
	}
	if fail {
		return errors.New("flush failed")
	}
	return nil
}

func TestHTTPStreamingEndpointsAndWriter(t *testing.T) {
	t.Run("silent HTTP /logs client disconnect unsubscribes", func(t *testing.T) {
		server, _, _, logFactory := newStartedTestClashServer(t, t.Context(), "127.0.0.1:0")
		conn, err := net.Dial("tcp", server.listenerAddr.String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		_, err = io.WriteString(conn, "GET /logs?level=info HTTP/1.1\r\nHost: "+server.listenerAddr.String()+"\r\n\r\n")
		require.NoError(t, err)

		select {
		case <-logFactory.subscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for /logs subscription")
		}

		// Close client without any logs ever being emitted.
		require.NoError(t, conn.Close())

		select {
		case <-logFactory.unsubscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("silent HTTP /logs handler did not unsubscribe after client disconnect")
		}
		require.Equal(t, int32(0), logFactory.activeSubs.Load())
	})

	t.Run("httpStreamWriter flush error, deadline error, and timeouts", func(t *testing.T) {
		w := &controllableHTTPStreamWriter{flushErrAt: 1}
		sw := newHTTPStreamWriter(w)
		require.Error(t, sw.Write([]byte("line\n")))
		require.Equal(t, 1, w.writeCalls)
		require.Equal(t, 1, w.flushCalls)

		w2 := &controllableHTTPStreamWriter{deadlineErr: errors.New("deadline failed")}
		sw2 := newHTTPStreamWriter(w2)
		require.Error(t, sw2.Write([]byte("line\n")))
		require.Equal(t, 0, w2.writeCalls)

		synctest.Test(t, func(t *testing.T) {
			wb := &controllableHTTPStreamWriter{blockWriteAt: 1}
			swb := newHTTPStreamWriter(wb)
			errCh := make(chan error, 1)
			go func() {
				errCh <- swb.Write([]byte("line\n"))
			}()
			synctest.Wait()
			start := time.Now()
			time.Sleep(C.TCPTimeout - time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				t.Fatalf("httpStreamWriter.Write returned before TCPTimeout: %v", err)
			default:
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			default:
				t.Fatal("httpStreamWriter.Write did not time out immediately at TCPTimeout")
			}
			require.Equal(t, C.TCPTimeout, time.Since(start))
		})

		synctest.Test(t, func(t *testing.T) {
			fb := &controllableHTTPStreamWriter{blockFlushAt: 1}
			sfb := newHTTPStreamWriter(fb)
			errCh := make(chan error, 1)
			go func() {
				errCh <- sfb.Write([]byte("line\n"))
			}()
			synctest.Wait()
			start := time.Now()
			time.Sleep(C.TCPTimeout - time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				t.Fatalf("httpStreamWriter flush returned before TCPTimeout: %v", err)
			default:
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			default:
				t.Fatal("httpStreamWriter flush did not time out immediately at TCPTimeout")
			}
			require.Equal(t, C.TCPTimeout, time.Since(start))
		})

		synctest.Test(t, func(t *testing.T) {
			wr := &controllableHTTPStreamWriter{}
			swr := newHTTPStreamWriter(wr)
			require.NoError(t, swr.Write([]byte("one\n")))
			time.Sleep(C.TCPTimeout * 2)
			require.NoError(t, swr.Write([]byte("two\n")))
			require.Len(t, wr.deadlines, 4)
			require.True(t, wr.deadlines[1].IsZero())
			require.True(t, wr.deadlines[3].IsZero())
		})
	})
}

type closeHoldingConn struct {
	net.Conn
	allowClose   chan struct{}
	writes       atomic.Int64
	rejectWrites atomic.Bool
}

func (c *closeHoldingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	if c.rejectWrites.Load() {
		return 0, errors.New("unexpected write after close")
	}
	return c.Conn.Write(p)
}

func (c *closeHoldingConn) Close() error {
	<-c.allowClose
	return c.Conn.Close()
}

func TestWSStreamIdleClientClosureDetection(t *testing.T) {
	t.Run("idle /logs exits on client Close frame while TCP remains open", func(t *testing.T) {
		server, _, _, logFactory := newStartedTestClashServer(t, t.Context(), "127.0.0.1:0")
		client := dialTestWS(t, ws.Dialer{}, "ws://"+server.listenerAddr.String()+"/logs?level=info")

		select {
		case <-logFactory.subscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for /logs subscription")
		}

		// Send a masked client Close frame without emitting any logs and without closing TCP first.
		closeFrame := ws.MaskFrame(ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusNormalClosure, "bye")))
		require.NoError(t, ws.WriteFrame(client, closeFrame))

		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		reply, err := ws.ReadFrame(client)
		require.NoError(t, err)
		require.Equal(t, ws.OpClose, reply.Header.OpCode)
		code, _ := ws.ParseCloseFrameData(reply.Payload)
		require.Equal(t, ws.StatusNormalClosure, code)

		select {
		case <-logFactory.unsubscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("idle /logs handler did not unsubscribe after client Close frame")
		}
		require.Equal(t, int32(0), logFactory.activeSubs.Load())
	})

	t.Run("idle /logs exits on client TCP EOF", func(t *testing.T) {
		server, _, _, logFactory := newStartedTestClashServer(t, t.Context(), "127.0.0.1:0")
		client := dialTestWS(t, ws.Dialer{}, "ws://"+server.listenerAddr.String()+"/logs?level=info")

		select {
		case <-logFactory.subscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for /logs subscription")
		}

		require.NoError(t, client.Close())

		select {
		case <-logFactory.unsubscribed:
		case <-time.After(3 * time.Second):
			t.Fatal("idle /logs handler did not unsubscribe after TCP EOF")
		}
		require.Equal(t, int32(0), logFactory.activeSubs.Load())
	})
}

func TestWSStreamControlFramesAndDiscard(t *testing.T) {
	t.Run("ping, unsolicited pong, fragmented intermediate ping, and large frame discard", func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()
		_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))

		stream, err := newWSStream(t.Context(), serverRaw, bufio.NewReadWriter(bufio.NewReader(serverRaw), bufio.NewWriter(serverRaw)))
		require.NoError(t, err)
		defer stream.Close()

		// 1) Normal Ping -> Pong with matching payload.
		require.NoError(t, wsutil.WriteClientMessage(clientRaw, ws.OpPing, []byte("ping-1")))
		frame, err := ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpPong, frame.Header.OpCode)
		require.Equal(t, []byte("ping-1"), frame.Payload)

		// 2) Unsolicited Pong -> silently discarded.
		require.NoError(t, wsutil.WriteClientMessage(clientRaw, ws.OpPong, []byte("unsolicited")))

		// 3) Fragmented text frame with an intermediate Ping control frame.
		frag1 := ws.MaskFrame(ws.Frame{
			Header: ws.Header{
				Fin:    false,
				OpCode: ws.OpText,
				Length: 5,
			},
			Payload: []byte("part1"),
		})
		require.NoError(t, ws.WriteFrame(clientRaw, frag1))
		require.NoError(t, wsutil.WriteClientMessage(clientRaw, ws.OpPing, []byte("mid-ping")))

		frame, err = ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpPong, frame.Header.OpCode)
		require.Equal(t, []byte("mid-ping"), frame.Payload)

		frag2 := ws.MaskFrame(ws.Frame{
			Header: ws.Header{
				Fin:    true,
				OpCode: ws.OpContinuation,
				Length: 5,
			},
			Payload: []byte("part2"),
		})
		require.NoError(t, ws.WriteFrame(clientRaw, frag2))

		// 4) Large client data frame streamed to io.Discard without disrupting the session.
		largeData := bytes.Repeat([]byte("z"), 256*1024)
		require.NoError(t, wsutil.WriteClientBinary(clientRaw, largeData))

		// Verify connection is still alive after discarding fragmented and large frames.
		require.NoError(t, wsutil.WriteClientMessage(clientRaw, ws.OpPing, []byte("after-large")))
		frame, err = ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpPong, frame.Header.OpCode)
		require.Equal(t, []byte("after-large"), frame.Payload)
	})

	t.Run("buffered pipelined close frame in rw.Reader is processed", func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()
		_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))

		var pipelined bytes.Buffer
		closeFrame := ws.MaskFrame(ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusGoingAway, "pipelined")))
		require.NoError(t, ws.WriteFrame(&pipelined, closeFrame))

		bufferedReader := bufio.NewReader(io.MultiReader(bytes.NewReader(pipelined.Bytes()), serverRaw))
		_, err := bufferedReader.Peek(1)
		require.NoError(t, err)

		stream, err := newWSStream(t.Context(), serverRaw, bufio.NewReadWriter(bufferedReader, bufio.NewWriter(serverRaw)))
		require.NoError(t, err)
		defer stream.Close()

		frame, err := ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpClose, frame.Header.OpCode)
		code, _ := ws.ParseCloseFrameData(frame.Payload)
		require.Equal(t, ws.StatusGoingAway, code)

		select {
		case <-stream.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("stream context was not canceled after pipelined Close frame")
		}
	})

	t.Run("invalid 1-byte close frame replies protocol error and cancels", func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()
		_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))

		stream, err := newWSStream(t.Context(), serverRaw, bufio.NewReadWriter(bufio.NewReader(serverRaw), bufio.NewWriter(serverRaw)))
		require.NoError(t, err)
		defer stream.Close()

		badClose := ws.MaskFrame(ws.Frame{
			Header: ws.Header{
				Fin:    true,
				OpCode: ws.OpClose,
				Length: 1,
			},
			Payload: []byte{0x03},
		})
		require.NoError(t, ws.WriteFrame(clientRaw, badClose))

		frame, err := ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpClose, frame.Header.OpCode)
		code, _ := ws.ParseCloseFrameData(frame.Payload)
		require.Equal(t, ws.StatusProtocolError, code)

		select {
		case <-stream.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("stream context was not canceled after invalid Close frame")
		}
	})

	t.Run("no text frame can be written after server sends Close reply", func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()
		_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))

		allowClose := make(chan struct{})
		releaseClose := sync.OnceFunc(func() { close(allowClose) })
		t.Cleanup(releaseClose)
		held := &closeHoldingConn{
			Conn:       serverRaw,
			allowClose: allowClose,
		}

		stream, err := newWSStream(t.Context(), held, bufio.NewReadWriter(bufio.NewReader(held), bufio.NewWriter(held)))
		require.NoError(t, err)
		defer func() {
			releaseClose()
			stream.Close()
		}()

		closeFrame := ws.MaskFrame(ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusNormalClosure, "")))
		require.NoError(t, ws.WriteFrame(clientRaw, closeFrame))

		// Reading the Close reply proves writeFrame(OpClose) completed and released writeLock,
		// while closeHoldingConn holds the underlying net.Conn open until releaseClose().
		reply, err := ws.ReadFrame(clientRaw)
		require.NoError(t, err)
		require.Equal(t, ws.OpClose, reply.Header.OpCode)
		writesAfterClose := held.writes.Load()
		held.rejectWrites.Store(true)

		// Any queued or subsequent WriteText must fail immediately without touching the wire.
		err = stream.WriteText([]byte("must-not-follow-close"))
		require.ErrorIs(t, err, net.ErrClosed)
		require.Equal(t, writesAfterClose, held.writes.Load(), "no bytes may be written after Close reply")

		releaseClose()
		select {
		case <-stream.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("stream context was not canceled after releasing close")
		}
	})

	t.Run("silent client stays connected without idle read timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			serverRaw, clientRaw := net.Pipe()
			defer clientRaw.Close()

			stream, err := newWSStream(t.Context(), serverRaw, bufio.NewReadWriter(bufio.NewReader(serverRaw), bufio.NewWriter(serverRaw)))
			require.NoError(t, err)
			defer stream.Close()

			time.Sleep(10 * time.Minute)
			synctest.Wait()
			require.NoError(t, stream.Context().Err())

			type readResult struct {
				msg string
				err error
			}
			got := make(chan readResult, 1)
			go func() {
				msg, readErr := wsutil.ReadServerText(clientRaw)
				got <- readResult{msg: string(msg), err: readErr}
			}()
			require.NoError(t, stream.WriteText([]byte("still-alive")))
			res := <-got
			require.NoError(t, res.err)
			require.Equal(t, "still-alive", res.msg)
		})
	})

	t.Run("concurrent text writes and ping responses do not interleave", func(t *testing.T) {
		serverRaw, clientRaw := net.Pipe()
		defer clientRaw.Close()
		_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))

		stream, err := newWSStream(t.Context(), serverRaw, bufio.NewReadWriter(bufio.NewReader(serverRaw), bufio.NewWriter(serverRaw)))
		require.NoError(t, err)
		defer stream.Close()

		const (
			textCount = 30
			pingCount = 30
		)
		textPayload := bytes.Repeat([]byte("T"), 4096)

		textErrCh := make(chan error, 1)
		pingErrCh := make(chan error, 1)
		var writers sync.WaitGroup
		writers.Go(func() {
			for range textCount {
				if writeErr := stream.WriteText(textPayload); writeErr != nil {
					textErrCh <- writeErr
					return
				}
			}
			textErrCh <- nil
		})
		writers.Go(func() {
			for range pingCount {
				if writeErr := wsutil.WriteClientMessage(clientRaw, ws.OpPing, []byte("concurrent-ping")); writeErr != nil {
					pingErrCh <- writeErr
					return
				}
			}
			pingErrCh <- nil
		})

		var sawText, sawPong int
		for sawText < textCount || sawPong < pingCount {
			frame, readErr := ws.ReadFrame(clientRaw)
			if readErr != nil {
				_ = clientRaw.Close()
				stream.Close()
				writers.Wait()
				t.Fatalf("read frame failed (text=%d pong=%d): %v (textErr=%v pingErr=%v)", sawText, sawPong, readErr, <-textErrCh, <-pingErrCh)
			}
			switch frame.Header.OpCode {
			case ws.OpText:
				require.Equal(t, textPayload, frame.Payload)
				sawText++
			case ws.OpPong:
				require.Equal(t, []byte("concurrent-ping"), frame.Payload)
				sawPong++
			default:
				_ = clientRaw.Close()
				stream.Close()
				writers.Wait()
				t.Fatalf("unexpected opcode: %v", frame.Header.OpCode)
			}
		}
		writers.Wait()
		require.NoError(t, <-textErrCh)
		require.NoError(t, <-pingErrCh)
	})
}
