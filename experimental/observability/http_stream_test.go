package observability

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func newStartedSSETestManager(t *testing.T) (*Manager, *trafficcontrol.Manager, func()) {
	t.Helper()
	traffic := trafficcontrol.NewManager()
	scope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	require.NoError(t, traffic.Start(adapter.StartStateInitialize, scope))
	service, err := New(t.Context(), log.NewNOPFactory().NewLogger("test"), traffic, option.ObservabilityOptions{})
	require.NoError(t, err)
	require.NoError(t, service.Start(adapter.StartStateInitialize, scope))
	closeScope := func() {
		_ = scope.Close()
	}
	return service.(*Manager), traffic, closeScope
}

func emitSSETestEvent(t *testing.T, traffic *trafficcontrol.Manager) func() {
	t.Helper()
	c1, c2 := net.Pipe()
	tracked := traffic.RoutedConnection(t.Context(), c1, adapter.InboundContext{
		Network:       "tcp",
		Source:        M.ParseSocksaddr("192.0.2.1:1000"),
		Destination:   M.ParseSocksaddr("198.51.100.2:443"),
		OutboundChain: []adapter.Outbound{stubObsOutbound{}},
	}, nil, stubObsOutbound{})
	return func() {
		_ = tracked.Close()
		_ = c2.Close()
	}
}

type nonFlushingResponseWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *nonFlushingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *nonFlushingResponseWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *nonFlushingResponseWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.body.Write(p)
}

type controllableSSEResponseWriter struct {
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
	unblock      chan struct{}
	onFlush      func(call int)
}

func (w *controllableSSEResponseWriter) Header() http.Header {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *controllableSSEResponseWriter) WriteHeader(code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		w.code = code
	}
}

func (w *controllableSSEResponseWriter) SetWriteDeadline(deadline time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deadlines = append(w.deadlines, deadline)
	if w.deadlineErr != nil {
		return w.deadlineErr
	}
	w.deadline = deadline
	return nil
}

func (w *controllableSSEResponseWriter) waitDeadline() error {
	w.mu.Lock()
	deadline := w.deadline
	unblock := w.unblock
	w.mu.Unlock()
	if deadline.IsZero() {
		if unblock != nil {
			<-unblock
			return errors.New("test cleanup")
		}
		select {}
	}
	wait := time.Until(deadline)
	if wait <= 0 {
		return os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return os.ErrDeadlineExceeded
	case <-unblock:
		return errors.New("test cleanup")
	}
}

func (w *controllableSSEResponseWriter) Write(p []byte) (int, error) {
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

func (w *controllableSSEResponseWriter) FlushError() error {
	w.mu.Lock()
	w.flushCalls++
	call := w.flushCalls
	block := w.blockFlushAt == call
	fail := w.flushErrAt == call
	deadline := w.deadline
	onFlush := w.onFlush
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
	if onFlush != nil {
		onFlush(call)
	}
	return nil
}

func (w *controllableSSEResponseWriter) snapshotDeadlines() []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]time.Time, len(w.deadlines))
	copy(out, w.deadlines)
	return out
}

func TestObservabilitySSEUnsupportedFlusher(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, _, closeScope := newStartedSSETestManager(t)
		defer closeScope()

		writer := &nonFlushingResponseWriter{}
		reqCtx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			request := httptest.NewRequest(http.MethodGet, "/observability/v1/events", nil).WithContext(reqCtx)
			manager.Handler().ServeHTTP(writer, request)
		}()

		synctest.Wait()
		select {
		case <-done:
		default:
			cancel()
			<-done
			t.Fatalf("expected immediate 500 for non-flushing writer, got status=%d", writer.code)
		}
		cancel()

		require.Equal(t, http.StatusInternalServerError, writer.code)
		require.Contains(t, writer.body.String(), "streaming_not_supported")
		require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
	})
}

func TestObservabilitySSEWriteAndFlushErrors(t *testing.T) {
	t.Run("initial retry write error", func(t *testing.T) {
		manager := newTestManager(t, false)
		writer := &controllableSSEResponseWriter{writeErrAt: 1}
		request := httptest.NewRequest(http.MethodGet, "/observability/v1/events", nil)
		manager.Handler().ServeHTTP(writer, request)

		require.Equal(t, 1, writer.writeCalls)
		require.Equal(t, 0, writer.flushCalls)
		require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		require.Equal(t, uint64(0), manager.apiMetrics.sseEvents.Load())
	})

	t.Run("initial retry flush error", func(t *testing.T) {
		manager := newTestManager(t, false)
		writer := &controllableSSEResponseWriter{flushErrAt: 1}
		request := httptest.NewRequest(http.MethodGet, "/observability/v1/events", nil)
		manager.Handler().ServeHTTP(writer, request)

		require.Equal(t, 1, writer.writeCalls)
		require.Equal(t, 1, writer.flushCalls)
		require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		require.Equal(t, uint64(0), manager.apiMetrics.sseEvents.Load())
	})

	t.Run("set write deadline error", func(t *testing.T) {
		manager := newTestManager(t, false)
		writer := &controllableSSEResponseWriter{deadlineErr: errors.New("deadline error")}
		request := httptest.NewRequest(http.MethodGet, "/observability/v1/events", nil)
		manager.Handler().ServeHTTP(writer, request)

		require.Equal(t, 0, writer.writeCalls)
		require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
	})

	t.Run("event flush error exits and does not count event", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			manager, traffic, closeScope := newStartedSSETestManager(t)
			defer closeScope()

			subscribed := make(chan struct{})
			writer := &controllableSSEResponseWriter{
				flushErrAt: 2,
				onFlush: func(call int) {
					if call == 1 {
						close(subscribed)
					}
				},
			}
			reqCtx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			defer func() {
				cancel()
				<-done
			}()
			go func() {
				defer close(done)
				request := httptest.NewRequest(http.MethodGet, "/observability/v1/events?heartbeat=30s", nil).WithContext(reqCtx)
				manager.Handler().ServeHTTP(writer, request)
			}()

			<-subscribed
			synctest.Wait()
			require.Equal(t, int64(1), manager.apiMetrics.sseSubscribers.Load())

			closeConn := emitSSETestEvent(t, traffic)
			defer closeConn()
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("handler did not exit immediately on event flush error")
			}

			require.Equal(t, 2, writer.writeCalls)
			require.Equal(t, 2, writer.flushCalls)
			require.Contains(t, writer.body.String(), "event: open")
			require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
			require.Equal(t, uint64(0), manager.apiMetrics.sseEvents.Load())
		})
	})

	t.Run("heartbeat flush error exits cleanly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			manager, _, closeScope := newStartedSSETestManager(t)
			defer closeScope()
			writer := &controllableSSEResponseWriter{flushErrAt: 2}
			reqCtx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			defer func() {
				cancel()
				<-done
			}()
			go func() {
				defer close(done)
				request := httptest.NewRequest(http.MethodGet, "/observability/v1/events?heartbeat=1s", nil).WithContext(reqCtx)
				manager.Handler().ServeHTTP(writer, request)
			}()

			synctest.Wait()
			time.Sleep(time.Second)
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("handler did not exit immediately on heartbeat flush error")
			}

			require.Equal(t, 2, writer.writeCalls)
			require.Equal(t, 2, writer.flushCalls)
			require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		})
	})
}

func TestObservabilitySSEWriteDeadlineAndReset(t *testing.T) {
	t.Run("blocking write times out at TCPTimeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			manager, _, closeScope := newStartedSSETestManager(t)
			defer closeScope()
			unblock := make(chan struct{})
			releaseWriter := sync.OnceFunc(func() { close(unblock) })
			writer := &controllableSSEResponseWriter{
				blockWriteAt: 2,
				unblock:      unblock,
			}
			done := make(chan struct{})
			defer func() {
				releaseWriter()
				<-done
			}()
			go func() {
				defer close(done)
				request := httptest.NewRequest(http.MethodGet, "/observability/v1/events?heartbeat=1s", nil)
				manager.Handler().ServeHTTP(writer, request)
			}()

			synctest.Wait()
			time.Sleep(time.Second)
			synctest.Wait()
			blockStart := time.Now()
			time.Sleep(C.TCPTimeout - time.Millisecond)
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("handler returned before write deadline elapsed")
			default:
			}

			time.Sleep(time.Millisecond)
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("handler did not return immediately at TCPTimeout write deadline")
			}
			require.Equal(t, C.TCPTimeout, time.Since(blockStart))

			deadlines := writer.snapshotDeadlines()
			require.Len(t, deadlines, 3)
			require.False(t, deadlines[0].IsZero())
			require.True(t, deadlines[1].IsZero(), "initial retry must reset write deadline")
			require.False(t, deadlines[2].IsZero(), "heartbeat write must set write deadline")
			require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		})
	})

	t.Run("blocking flush times out at TCPTimeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			manager, _, closeScope := newStartedSSETestManager(t)
			defer closeScope()
			unblock := make(chan struct{})
			releaseWriter := sync.OnceFunc(func() { close(unblock) })
			writer := &controllableSSEResponseWriter{
				blockFlushAt: 2,
				unblock:      unblock,
			}
			done := make(chan struct{})
			defer func() {
				releaseWriter()
				<-done
			}()
			go func() {
				defer close(done)
				request := httptest.NewRequest(http.MethodGet, "/observability/v1/events?heartbeat=1s", nil)
				manager.Handler().ServeHTTP(writer, request)
			}()

			synctest.Wait()
			time.Sleep(time.Second)
			synctest.Wait()
			blockStart := time.Now()
			time.Sleep(C.TCPTimeout - time.Millisecond)
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("handler returned before flush deadline elapsed")
			default:
			}

			time.Sleep(time.Millisecond)
			synctest.Wait()
			select {
			case <-done:
			default:
				t.Fatal("handler did not return immediately at TCPTimeout flush deadline")
			}
			require.Equal(t, C.TCPTimeout, time.Since(blockStart))
			require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		})
	})

	t.Run("deadline reset allows idle gap longer than TCPTimeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			manager, traffic, closeScope := newStartedSSETestManager(t)
			defer closeScope()

			flushed := make(chan int, 4)
			writer := &controllableSSEResponseWriter{
				onFlush: func(call int) {
					flushed <- call
				},
			}
			reqCtx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				request := httptest.NewRequest(http.MethodGet, "/observability/v1/events?heartbeat=1m", nil).WithContext(reqCtx)
				manager.Handler().ServeHTTP(writer, request)
			}()

			require.Equal(t, 1, <-flushed)
			synctest.Wait()

			time.Sleep(C.TCPTimeout * 2)
			synctest.Wait()

			closeConn := emitSSETestEvent(t, traffic)
			defer closeConn()
			require.Equal(t, 2, <-flushed)
			synctest.Wait()
			require.Equal(t, uint64(1), manager.apiMetrics.sseEvents.Load())

			cancel()
			<-done
			deadlines := writer.snapshotDeadlines()
			require.Len(t, deadlines, 4)
			require.True(t, deadlines[1].IsZero())
			require.True(t, deadlines[3].IsZero())
			require.Equal(t, int64(0), manager.apiMetrics.sseSubscribers.Load())
		})
	})
}

func TestObservabilitySSEHTTP1AndHTTP2(t *testing.T) {
	for _, enableHTTP2 := range []bool{false, true} {
		name := "http1"
		if enableHTTP2 {
			name = "http2"
		}
		t.Run(name, func(t *testing.T) {
			manager, traffic, closeScope := newStartedSSETestManager(t)
			t.Cleanup(closeScope)

			server := httptest.NewUnstartedServer(manager.Handler())
			if enableHTTP2 {
				server.EnableHTTP2 = true
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)

			reqCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, server.URL+"/observability/v1/events?heartbeat=30s", nil)
			require.NoError(t, err)
			response, err := server.Client().Do(request)
			require.NoError(t, err)
			defer response.Body.Close()

			require.Equal(t, http.StatusOK, response.StatusCode)
			if enableHTTP2 {
				require.Equal(t, 2, response.ProtoMajor)
			}
			reader := bufio.NewReader(response.Body)
			line, err := reader.ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "retry: 3000\n", line)

			require.Eventually(t, func() bool {
				return manager.apiMetrics.sseSubscribers.Load() == 1
			}, 3*time.Second, 5*time.Millisecond)

			stopEmit := make(chan struct{})
			var emitWG sync.WaitGroup
			emitWG.Go(func() {
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for {
					closeConn := emitSSETestEvent(t, traffic)
					closeConn()
					select {
					case <-stopEmit:
						return
					case <-ticker.C:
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

			var sawEvent bool
			for range 20 {
				line, err = reader.ReadString('\n')
				require.NoError(t, err)
				if strings.HasPrefix(line, "event: open") {
					sawEvent = true
					break
				}
			}
			close(stopEmit)
			emitWG.Wait()
			require.True(t, sawEvent)

			cancel()
			_ = response.Body.Close()
			require.Eventually(t, func() bool {
				return manager.apiMetrics.sseSubscribers.Load() == 0
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
}
