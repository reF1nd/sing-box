package http

import (
	std_bufio "bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/http2client"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

type testHTTPHandler struct {
	tcpFn func(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc)
	udpFn func(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc)
}

func (h *testHTTPHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.tcpFn != nil {
		h.tcpFn(ctx, conn, source, destination, onClose)
	}
}

func (h *testHTTPHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if h.udpFn != nil {
		h.udpFn(ctx, conn, source, destination, onClose)
	}
}

type funcTunnelHandler func(ctx context.Context, request TunnelRequest)

func (f funcTunnelHandler) NewTunnelRequest(ctx context.Context, request TunnelRequest) {
	f(ctx, request)
}

type countedCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countedCloseConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func (c *countedCloseConn) Upstream() any {
	return c.Conn
}

func (c *countedCloseConn) ReaderReplaceable() bool {
	return true
}

func (c *countedCloseConn) WriterReplaceable() bool {
	return true
}

type notifyReadConn struct {
	net.Conn
	onRead func()
	once   sync.Once
}

func (c *notifyReadConn) Read(p []byte) (int, error) {
	c.once.Do(func() {
		if c.onRead != nil {
			c.onRead()
		}
	})
	return c.Conn.Read(p)
}

type notifyCloseConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *notifyCloseConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

type blockingCloseConn struct {
	net.Conn
	closeEntered chan struct{}
	closeRelease chan struct{}
	closes       atomic.Int32
}

func (c *blockingCloseConn) Close() error {
	if c.closes.Add(1) == 1 {
		close(c.closeEntered)
		<-c.closeRelease
	}
	return c.Conn.Close()
}

type trackingStatedConn struct {
	net.Conn
	state      tls.ConnectionState
	stateCalls atomic.Int32
	closes     atomic.Int32
}

func (c *trackingStatedConn) ConnectionState() tls.ConnectionState {
	c.stateCalls.Add(1)
	return c.state
}

func (c *trackingStatedConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

type flushingResponseRecorder struct {
	header http.Header
	code   int
}

func (r *flushingResponseRecorder) Header() http.Header         { return r.header }
func (r *flushingResponseRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (r *flushingResponseRecorder) WriteHeader(statusCode int)  { r.code = statusCode }
func (r *flushingResponseRecorder) Flush()                      {}

func recvWithTimeout[T any](t *testing.T, ch <-chan T, label string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		var zero T
		return zero
	}
}

func newLoopbackTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	select {
	case server := <-accepted:
		t.Cleanup(func() { _ = server.Close() })
		return client, server
	case err = <-acceptErr:
		require.NoError(t, err)
		return nil, nil
	case <-time.After(3 * time.Second):
		t.Fatal("timed out accepting loopback TCP connection")
		return nil, nil
	}
}

func newEchoDialHandler(t *testing.T) *testHTTPHandler {
	t.Helper()
	return &testHTTPHandler{
		tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
			backend, err := net.Dial("tcp", destination.String())
			if err != nil {
				_ = conn.Close()
				if onClose != nil {
					onClose(err)
				}
				return
			}
			var wg sync.WaitGroup
			wg.Go(func() {
				_, _ = io.Copy(backend, conn)
				_ = backend.Close()
			})
			_, _ = io.Copy(conn, backend)
			_ = conn.Close()
			wg.Wait()
			if onClose != nil {
				onClose(nil)
			}
		},
	}
}

func TestHTTP1CancelStagesAndKeepAlive(t *testing.T) {
	cases := []struct {
		name           string
		http2Enabled   bool
		authenticator  *auth.Authenticator
		useShutdownCtx bool
		send           func(t *testing.T, client net.Conn)
	}{
		{
			name:           "preface_first_byte_ctx",
			http2Enabled:   true,
			useShutdownCtx: false,
			send: func(t *testing.T, client net.Conn) {
				_, err := client.Write([]byte("G"))
				require.NoError(t, err)
			},
		},
		{
			name:           "preface_partial_h2_shutdown",
			http2Enabled:   true,
			useShutdownCtx: true,
			send: func(t *testing.T, client net.Conn) {
				_, err := client.Write([]byte("PRI * HTTP/2"))
				require.NoError(t, err)
			},
		},
		{
			name:           "request_line_partial_shutdown",
			http2Enabled:   true,
			useShutdownCtx: true,
			send: func(t *testing.T, client net.Conn) {
				_, err := client.Write([]byte("GET http://example.com/"))
				require.NoError(t, err)
			},
		},
		{
			name:           "header_partial_ctx",
			http2Enabled:   false,
			useShutdownCtx: false,
			send: func(t *testing.T, client net.Conn) {
				_, err := client.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example"))
				require.NoError(t, err)
			},
		},
		{
			name:           "auth_407_keepalive_idle_shutdown",
			http2Enabled:   true,
			authenticator:  auth.NewAuthenticator([]auth.User{{Username: "u", Password: "p"}}),
			useShutdownCtx: true,
			send: func(t *testing.T, client net.Conn) {
				require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
				_, err := client.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n"))
				require.NoError(t, err)
				resp, err := http.ReadResponse(std_bufio.NewReader(client), nil)
				require.NoError(t, err)
				require.Equal(t, http.StatusProxyAuthRequired, resp.StatusCode)
				_, _ = io.Copy(io.Discard, resp.Body)
				require.NoError(t, client.SetDeadline(time.Time{}))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, serverConn := newLoopbackTCPPair(t)
			counted := &countedCloseConn{Conn: serverConn}
			entered := make(chan struct{})
			wrapped := &notifyReadConn{Conn: counted, onRead: func() { close(entered) }}

			srv := NewServer(ServerOptions{
				Authenticator: tc.authenticator,
				Logger:        log.NewNOPFactory().Logger(),
				HTTP1:         true,
				HTTP2:         tc.http2Enabled,
				UDP:           true,
			})
			connCtx, cancelConn := context.WithCancel(t.Context())
			defer cancelConn()
			shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
			defer cancelShutdown()
			if tc.useShutdownCtx {
				srv.SetShutdownContext(shutdownCtx)
			}

			var onCloseCount atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.ServeConnection(connCtx, wrapped, NewReader(wrapped), &testHTTPHandler{}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
					onCloseCount.Add(1)
				})
			}()

			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("server did not start reading")
			}

			tc.send(t, client)
			time.Sleep(25 * time.Millisecond)

			start := time.Now()
			if tc.useShutdownCtx {
				cancelShutdown()
			} else {
				cancelConn()
			}

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("ServeConnection did not exit on cancellation")
			}
			require.Less(t, time.Since(start), 2*time.Second)
			require.Equal(t, int32(1), counted.closes.Load())
			require.Equal(t, int32(1), onCloseCount.Load())
			if tc.useShutdownCtx {
				require.NoError(t, connCtx.Err())
			}
		})
	}
}

func TestHTTP1KeepAliveIdleAfterForwardResponse(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = backendLn.Close() })
	go func() {
		for {
			c, acceptErr := backendLn.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer c.Close()
				req, readErr := http.ReadRequest(std_bufio.NewReader(c))
				if readErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}()
		}
	}()

	client, serverConn := newLoopbackTCPPair(t)
	counted := &countedCloseConn{Conn: serverConn}
	srv := NewServer(ServerOptions{
		Logger: log.NewNOPFactory().Logger(),
		HTTP1:  true,
		HTTP2:  true,
	})
	connCtx := t.Context()
	shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
	defer cancelShutdown()
	srv.SetShutdownContext(shutdownCtx)

	var onCloseCount atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeConnection(connCtx, counted, NewReader(counted), newEchoDialHandler(t), M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
			onCloseCount.Add(1)
		})
	}()

	backend := backendLn.Addr().String()
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = fmt.Fprintf(client, "GET http://%s/ok HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", backend, backend)
	require.NoError(t, err)
	resp, err := http.ReadResponse(std_bufio.NewReader(client), nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.NoError(t, client.SetDeadline(time.Time{}))

	// Leave client open and idle (exact SFA keep-alive scenario).
	time.Sleep(25 * time.Millisecond)
	start := time.Now()
	cancelShutdown()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("keep-alive idle ServeConnection did not exit on shutdown cancellation")
	}
	require.Less(t, time.Since(start), 2*time.Second)
	require.NoError(t, connCtx.Err())
	require.Equal(t, int32(1), counted.closes.Load())
	require.Equal(t, int32(1), onCloseCount.Load())
}

func TestHTTP1CancelBlockedWritesDiscardForwardAndUpgrade(t *testing.T) {
	t.Run("write_reject_blocked", func(t *testing.T) {
		client, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = serverConn.Close()
		})
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), &testHTTPHandler{}, M.Socksaddr{}, func(error) {
				onCloseCount.Add(1)
			})
		}()

		// Trigger 400 Bad Request and do not read from client so net.Pipe write blocks.
		_, err := client.Write([]byte("BADREQUEST\r\n\r\n"))
		require.NoError(t, err)
		time.Sleep(25 * time.Millisecond)

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked writeReject did not unblock on shutdown cancellation")
		}
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("discard_body_stalled_unblocks_immediately", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		srv := NewServer(ServerOptions{
			Authenticator: auth.NewAuthenticator([]auth.User{{Username: "u", Password: "p"}}),
			Logger:        log.NewNOPFactory().Logger(),
			HTTP1:         true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), serverConn, NewReader(serverConn), &testHTTPHandler{}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		// Unauthenticated POST with keep-alive & Content-Length enters discardBody before writing 407.
		_, err := client.Write([]byte("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1024\r\n\r\n"))
		require.NoError(t, err)
		time.Sleep(25 * time.Millisecond)

		start := time.Now()
		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled discardBody did not unblock promptly")
		}
		require.Less(t, time.Since(start), 2*time.Second)
	})

	t.Run("forward_waiting_upstream_response_complete_get", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamReadReq := make(chan struct{})
		upstreamExited := make(chan struct{})
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer close(upstreamExited)
				r := std_bufio.NewReader(conn)
				_, _ = http.ReadRequest(r)
				// Request has no body, so request.Write(upstream) has already finished;
				// closing c.conn alone will NOT unblock upstream.readResponse without watchCloser!
				close(upstreamReadReq)
				_, _ = io.Copy(io.Discard, r)
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		_, err := client.Write([]byte("GET http://example.com/slow-get HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		require.NoError(t, err)
		select {
		case <-upstreamReadReq:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream handler did not read complete GET request")
		}
		time.Sleep(25 * time.Millisecond)

		start := time.Now()
		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("forward ServeConnection (complete GET) did not exit on shutdown cancellation")
		}
		select {
		case <-upstreamExited:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream handler (complete GET) did not exit on shutdown cancellation")
		}
		require.Less(t, time.Since(start), 2*time.Second)
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("forward_waiting_upstream_response_and_stalled_body", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamEntered := make(chan struct{})
		upstreamExited := make(chan struct{})
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer close(upstreamExited)
				close(upstreamEntered)
				// Read headers/body until closed; never reply.
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		// Send request declaring 1024-byte body, send only partial body so both upstream readResponse
		// and request.Write(upstream) goroutine are blocked simultaneously.
		_, err := client.Write([]byte("POST http://example.com/slow HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1024\r\n\r\npart"))
		require.NoError(t, err)
		select {
		case <-upstreamEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream handler did not start")
		}
		time.Sleep(25 * time.Millisecond)

		start := time.Now()
		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("forward ServeConnection did not exit on shutdown cancellation")
		}
		select {
		case <-upstreamExited:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream handler did not exit on shutdown cancellation")
		}
		require.Less(t, time.Since(start), 2*time.Second)
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("forward_response_write_backpressure", func(t *testing.T) {
		client, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = serverConn.Close()
		})
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamExited := make(chan struct{})
		responseSent := make(chan struct{})
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer close(upstreamExited)
				r := std_bufio.NewReader(conn)
				req, err := http.ReadRequest(r)
				if err == nil {
					_, _ = io.Copy(io.Discard, req.Body)
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n"))
					close(responseSent)
					_, _ = conn.Write([]byte(strings.Repeat("x", 4096)))
				}
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.Socksaddr{}, nil)
		}()

		_, err := client.Write([]byte("GET http://example.com/big HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		require.NoError(t, err)
		select {
		case <-responseSent:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not send response headers")
		}
		// Do not read from net.Pipe client so response.Write(c.conn) blocks.
		time.Sleep(25 * time.Millisecond)

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("backpressured response write did not exit on shutdown cancellation")
		}
		select {
		case <-upstreamExited:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream handler did not exit on shutdown cancellation")
		}
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("upgrade_preserves_buffered_bytes_and_cancels_cleanly", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamGotEarly := make(chan string, 1)
		upstreamExited := make(chan struct{})
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer close(upstreamExited)
				r := std_bufio.NewReader(conn)
				_, err := http.ReadRequest(r)
				if err == nil {
					_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nup-early"))
					buf := make([]byte, len("cli-early"))
					if _, readErr := io.ReadFull(r, buf); readErr == nil {
						upstreamGotEarly <- string(buf)
					}
					_, _ = io.Copy(io.Discard, r)
				}
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte("GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\ncli-early"))
		require.NoError(t, err)
		clientReader := std_bufio.NewReader(client)
		resp, err := http.ReadResponse(clientReader, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
		upEarly := make([]byte, len("up-early"))
		_, err = io.ReadFull(clientReader, upEarly)
		require.NoError(t, err)
		require.Equal(t, "up-early", string(upEarly))
		require.NoError(t, client.SetDeadline(time.Time{}))

		select {
		case got := <-upstreamGotEarly:
			require.Equal(t, "cli-early", got)
		case <-time.After(2 * time.Second):
			t.Fatal("upstream did not receive buffered upgrade payload")
		}

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("upgrade relay did not exit on shutdown cancellation")
		}
		select {
		case <-upstreamExited:
		case <-time.After(2 * time.Second):
			t.Fatal("upgrade upstream did not exit on shutdown cancellation")
		}
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("upgrade_cancel_race_with_nil_write_done_no_panic", func(t *testing.T) {
		client, srvConn := newLoopbackTCPPair(t)
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		connCtx := t.Context()
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamClosed := make(chan struct{})
		upstreamPairA, upstreamPairB := net.Pipe()
		t.Cleanup(func() {
			_ = upstreamPairA.Close()
			_ = upstreamPairB.Close()
		})
		upstreamTracker := &notifyCloseConn{
			Conn: upstreamPairA,
			onClose: func() {
				close(upstreamClosed)
			},
		}

		guard := newConnGuard(connCtx, shutdownCtx, srvConn)
		sc := &serverConn{
			server: srv,
			ctx:    connCtx,
			conn:   srvConn,
			guard:  guard,
			reader: NewReader(srvConn),
			upstream: &upstreamConn{
				Conn:   upstreamTracker,
				reader: std_bufio.NewReader(upstreamTracker),
				done:   make(chan struct{}),
			},
		}

		resp101 := &http.Response{
			StatusCode: http.StatusSwitchingProtocols,
			Status:     "101 Switching Protocols",
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header: http.Header{
				"Connection": []string{"Upgrade"},
				"Upgrade":    []string{"websocket"},
			},
			Body: http.NoBody,
		}
		// Leave writeDone empty until after cancel clears c.upstream, simulating the exact race
		// where the request write goroutine already finished writing but had not sent nil yet.
		writeDone := make(chan error, 1)
		type relayOutcome struct {
			res requestResult
			err error
		}
		outcomeCh := make(chan relayOutcome, 1)
		go func() {
			res, err := sc.relayUpgrade(connCtx, resp101, writeDone, func() {})
			outcomeCh <- relayOutcome{res: res, err: err}
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))
		resp, err := http.ReadResponse(std_bufio.NewReader(client), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

		// Cancel shutdownCtx so finishRequestWrite enters its cancel branch and clears c.upstream.
		cancelShutdown()
		recvWithTimeout(t, upstreamClosed, "upgrade upstream close on cancel")

		// Now publish nil from the request write goroutine; relayUpgrade must NOT panic on nil c.upstream.
		writeDone <- nil
		outcome := recvWithTimeout(t, outcomeCh, "relayUpgrade cancel outcome")
		require.Equal(t, requestClose, outcome.res)
		require.ErrorIs(t, outcome.err, context.Canceled)
	})

	t.Run("upgrade_preserves_tcp_half_close_write_shutdown", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		clientTCP, ok := client.(*net.TCPConn)
		require.True(t, ok)

		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})

		tailCh := make(chan string, 1)
		upstreamErrCh := make(chan error, 1)
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer func() {
					_ = conn.Close()
					if onClose != nil {
						onClose(nil)
					}
				}()
				r := std_bufio.NewReader(conn)
				if _, readErr := http.ReadRequest(r); readErr != nil {
					upstreamErrCh <- readErr
					return
				}
				if _, wErr := conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nfrom-upstream")); wErr != nil {
					upstreamErrCh <- wErr
					return
				}
				writeCloser, isWC := conn.(N.WriteCloser)
				if !isWC {
					upstreamErrCh <- fmt.Errorf("expected pipe conn to implement WriteCloser")
					return
				}
				if cwErr := writeCloser.CloseWrite(); cwErr != nil {
					upstreamErrCh <- cwErr
					return
				}
				tail, readErr := io.ReadAll(r)
				if readErr != nil {
					upstreamErrCh <- readErr
					return
				}
				tailCh <- string(tail)
				upstreamErrCh <- nil
			},
		}

		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte("GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
		require.NoError(t, err)
		clientReader := std_bufio.NewReader(client)
		resp, err := http.ReadResponse(clientReader, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

		// Receive upstream payload + EOF (FIN propagated via onceCloseConn.WriterReplaceable).
		downstream, err := io.ReadAll(clientReader)
		require.NoError(t, err)
		require.Equal(t, "from-upstream", string(downstream))

		// Client must still be able to upload tail payload after upstream half-close!
		_, err = clientTCP.Write([]byte("tail-upload"))
		require.NoError(t, err)
		require.NoError(t, clientTCP.CloseWrite())

		require.NoError(t, recvWithTimeout(t, upstreamErrCh, "upgrade upstream completion"))
		require.Equal(t, "tail-upload", recvWithTimeout(t, tailCh, "upgrade tail upload"))
		recvWithTimeout(t, done, "upgrade half-close ServeConnection exit")
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("oversized_header_returns_431", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), serverConn, NewReader(serverConn), &testHTTPHandler{}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		header := "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Pad: " + strings.Repeat("a", maxHeaderBytes+64) + "\r\n\r\n"
		_, _ = client.Write([]byte(header))
		resp, err := http.ReadResponse(std_bufio.NewReader(client), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusRequestHeaderFieldsTooLarge, resp.StatusCode)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("431 handler did not exit")
		}
	})
}

func TestHTTP1ConnectAndConnectUDPHandoffAndCancelRaces(t *testing.T) {
	t.Run("connect_blocked_200_write_never_invokes_handler", func(t *testing.T) {
		client, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = serverConn.Close()
		})
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var handlerCalled atomic.Bool
		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), &testHTTPHandler{
				tcpFn: func(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
					handlerCalled.Store(true)
				},
			}, M.Socksaddr{}, func(error) {
				onCloseCount.Add(1)
			})
		}()

		_, err := client.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
		require.NoError(t, err)
		time.Sleep(25 * time.Millisecond)

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked CONNECT 200 write did not exit on shutdown cancellation")
		}
		require.False(t, handlerCalled.Load())
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("connect_handoff_survives_shutdown_cancel_and_preserves_buffered_bytes", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
		})
		connCtx := t.Context()
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var onCloseCount atomic.Int32
		handedConnCh := make(chan net.Conn, 1)
		handedCtxCh := make(chan context.Context, 1)
		handedOnCloseCh := make(chan N.CloseHandlerFunc, 1)

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(connCtx, counted, NewReader(counted), &testHTTPHandler{
				tcpFn: func(ctx context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
					handedCtxCh <- ctx
					handedConnCh <- conn
					handedOnCloseCh <- onClose
				},
			}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nfirst-pkt"))
		require.NoError(t, err)
		clientReader := std_bufio.NewReader(client)
		statusLine, err := clientReader.ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, statusLine, "200 Connection established")
		blank, err := clientReader.ReadString('\n')
		require.NoError(t, err)
		require.Equal(t, "\r\n", blank)

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ServeConnection did not return after CONNECT handoff")
		}

		// Shutdown cancel AFTER handoff must NOT close handed-off conn or cancel business ctx.
		cancelShutdown()
		time.Sleep(25 * time.Millisecond)

		handedConn := recvWithTimeout(t, handedConnCh, "handed CONNECT conn")
		handedCtx := recvWithTimeout(t, handedCtxCh, "handed CONNECT ctx")
		handedOnClose := recvWithTimeout(t, handedOnCloseCh, "handed CONNECT onClose")
		t.Cleanup(func() { _ = handedConn.Close() })
		require.NoError(t, handedCtx.Err())
		require.Equal(t, int32(0), counted.closes.Load())
		require.Equal(t, int32(0), onCloseCount.Load())

		require.NoError(t, handedConn.SetDeadline(time.Now().Add(5*time.Second)))
		first := make([]byte, len("first-pkt"))
		_, err = io.ReadFull(handedConn, first)
		require.NoError(t, err)
		require.Equal(t, "first-pkt", string(first))

		_, err = handedConn.Write([]byte("pong"))
		require.NoError(t, err)
		pong := make([]byte, 4)
		_, err = io.ReadFull(clientReader, pong)
		require.NoError(t, err)
		require.Equal(t, "pong", string(pong))

		require.NoError(t, handedConn.Close())
		require.Equal(t, int32(1), counted.closes.Load())
		handedOnClose(nil)
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("connect_udp_handoff_survives_shutdown_cancel", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			UDP:    true,
		})
		connCtx := t.Context()
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var onCloseCount atomic.Int32
		handedPktCh := make(chan N.PacketConn, 1)
		handedCtxCh := make(chan context.Context, 1)

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(connCtx, counted, NewReader(counted), &testHTTPHandler{
				udpFn: func(ctx context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
					handedCtxCh <- ctx
					handedPktCh <- conn
				},
			}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte("GET /.well-known/masque/udp/1.1.1.1/53/ HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"))
		require.NoError(t, err)
		clientReader := std_bufio.NewReader(client)
		resp, err := http.ReadResponse(clientReader, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ServeConnection did not return after CONNECT-UDP handoff")
		}

		cancelShutdown()
		time.Sleep(25 * time.Millisecond)

		handedPkt := recvWithTimeout(t, handedPktCh, "handed CONNECT-UDP PacketConn")
		handedCtx := recvWithTimeout(t, handedCtxCh, "handed CONNECT-UDP ctx")
		t.Cleanup(func() { _ = handedPkt.Close() })
		require.NoError(t, handedCtx.Err())
		require.Equal(t, int32(0), counted.closes.Load())
		require.Equal(t, int32(0), onCloseCount.Load())

		// Verify bidirectional capsule I/O on handed-off PacketConn after shutdown cancel.
		require.NoError(t, handedPkt.SetDeadline(time.Now().Add(5*time.Second)))
		clientCapsule := newCapsuleConn(clientReader, client, M.ParseSocksaddrHostPort("1.1.1.1", 53))
		outBuf := buf.NewPacket()
		outBuf.WriteString("udp-req")
		require.NoError(t, clientCapsule.WritePacket(outBuf, M.ParseSocksaddrHostPort("1.1.1.1", 53)))

		inBuf := buf.NewPacket()
		defer inBuf.Release()
		dest, err := handedPkt.ReadPacket(inBuf)
		require.NoError(t, err)
		require.Equal(t, "1.1.1.1:53", dest.String())
		require.Equal(t, "udp-req", string(inBuf.Bytes()))
	})

	t.Run("connect_udp_blocked_101_write_never_invokes_handler", func(t *testing.T) {
		client, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = serverConn.Close()
		})
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			UDP:    true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var udpCalled atomic.Bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), &testHTTPHandler{
				udpFn: func(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
					udpCalled.Store(true)
				},
			}, M.Socksaddr{}, nil)
		}()

		_, err := client.Write([]byte("GET /.well-known/masque/udp/1.1.1.1/53/ HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"))
		require.NoError(t, err)
		time.Sleep(25 * time.Millisecond)

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked CONNECT-UDP 101 write did not exit on shutdown cancellation")
		}
		require.False(t, udpCalled.Load())
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("guard_handoff_waits_for_inflight_cancel_close", func(t *testing.T) {
		_, serverConn := newLoopbackTCPPair(t)
		blocking := &blockingCloseConn{
			Conn:         serverConn,
			closeEntered: make(chan struct{}),
			closeRelease: make(chan struct{}),
		}
		ctx, cancel := context.WithCancel(t.Context())
		guard := newConnGuard(ctx, nil, blocking)

		cancel()
		select {
		case <-blocking.closeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("cancel callback did not enter Close")
		}

		handoffDone := make(chan error, 1)
		go func() {
			handoffDone <- guard.handoff()
		}()
		select {
		case err := <-handoffDone:
			t.Fatalf("handoff returned while cancel Close was still running: %v", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(blocking.closeRelease)
		select {
		case err := <-handoffDone:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("handoff did not return after Close released")
		}
		require.Equal(t, int32(1), blocking.closes.Load())
	})

	t.Run("tunnel_accept_and_cancel_single_close", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		tunnelStarted := make(chan struct{})
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			Tunnels: map[string]TunnelHandler{
				"connect-ip": funcTunnelHandler(func(ctx context.Context, request TunnelRequest) {
					stream, err := request.Accept()
					if err != nil {
						return
					}
					defer stream.Close()
					close(tunnelStarted)
					<-ctx.Done()
				}),
			},
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), nil, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte("GET /masque HTTP/1.1\r\nHost: proxy\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n"))
		require.NoError(t, err)
		resp, err := http.ReadResponse(std_bufio.NewReader(client), nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
		select {
		case <-tunnelStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("tunnel handler did not start")
		}

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/1 tunnel did not exit on shutdown cancellation")
		}
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})
}

func TestHTTP2ShutdownAndStreamCancel(t *testing.T) {
	t.Run("h2c_idle_connection_closes_on_shutdown", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		stated := &trackingStatedConn{
			Conn: serverConn,
			state: tls.ConnectionState{
				Version:           tls.VersionTLS13,
				HandshakeComplete: true,
				CipherSuite:       tls.TLS_AES_128_GCM_SHA256,
				ServerName:        "proxy.example",
			},
		}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			HTTP2:  true,
		})
		connCtx := t.Context()
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var onCloseCount atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(connCtx, stated, NewReader(stated), &testHTTPHandler{}, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), func(error) {
				onCloseCount.Add(1)
			})
		}()

		// Complete HTTP/2 preface + SETTINGS exchange and remain idle.
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := client.Write([]byte(http2.ClientPreface))
		require.NoError(t, err)
		framer := http2.NewFramer(client, client)
		require.NoError(t, framer.WriteSettings())
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		require.Equal(t, http2.FrameSettings, frame.Header().Type)
		require.NoError(t, framer.WriteSettingsAck())
		require.NoError(t, client.SetDeadline(time.Time{}))

		time.Sleep(25 * time.Millisecond)
		start := time.Now()
		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("idle HTTP/2 ServeConnection did not exit on shutdown cancellation")
		}
		require.Less(t, time.Since(start), 2*time.Second)
		require.NoError(t, connCtx.Err())
		require.GreaterOrEqual(t, stated.stateCalls.Load(), int32(1), "statedConn must preserve TLS ConnectionState for HTTP/2")
		require.Equal(t, int32(1), stated.closes.Load())
		require.Equal(t, int32(1), onCloseCount.Load())
	})

	t.Run("h2_connect_stream_cancel_isolates_sibling_and_shutdown_closes_all", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			HTTP2:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		var streamCount atomic.Int32
		stream1Closed := make(chan struct{})
		lateWriteErrCh := make(chan error, 1)
		stream2ConnCh := make(chan net.Conn, 1)
		stream2Done := make(chan struct{})

		handler := &testHTTPHandler{
			tcpFn: func(ctx context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				idx := streamCount.Add(1)
				if idx == 1 {
					// Stream 1: intentionally block WITHOUT calling onClose even when canceled,
					// verifying serveConnect unblocks via request.Context() + CloseWrapper()!
					go func() {
						defer close(stream1Closed)
						var b [16]byte
						_, _ = conn.Read(b[:])
						// Late writes after CloseWrapper must return net.ErrClosed and never panic.
						_, wErr := conn.Write([]byte("late"))
						lateWriteErrCh <- wErr
					}()
					return
				}
				// Stream 2: normal echo stream.
				stream2ConnCh <- conn
				go func() {
					defer close(stream2Done)
					defer func() {
						_ = conn.Close()
						if onClose != nil {
							onClose(nil)
						}
					}()
					_, _ = io.Copy(conn, conn)
				}()
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		h2Transport := &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return client, nil
			},
		}
		t.Cleanup(h2Transport.CloseIdleConnections)

		// Open Stream 1 (to be individually canceled).
		s1Ctx, cancelS1 := context.WithCancel(t.Context())
		pr1, pw1 := io.Pipe()
		t.Cleanup(func() {
			_ = pw1.Close()
			_ = pr1.Close()
		})
		req1, err := http.NewRequestWithContext(s1Ctx, http.MethodConnect, "http://example.com:443", pr1)
		require.NoError(t, err)
		req1.Host = "example.com:443"
		resp1, err := h2Transport.RoundTrip(req1)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp1.StatusCode)

		// Open Stream 2 (sibling stream that must keep working after Stream 1 cancels).
		pr2, pw2 := io.Pipe()
		t.Cleanup(func() {
			_ = pw2.Close()
			_ = pr2.Close()
		})
		req2, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "http://example.com:443", pr2)
		require.NoError(t, err)
		req2.Host = "example.com:443"
		resp2, err := h2Transport.RoundTrip(req2)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp2.StatusCode)

		// Cancel Stream 1 alone.
		cancelS1()
		_ = resp1.Body.Close()
		recvWithTimeout(t, stream1Closed, "stream 1 wrapper unblock")
		lateWriteErr := recvWithTimeout(t, lateWriteErrCh, "stream 1 late write error")
		require.ErrorIs(t, lateWriteErr, net.ErrClosed)

		// Verify sibling Stream 2 still echoes data over the SAME HTTP/2 connection!
		writeErrCh := make(chan error, 1)
		go func() {
			_, wErr := pw2.Write([]byte("sibling-ok"))
			writeErrCh <- wErr
		}()
		type echoResult struct {
			data string
			err  error
		}
		echoCh := make(chan echoResult, 1)
		go func() {
			echo := make([]byte, len("sibling-ok"))
			_, rErr := io.ReadFull(resp2.Body, echo)
			echoCh <- echoResult{data: string(echo), err: rErr}
		}()
		echoRes := recvWithTimeout(t, echoCh, "sibling stream 2 echo")
		require.NoError(t, echoRes.err)
		require.Equal(t, "sibling-ok", echoRes.data)
		require.NoError(t, recvWithTimeout(t, writeErrCh, "sibling stream 2 write"))

		// Now trigger server shutdown; physical HTTP/2 conn and Stream 2 must exit cleanly.
		cancelShutdown()
		recvWithTimeout(t, done, "HTTP/2 server shutdown exit")
		recvWithTimeout(t, stream2Done, "stream 2 handler shutdown exit")
		require.Equal(t, int32(1), counted.closes.Load())
		_ = recvWithTimeout(t, stream2ConnCh, "stream 2 conn")
	})

	t.Run("h2_connect_udp_stream_unblocks_on_shutdown", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			HTTP2:  true,
			UDP:    true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		udpStarted := make(chan struct{})
		udpUnblocked := make(chan struct{})
		handler := &testHTTPHandler{
			udpFn: func(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
				close(udpStarted)
				go func() {
					defer close(udpUnblocked)
					b := buf.NewPacket()
					defer b.Release()
					_, _ = conn.ReadPacket(b)
				}()
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), serverConn, NewReader(serverConn), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		h2Header, err := http2client.NewHeader(http.Header{"Capsule-Protocol": []string{"?1"}})
		require.NoError(t, err)
		var dialed atomic.Bool
		h2Client := http2client.NewClient(http2client.Config{}, func(context.Context) (net.Conn, bool, error) {
			if !dialed.CompareAndSwap(false, true) {
				return nil, false, net.ErrClosed
			}
			return client, true, nil
		})
		t.Cleanup(func() { _ = h2Client.Close() })

		stream, fallback, err := h2Client.Open(t.Context(), http2client.Request{
			Method:    http.MethodConnect,
			Scheme:    "http",
			Authority: "proxy",
			Path:      "/.well-known/masque/udp/1.1.1.1/53/",
			Protocol:  "connect-udp",
			Header:    h2Header,
		})
		require.NoError(t, err)
		require.Nil(t, fallback)
		t.Cleanup(func() { _ = stream.Close() })
		require.NoError(t, stream.WaitResponse(t.Context()))

		select {
		case <-udpStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 CONNECT-UDP handler did not start")
		}

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 CONNECT-UDP server did not exit on shutdown cancellation")
		}
		select {
		case <-udpUnblocked:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 CONNECT-UDP reader did not unblock on shutdown cancellation")
		}
	})

	t.Run("h2_connect_servehttp_exits_on_stream_cancel_without_onclose", func(t *testing.T) {
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP2:  true,
		})
		handlerStarted := make(chan struct{})
		connClosed := make(chan struct{})
		h := &httpHandler{
			server: srv,
			handler: &testHTTPHandler{
				tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
					// Intentionally never invoke onClose.
					close(handlerStarted)
					go func() {
						defer close(connClosed)
						var b [1]byte
						_, _ = conn.Read(b[:])
					}()
				},
			},
			source: M.ParseSocksaddrHostPort("127.0.0.1", 12345),
		}

		reqCtx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		req, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "http://example.com:443", pr)
		require.NoError(t, err)
		req.Host = "example.com:443"
		rec := &flushingResponseRecorder{header: make(http.Header)}

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			h.ServeHTTP(rec, req)
		}()

		select {
		case <-handlerStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("h2 serveConnect handler did not start")
		}

		cancelReq()
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Fatal("h2 serveConnect ServeHTTP did not exit on stream cancellation")
		}
		select {
		case <-connClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("h2 serveConnect wrapper did not unblock Read on stream cancellation")
		}
	})

	t.Run("h2_connect_udp_servehttp_exits_on_stream_cancel_without_onclose", func(t *testing.T) {
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP2:  true,
			UDP:    true,
		})
		handlerStarted := make(chan struct{})
		connClosed := make(chan struct{})
		h := &httpHandler{
			server: srv,
			handler: &testHTTPHandler{
				udpFn: func(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
					close(handlerStarted)
					go func() {
						defer close(connClosed)
						b := buf.NewPacket()
						defer b.Release()
						_, _ = conn.ReadPacket(b)
					}()
				},
			},
			source: M.ParseSocksaddrHostPort("127.0.0.1", 12345),
		}

		reqCtx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		req, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "http://proxy/.well-known/masque/udp/1.1.1.1/53/", pr)
		require.NoError(t, err)
		req.Header.Set(":protocol", connectUDPProtocol)
		rec := &flushingResponseRecorder{header: make(http.Header)}

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			h.ServeHTTP(rec, req)
		}()

		recvWithTimeout(t, handlerStarted, "h2 serveConnectUDP handler start")
		cancelReq()
		recvWithTimeout(t, serveDone, "h2 serveConnectUDP ServeHTTP exit")
		recvWithTimeout(t, connClosed, "h2 serveConnectUDP wrapper unblock")
	})

	t.Run("h2_tunnel_servehttp_exits_on_stream_cancel", func(t *testing.T) {
		tunnelStarted := make(chan struct{})
		streamReadDone := make(chan struct{})
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP2:  true,
			Tunnels: map[string]TunnelHandler{
				"connect-ip": funcTunnelHandler(func(_ context.Context, request TunnelRequest) {
					stream, err := request.Accept()
					if err != nil {
						return
					}
					close(tunnelStarted)
					defer close(streamReadDone)
					var b [1]byte
					_, _ = stream.Read(b[:])
				}),
			},
		})
		h := &httpHandler{
			server: srv,
			source: M.ParseSocksaddrHostPort("127.0.0.1", 12345),
		}

		reqCtx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()
		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		req, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "http://proxy/masque", pr)
		require.NoError(t, err)
		req.Header.Set(":protocol", "connect-ip")
		rec := &flushingResponseRecorder{header: make(http.Header)}

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			h.ServeHTTP(rec, req)
		}()

		recvWithTimeout(t, tunnelStarted, "h2 serveTunnel start")
		cancelReq()
		recvWithTimeout(t, serveDone, "h2 serveTunnel ServeHTTP exit")
		recvWithTimeout(t, streamReadDone, "h2 serveTunnel stream Read unblock")
	})

	t.Run("h2_connect_write_backpressure_unblocks_on_shutdown", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		counted := &countedCloseConn{Conn: serverConn}
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			HTTP2:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		writeBlocked := make(chan struct{})
		writerExited := make(chan error, 1)
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				go func() {
					defer func() {
						_ = conn.Close()
						if onClose != nil {
							onClose(nil)
						}
					}()
					chunk := make([]byte, 32<<10)
					var signaled sync.Once
					for i := 0; ; i++ {
						if i == 1 {
							// After initial window bytes start flowing, mark active and keep writing
							// until HTTP/2 flow control window fills and ServerHTTPConn.Write blocks.
							signaled.Do(func() { close(writeBlocked) })
						}
						if _, wErr := conn.Write(chunk); wErr != nil {
							writerExited <- wErr
							return
						}
					}
				}()
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), counted, NewReader(counted), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		h2Transport := &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return client, nil
			},
		}
		t.Cleanup(h2Transport.CloseIdleConnections)

		pr, pw := io.Pipe()
		t.Cleanup(func() {
			_ = pw.Close()
			_ = pr.Close()
		})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "http://example.com:443", pr)
		require.NoError(t, err)
		req.Host = "example.com:443"
		resp, err := h2Transport.RoundTrip(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		t.Cleanup(func() { _ = resp.Body.Close() })

		// Do NOT read resp.Body so the HTTP/2 stream window fills and Write blocks in ServerHTTPConn.
		recvWithTimeout(t, writeBlocked, "h2 write backpressure start")
		time.Sleep(40 * time.Millisecond)

		cancelShutdown()
		recvWithTimeout(t, done, "h2 write backpressure ServeConnection exit")
		writeErr := recvWithTimeout(t, writerExited, "h2 blocked writer exit")
		require.Error(t, writeErr)
		require.Equal(t, int32(1), counted.closes.Load())
	})

	t.Run("h2_forward_stalled_upstream_unblocks_on_shutdown", func(t *testing.T) {
		client, serverConn := newLoopbackTCPPair(t)
		srv := NewServer(ServerOptions{
			Logger: log.NewNOPFactory().Logger(),
			HTTP1:  true,
			HTTP2:  true,
		})
		shutdownCtx, cancelShutdown := context.WithCancel(t.Context())
		defer cancelShutdown()
		srv.SetShutdownContext(shutdownCtx)

		upstreamStarted := make(chan struct{})
		upstreamExited := make(chan struct{})
		handler := &testHTTPHandler{
			tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
				defer close(upstreamExited)
				close(upstreamStarted)
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.ServeConnection(t.Context(), serverConn, NewReader(serverConn), handler, M.SocksaddrFromNet(serverConn.RemoteAddr()).Unwrap(), nil)
		}()

		h2Transport := &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return client, nil
			},
		}
		t.Cleanup(h2Transport.CloseIdleConnections)

		reqDone := make(chan error, 1)
		go func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/slow", nil)
			if err != nil {
				reqDone <- err
				return
			}
			resp, err := h2Transport.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			reqDone <- err
		}()

		select {
		case <-upstreamStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 forward upstream did not start")
		}

		cancelShutdown()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 forward server did not exit on shutdown cancellation")
		}
		select {
		case <-upstreamExited:
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 forward upstream did not exit on shutdown cancellation")
		}
		select {
		case err := <-reqDone:
			require.Error(t, err)
			require.False(t, errors.Is(err, context.DeadlineExceeded))
		case <-time.After(2 * time.Second):
			t.Fatal("HTTP/2 client RoundTrip did not return")
		}
	})
}
