package libbox

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"github.com/stretchr/testify/require"
)

func TestHTTPClientDefaults(t *testing.T) {
	t.Parallel()
	client := NewHTTPClient().(*httpClient)
	defer client.Close()

	require.Equal(t, C.TCPConnectTimeout, client.dialTimeout)
	require.Equal(t, C.TCPTimeout, client.socksHandshakeTimeout)
	require.Equal(t, C.TCPTimeout, client.transport.TLSHandshakeTimeout)
	require.Zero(t, client.client.Timeout)
	require.NotNil(t, client.transport.DialContext)
	require.True(t, client.transport.ForceAttemptHTTP2)
	require.True(t, client.transport.DisableKeepAlives)
}

func TestHTTPClientDialDirectRespectsTimeout(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	// A negative dialTimeout produces an already-expired deadline in net.Dialer.
	// If dialDirect stopped passing Timeout, dialing the live loopback listener would succeed.
	client.dialTimeout = -time.Millisecond

	conn, err := client.dialDirect(t.Context(), "tcp", listener.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	require.Error(t, err)
	netErr, ok := errors.AsType[net.Error](err)
	require.True(t, ok, "expected net.Error, got %T: %v", err, err)
	require.True(t, netErr.Timeout(), "expected timeout error, got %v", err)
}

type testProgressHandler struct {
	updates int
	last    int64
	total   int64
}

func (h *testProgressHandler) Update(progress int64, total int64) {
	h.updates++
	h.last = progress
	h.total = total
}

func TestHTTPClientKeepsResponseBodyUnbounded(t *testing.T) {
	t.Parallel()

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "16")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "01234567")
		if flusher != nil {
			flusher.Flush()
		}
		// Exceed dialTimeout (50ms) during body transfer to prove client.Timeout stays 0.
		time.Sleep(180 * time.Millisecond)
		_, _ = io.WriteString(w, "89abcdef")
	}))
	defer targetServer.Close()

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.dialTimeout = 50 * time.Millisecond

	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)

	destPath := filepath.Join(t.TempDir(), "stream.bin")
	handler := &testProgressHandler{}
	require.NoError(t, resp.WriteToWithProgress(destPath, handler))
	data, err := os.ReadFile(destPath)
	require.NoError(t, err)
	require.Equal(t, "0123456789abcdef", string(data))
	require.GreaterOrEqual(t, handler.updates, 1)
	require.Equal(t, int64(16), handler.last)
	require.Equal(t, int64(16), handler.total)
}

func TestTrySocks5HandshakeFailureClosesConnectionAndFallsBack(t *testing.T) {
	t.Parallel()

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-fallback-ok")
	}))
	defer targetServer.Close()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer proxyListener.Close()

	proxyClosed := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		conn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		// Read initial SOCKS5 greeting and reply with an unsupported auth method (0xFF).
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte{socks5.Version, 0xFF})
		// Wait until the client closes socksConn instead of leaking it.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, readErr := conn.Read(buf)
		proxyClosed <- readErr
	})

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.TrySocks5(int32(proxyListener.Addr().(*net.TCPAddr).Port))

	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)
	content, err := resp.GetContent()
	require.NoError(t, err)
	require.NotNil(t, content)
	require.Equal(t, "direct-fallback-ok", content.Value)

	select {
	case readErr := <-proxyClosed:
		require.ErrorIs(t, readErr, io.EOF)
	case <-time.After(2 * time.Second):
		t.Fatal("proxy connection was not closed after SOCKS5 handshake failure")
	}
	wg.Wait()
}

func TestTrySocks5HandshakeTimeoutClosesConnectionAndFallsBack(t *testing.T) {
	t.Parallel()

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "timeout-fallback-ok")
	}))
	defer targetServer.Close()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer proxyListener.Close()

	proxyClosed := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		conn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		// Accept TCP and consume the greeting, then stall without replying.
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, readErr := conn.Read(buf)
		proxyClosed <- readErr
	})

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.socksHandshakeTimeout = 80 * time.Millisecond
	client.TrySocks5(int32(proxyListener.Addr().(*net.TCPAddr).Port))

	start := time.Now()
	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)
	content, err := resp.GetContent()
	require.NoError(t, err)
	require.NotNil(t, content)
	require.Equal(t, "timeout-fallback-ok", content.Value)
	require.Less(t, time.Since(start), 2*time.Second)

	select {
	case readErr := <-proxyClosed:
		require.ErrorIs(t, readErr, io.EOF)
	case <-time.After(2 * time.Second):
		t.Fatal("proxy connection was not closed after SOCKS5 handshake timeout")
	}
	wg.Wait()
}

func TestTrySocks5CanceledContextSkipsDirectFallback(t *testing.T) {
	t.Parallel()

	directCalled := make(chan struct{}, 1)
	targetListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer targetListener.Close()

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, acceptErr := targetListener.Accept()
		if acceptErr != nil {
			return
		}
		_ = conn.Close()
		select {
		case directCalled <- struct{}{}:
		default:
		}
	})

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer proxyListener.Close()

	proxyGreetingRead := make(chan error, 1)
	proxyClosed := make(chan error, 1)
	wg.Go(func() {
		conn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			proxyGreetingRead <- acceptErr
			return
		}
		defer conn.Close()
		// Wait until the client has written the full 3-byte SOCKS5 greeting (VER, NMETHODS, METHOD)
		// and is blocked reading the server reply before triggering cancellation.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		greeting := make([]byte, 3)
		_, greetingErr := io.ReadFull(conn, greeting)
		proxyGreetingRead <- greetingErr
		if greetingErr != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 32)
		_, readErr := conn.Read(buf)
		proxyClosed <- readErr
	})

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.socksHandshakeTimeout = 5 * time.Second
	client.TrySocks5(int32(proxyListener.Addr().(*net.TCPAddr).Port))

	ctx, cancel := context.WithCancel(t.Context())
	dialDone := make(chan error, 1)
	wg.Go(func() {
		conn, dialErr := client.transport.DialContext(ctx, "tcp", targetListener.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		dialDone <- dialErr
	})

	select {
	case greetingErr := <-proxyGreetingRead:
		require.NoError(t, greetingErr)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SOCKS5 greeting")
	}
	cancel()

	select {
	case dialErr := <-dialDone:
		require.ErrorIs(t, dialErr, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("TrySocks5 did not abort promptly on context cancellation")
	}

	select {
	case readErr := <-proxyClosed:
		require.ErrorIs(t, readErr, io.EOF)
	case <-time.After(2 * time.Second):
		t.Fatal("proxy connection was not closed after context cancellation")
	}

	select {
	case <-directCalled:
		t.Fatal("TrySocks5 attempted direct fallback after context cancellation")
	case <-time.After(50 * time.Millisecond):
	}
	_ = targetListener.Close()
	wg.Wait()
}

func TestTrySocks5ClearsHandshakeDeadlineForLongDownload(t *testing.T) {
	t.Parallel()

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "chunk-1-")
		if flusher != nil {
			flusher.Flush()
		}
		// Exceed socksHandshakeTimeout (80ms) significantly to prove the deadline was cleared.
		time.Sleep(220 * time.Millisecond)
		_, _ = io.WriteString(w, "chunk-2")
	}))
	defer targetServer.Close()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer proxyListener.Close()

	var (
		wg            sync.WaitGroup
		proxied       atomic.Bool
		proxiedTarget = make(chan string, 1)
	)
	wg.Go(func() {
		conn, acceptErr := proxyListener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		// Minimal SOCKS5 no-auth CONNECT proxy for testing.
		reader := bufio.NewReader(conn)
		authReq, readErr := socks5.ReadAuthRequest(reader)
		if readErr != nil || len(authReq.Methods) == 0 {
			return
		}
		if writeErr := socks5.WriteAuthResponse(conn, socks5.AuthResponse{
			Method: socks5.AuthTypeNotRequired,
		}); writeErr != nil {
			return
		}
		req, readErr := socks5.ReadRequest(reader)
		if readErr != nil || req.Command != socks5.CommandConnect {
			return
		}
		upstream, dialErr := net.DialTimeout("tcp", req.Destination.String(), 2*time.Second)
		if dialErr != nil {
			return
		}
		defer upstream.Close()
		if writeErr := socks5.WriteResponse(conn, socks5.Response{
			ReplyCode: socks5.ReplyCodeSuccess,
			Bind:      M.SocksaddrFromNet(upstream.LocalAddr()),
		}); writeErr != nil {
			return
		}
		proxiedTarget <- req.Destination.String()
		var (
			copyWG    sync.WaitGroup
			reqBytes  atomic.Int64
			respBytes atomic.Int64
		)
		copyWG.Go(func() {
			n, _ := io.Copy(upstream, reader)
			reqBytes.Store(n)
			if tcpConn, ok := upstream.(*net.TCPConn); ok {
				_ = tcpConn.CloseWrite()
			}
		})
		n, _ := io.Copy(conn, upstream)
		respBytes.Store(n)
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
		copyWG.Wait()
		if reqBytes.Load() > 0 && respBytes.Load() > 0 {
			proxied.Store(true)
		}
	})

	client := NewHTTPClient().(*httpClient)
	defer client.Close()
	client.socksHandshakeTimeout = 80 * time.Millisecond
	client.TrySocks5(int32(proxyListener.Addr().(*net.TCPAddr).Port))

	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)

	destPath := filepath.Join(t.TempDir(), "download.bin")
	require.NoError(t, resp.WriteTo(destPath))
	data, err := os.ReadFile(destPath)
	require.NoError(t, err)
	require.Equal(t, "chunk-1-chunk-2", string(data))

	wg.Wait()
	require.True(t, proxied.Load(), "request must traverse SOCKS5 proxy rather than falling back to direct dial")
	select {
	case dest := <-proxiedTarget:
		require.Equal(t, targetServer.Listener.Addr().String(), dest)
	default:
		t.Fatal("missing proxied target record")
	}
}

func TestTrySocks5IgnoredForTunneledClient(t *testing.T) {
	t.Parallel()
	client := NewHTTPClient().(*httpClient)
	defer client.Close()

	sentinelErr := errors.New("tunneled dialer invoked")
	client.tunneled = true
	client.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, sentinelErr
	}
	client.TrySocks5(1080)

	_, err := client.transport.DialContext(t.Context(), "tcp", "example.com:443")
	require.ErrorIs(t, err, sentinelErr)
}

func TestHandshakeSocks5RespectsEarlierContextDeadline(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 32)
		_, _ = serverConn.Read(buf)
		// Stall until test finishes.
		_, _ = serverConn.Read(buf)
	})

	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := handshakeSocks5(ctx, clientConn, "example.com:443", 5*time.Second)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), time.Second)
	_ = clientConn.Close()
	_ = serverConn.Close()
	wg.Wait()
}
