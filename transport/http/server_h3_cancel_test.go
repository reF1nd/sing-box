//go:build with_quic

package http

import (
	"bytes"
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	stdHTTP "net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/listener"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type testH3TLSServerConfig struct {
	config *stdTLS.Config
}

func (c *testH3TLSServerConfig) ServerName() string               { return "" }
func (c *testH3TLSServerConfig) SetServerName(string)             {}
func (c *testH3TLSServerConfig) NextProtos() []string             { return c.config.NextProtos }
func (c *testH3TLSServerConfig) SetNextProtos(nextProto []string) { c.config.NextProtos = nextProto }
func (c *testH3TLSServerConfig) Config() (*stdTLS.Config, error)  { return c.config, nil }
func (c *testH3TLSServerConfig) STDConfig() (*stdTLS.Config, error) {
	return c.config, nil
}
func (c *testH3TLSServerConfig) Clone() boxTLS.Config { return c }
func (c *testH3TLSServerConfig) Start() error         { return nil }
func (c *testH3TLSServerConfig) Close() error         { return nil }
func (c *testH3TLSServerConfig) Client(conn net.Conn) (boxTLS.Conn, error) {
	return stdTLS.Client(conn, c.config), nil
}
func (c *testH3TLSServerConfig) Server(conn net.Conn) (boxTLS.Conn, error) {
	return stdTLS.Server(conn, c.config), nil
}
func (c *testH3TLSServerConfig) HandshakeTimeout() time.Duration   { return 0 }
func (c *testH3TLSServerConfig) SetHandshakeTimeout(time.Duration) {}

func countGoroutineStacksMatching(pattern string) int {
	needle := []byte(pattern)
	buf := make([]byte, 64<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	return bytes.Count(buf, needle)
}

func waitForGoroutineStackCount(t *testing.T, pattern string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if countGoroutineStacksMatching(pattern) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for goroutine stack count %q == %d (last=%d)", pattern, want, countGoroutineStacksMatching(pattern))
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestHTTP3ServerShutdownClosesIdleAndActiveConnections(t *testing.T) {
	const (
		h3HandleConnFrame    = "http3.(*Server).handleConn("
		h3ServeListenerFrame = "http3.(*Server).ServeListener("
	)
	require.Equal(t, 0, countGoroutineStacksMatching(h3HandleConnFrame))

	certServer := httptest.NewTLSServer(nil)
	serverTLS := certServer.TLS.Clone()
	certServer.Close()

	ctx := t.Context()
	logger := log.NewNOPFactory().Logger()
	l := listener.New(listener.Options{
		Context: ctx,
		Logger:  logger,
		Network: []string{N.NetworkUDP},
		Listen: option.ListenOptions{
			Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
			ListenPort: 0,
		},
		DisableLog: true,
	})

	srv := NewServer(ServerOptions{
		Logger: logger,
		HTTP1:  false,
		HTTP2:  false,
		UDP:    true,
	})

	streamStarted := make(chan struct{})
	streamExited := make(chan struct{})
	handler := &testHTTPHandler{
		tcpFn: func(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
			close(streamStarted)
			go func() {
				defer close(streamExited)
				defer func() {
					_ = conn.Close()
					if onClose != nil {
						onClose(nil)
					}
				}()
				_, _ = io.Copy(io.Discard, conn)
			}()
		},
	}

	h3Closer, err := srv.ListenHTTP3(ctx, logger, l, handler, &testH3TLSServerConfig{config: serverTLS}, option.QUICOptions{}, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = h3Closer.Close()
		_ = l.Close()
	})
	addr := l.UDPConn().LocalAddr().String()
	waitForGoroutineStackCount(t, h3ServeListenerFrame, 1, 2*time.Second)

	// 1. Idle HTTP/3 QUIC connection (no request sent). Verify the server actually
	// accepted it and entered http3.(*Server).handleConn before continuing.
	idleConn, err := quic.DialAddr(ctx, addr, &stdTLS.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = idleConn.CloseWithError(0, "") })
	waitForGoroutineStackCount(t, h3HandleConnFrame, 1, 2*time.Second)

	// 2. Active HTTP/3 CONNECT stream blocked in handler.
	tr := &http3.Transport{
		TLSClientConfig: &stdTLS.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{http3.NextProtoH3},
		},
		QUICConfig: &quic.Config{EnableDatagrams: true},
	}
	t.Cleanup(func() { _ = tr.Close() })

	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pw.Close()
		_ = pr.Close()
	})
	req, err := stdHTTP.NewRequestWithContext(ctx, stdHTTP.MethodConnect, "https://"+addr, pr)
	require.NoError(t, err)
	req.Host = "example.com:443"
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, stdHTTP.StatusOK, resp.StatusCode)
	t.Cleanup(func() { _ = resp.Body.Close() })

	select {
	case <-streamStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/3 CONNECT handler did not start")
	}
	waitForGoroutineStackCount(t, h3HandleConnFrame, 2, 2*time.Second)

	// Close the HTTP/3 listener closer exactly as inbound Scope.Close() does,
	// while keeping both client idleConn and tr open until after assertions complete.
	start := time.Now()
	require.NoError(t, h3Closer.Close())

	select {
	case <-streamExited:
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP/3 CONNECT handler did not exit after listener close")
	}
	// Verify BOTH idle and active server-side http3.(*Server).handleConn goroutines
	// AND ServeListener itself exit BEFORE t.Cleanup closes idleConn or tr.
	waitForGoroutineStackCount(t, h3HandleConnFrame, 0, 3*time.Second)
	waitForGoroutineStackCount(t, h3ServeListenerFrame, 0, 3*time.Second)
	require.Less(t, time.Since(start), 3*time.Second)
}
