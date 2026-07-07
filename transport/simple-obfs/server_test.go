package obfs

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testObfsLoopback(t *testing.T, client net.Conn, server net.Conn) {
	t.Helper()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	request := []byte("client payload")
	response := []byte("server payload")
	writeResult := make(chan error, 1)
	go func() {
		_, err := client.Write(request)
		writeResult <- err
	}()
	receivedRequest := make([]byte, len(request))
	_, err := io.ReadFull(server, receivedRequest)
	require.NoError(t, err)
	require.NoError(t, <-writeResult)
	require.Equal(t, request, receivedRequest)
	go func() {
		_, err := server.Write(response)
		writeResult <- err
	}()
	receivedResponse := make([]byte, len(response))
	_, err = io.ReadFull(client, receivedResponse)
	require.NoError(t, err)
	require.NoError(t, <-writeResult)
	require.Equal(t, response, receivedResponse)
}

func TestHTTPObfsServerLoopback(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	testObfsLoopback(t, NewHTTPObfs(clientConn, "example.com", "80"), NewHTTPObfsServer(serverConn))
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
	closes atomic.Int32
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestHTTPObfsServerCloseIdempotentOnReject(t *testing.T) {
	t.Parallel()
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	tracked := &closeTrackingConn{Conn: serverConn}
	server := NewHTTPObfsServer(tracked)
	go func() {
		_, _ = clientConn.Write([]byte("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1048576\r\n\r\n"))
	}()
	require.NoError(t, serverConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err := server.Read(make([]byte, 64))
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, int32(1), tracked.closes.Load())
	// Subsequent Close() (e.g. from network.CloseOnHandshakeFailure) must be idempotent.
	_ = server.Close()
	_ = server.Close()
	require.Equal(t, int32(1), tracked.closes.Load())
}

func TestHTTPObfsServerSegmentedAndPostHandshakeStream(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	defer serverConn.Close()

	client := NewHTTPObfs(clientConn, "example.com", "80")
	server := NewHTTPObfsServer(serverConn)

	firstPayload := bytes.Repeat([]byte("A"), 1024)
	// Post-handshake payload larger than maxHTTPObfsBodyBytes to verify limit is lifted after first request.
	secondPayload := bytes.Repeat([]byte("B"), maxHTTPObfsBodyBytes+16*1024)

	writeErr := make(chan error, 1)
	go func() {
		if _, err := client.Write(firstPayload); err != nil {
			writeErr <- err
			return
		}
		_, err := client.Write(secondPayload)
		writeErr <- err
	}()

	// Read in small segments to exercise c.buffer draining and subsequent reader passthrough.
	want := append(append([]byte(nil), firstPayload...), secondPayload...)
	got := make([]byte, 0, len(want))
	chunk := make([]byte, 137)
	for len(got) < len(want) {
		n, err := server.Read(chunk)
		require.NoError(t, err)
		got = append(got, chunk[:n]...)
	}
	require.NoError(t, <-writeErr)
	require.Equal(t, want, got)
}

func TestHTTPObfsServerUpgradeWithoutContentLength(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	defer serverConn.Close()

	server := NewHTTPObfsServer(serverConn)
	rawPayload := []byte("raw-stream-after-upgrade")
	rawReq := "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" + string(rawPayload)
	go func() {
		_, _ = clientConn.Write([]byte(rawReq))
	}()

	buf := make([]byte, len(rawPayload))
	n, err := io.ReadFull(server, buf)
	require.NoError(t, err)
	require.Equal(t, len(rawPayload), n)
	require.Equal(t, rawPayload, buf)
}

func TestHTTPObfsServerRejectsOversizedHeader(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	tracked := &closeTrackingConn{Conn: serverConn}
	defer tracked.Close()

	server := NewHTTPObfsServer(tracked)
	go func() {
		_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Pad: "))
		_, _ = clientConn.Write([]byte(strings.Repeat("x", maxHTTPObfsHeaderBytes+4096)))
		_, _ = clientConn.Write([]byte("\r\n\r\n"))
	}()

	buf := make([]byte, 64)
	_, err := server.Read(buf)
	require.ErrorIs(t, err, errHTTPObfsHeaderTooLarge)
	require.True(t, tracked.closed.Load())
}

func TestHTTPObfsServerRejectsOversizedContentLength(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	tracked := &closeTrackingConn{Conn: serverConn}
	defer tracked.Close()

	server := NewHTTPObfsServer(tracked)
	go func() {
		// Deliberately do NOT send body bytes; server must reject immediately from Content-Length without blocking/draining.
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: %d\r\n\r\n", maxHTTPObfsBodyBytes+1)
		_, _ = clientConn.Write([]byte(req))
	}()

	require.NoError(t, serverConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	_, err := server.Read(buf)
	require.ErrorIs(t, err, errHTTPObfsBodyTooLarge)
	require.True(t, tracked.closed.Load())
}

func TestHTTPObfsServerRejectsOversizedChunkedBody(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	defer clientConn.Close()
	tracked := &closeTrackingConn{Conn: serverConn}
	defer tracked.Close()

	server := NewHTTPObfsServer(tracked)
	go func() {
		_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\n\r\n"))
		chunkData := strings.Repeat("z", 4096)
		chunkFrame := fmt.Sprintf("%x\r\n%s\r\n", len(chunkData), chunkData)
		for range (maxHTTPObfsBodyBytes / 4096) + 4 {
			if _, err := clientConn.Write([]byte(chunkFrame)); err != nil {
				return
			}
		}
		_, _ = clientConn.Write([]byte("0\r\n\r\n"))
	}()

	require.NoError(t, serverConn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	_, err := server.Read(buf)
	require.ErrorIs(t, err, errHTTPObfsBodyTooLarge)
	require.True(t, tracked.closed.Load())
}

func TestHTTPObfsServerPrematureEOFAndInvalidMethod(t *testing.T) {
	t.Run("premature_eof_in_body", func(t *testing.T) {
		clientConn, serverConn := tcpPair(t)
		tracked := &closeTrackingConn{Conn: serverConn}
		defer tracked.Close()
		server := NewHTTPObfsServer(tracked)
		go func() {
			_, _ = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 100\r\n\r\nshort"))
			_ = clientConn.Close()
		}()
		_, err := server.Read(make([]byte, 64))
		require.Error(t, err)
		require.True(t, tracked.closed.Load())
	})

	t.Run("non_upgrade_request", func(t *testing.T) {
		clientConn, serverConn := tcpPair(t)
		defer clientConn.Close()
		tracked := &closeTrackingConn{Conn: serverConn}
		defer tracked.Close()
		server := NewHTTPObfsServer(tracked)
		go func() {
			_, _ = clientConn.Write([]byte("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1048576\r\n\r\n"))
		}()
		require.NoError(t, serverConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, err := server.Read(make([]byte, 64))
		require.ErrorIs(t, err, io.EOF)
		require.True(t, tracked.closed.Load())
	})
}

func TestTLSObfsServerLoopback(t *testing.T) {
	clientConn, serverConn := tcpPair(t)
	testObfsLoopback(t, NewTLSObfs(clientConn, "example.com"), NewTLSObfsServer(serverConn))
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	return client, <-accepted
}
