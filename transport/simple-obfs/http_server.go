package obfs

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	httpObfsReadBufferSize  = 4096
	maxHTTPObfsHeaderBytes  = 16 * 1024
	maxHTTPObfsBodyBytes    = 64 * 1024
	maxHTTPObfsBodyWireRead = maxHTTPObfsBodyBytes*2 + httpObfsReadBufferSize
)

var (
	errHTTPObfsHeaderTooLarge = errors.New("simple-obfs HTTP request header too large")
	errHTTPObfsBodyTooLarge   = errors.New("simple-obfs HTTP request body too large")
)

type limitedConnReader struct {
	conn      net.Conn
	readTotal int64
	remaining int64
	limited   bool
	exceeded  bool
}

func (r *limitedConnReader) Read(p []byte) (int, error) {
	if !r.limited {
		return r.conn.Read(p)
	}
	if r.remaining <= 0 {
		r.exceeded = true
		return 0, io.ErrUnexpectedEOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.conn.Read(p)
	r.readTotal += int64(n)
	r.remaining -= int64(n)
	return n, err
}

type HTTPObfsServer struct {
	net.Conn
	buffer        []byte
	reader        *bufio.Reader
	firstRequest  bool
	firstResponse bool
	closeOnce     sync.Once
	closeErr      error
}

func (c *HTTPObfsServer) Read(p []byte) (int, error) {
	if len(c.buffer) > 0 {
		n := copy(p, c.buffer)
		c.buffer = c.buffer[n:]
		return n, nil
	}
	if c.firstRequest {
		limited := &limitedConnReader{
			conn:      c.Conn,
			remaining: maxHTTPObfsHeaderBytes + httpObfsReadBufferSize,
			limited:   true,
		}
		reader := bufio.NewReaderSize(limited, httpObfsReadBufferSize)
		request, err := http.ReadRequest(reader)
		if err != nil {
			if limited.exceeded {
				_ = c.Close()
				return 0, errHTTPObfsHeaderTooLarge
			}
			return 0, err
		}
		headerBytes := limited.readTotal - int64(reader.Buffered())
		if headerBytes > maxHTTPObfsHeaderBytes {
			_ = c.Close()
			return 0, errHTTPObfsHeaderTooLarge
		}
		if request.Method != http.MethodGet || request.Header.Get("Connection") != "Upgrade" {
			_ = c.Close()
			return 0, io.EOF
		}
		if request.ContentLength > maxHTTPObfsBodyBytes {
			_ = c.Close()
			return 0, errHTTPObfsBodyTooLarge
		}
		limited.remaining = maxHTTPObfsBodyWireRead
		body, err := io.ReadAll(io.LimitReader(request.Body, maxHTTPObfsBodyBytes+1))
		if err != nil {
			if limited.exceeded {
				_ = c.Close()
				return 0, errHTTPObfsBodyTooLarge
			}
			_ = c.Close()
			return 0, err
		}
		if int64(len(body)) > maxHTTPObfsBodyBytes {
			_ = c.Close()
			return 0, errHTTPObfsBodyTooLarge
		}
		limited.limited = false
		_ = request.Body.Close()
		c.reader = reader
		c.firstRequest = false
		if len(body) == 0 {
			return c.reader.Read(p)
		}
		n := copy(p, body)
		c.buffer = body[n:]
		return n, nil
	}
	return c.reader.Read(p)
}

func (c *HTTPObfsServer) Write(p []byte) (int, error) {
	if c.firstResponse {
		var random [16]byte
		_, _ = rand.Read(random[:])
		response := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nDate: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", time.Now().Format(time.RFC1123), base64.URLEncoding.EncodeToString(random[:]))
		if _, err := c.Conn.Write([]byte(response)); err != nil {
			return 0, err
		}
		c.firstResponse = false
	}
	return c.Conn.Write(p)
}

func (c *HTTPObfsServer) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *HTTPObfsServer) Upstream() any { return c.Conn }

func NewHTTPObfsServer(conn net.Conn) net.Conn {
	return &HTTPObfsServer{Conn: conn, firstRequest: true, firstResponse: true}
}
