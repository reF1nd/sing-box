package http

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/http2client"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

func (c *Client) initHTTP2(dialer tlsDialer, options ClientOptions) error {
	if c.tunnelMode != TunnelModeCloudflareWARP {
		header, err := http2client.NewHeader(buildRequestHeader(c.headers, c.authorization, false))
		if err != nil {
			return err
		}
		c.http2ConnectHeader = header
	}
	http2Options := options.HTTP2Options
	c.http2 = http2client.NewClient(http2client.Config{
		StreamReceiveWindow:        http2Options.StreamReceiveWindow.Value(),
		ConnectionReceiveWindow:    http2Options.ConnectionReceiveWindow.Value(),
		ConnectionRotationInterval: options.ConnectionRotationInterval,
		MaxConcurrentStreams:       http2Options.MaxConcurrentStreams,
		SendPingTimeout:            time.Duration(http2Options.KeepAlivePeriod),
		PingTimeout:                time.Duration(http2Options.IdleTimeout),
	}, func(ctx context.Context) (net.Conn, bool, error) {
		return c.dialHTTP2(ctx, dialer)
	})
	return nil
}

func (c *Client) dialHTTP2(ctx context.Context, dialer tlsDialer) (net.Conn, bool, error) {
	conn, err := dialer.DialTLSContext(ctx, c.server)
	if err != nil {
		if c.tunnelMode == TunnelModeCloudflareWARP {
			err = wrapWARPAuthError(err)
		}
		return nil, false, err
	}
	negotiatedProtocol := conn.ConnectionState().NegotiatedProtocol
	if negotiatedProtocol == "h2" || (c.tunnelMode == TunnelModeCloudflareWARP && negotiatedProtocol == "") {
		return conn, true, nil
	}
	if c.tunnelMode == TunnelModeCloudflareWARP {
		conn.Close()
		return nil, false, E.New("unexpected TLS ALPN for WARP HTTP/2: ", negotiatedProtocol)
	}
	if c.disableVersionFallback {
		conn.Close()
		return nil, false, ErrHTTP2Unsupported
	}
	c.http2Unsupported.Store(true)
	return conn, false, nil
}

func (c *Client) connectHTTP2(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	stream, fallback, err := c.openHTTP2(ctx, http2client.Request{
		Method:    http.MethodConnect,
		Authority: destination.String(),
		Header:    c.http2ConnectHeader,
	})
	if err != nil {
		return nil, err
	}
	if fallback != nil {
		return c.connectAndClose(ctx, fallback, destination)
	}
	return &clientTunnelConn{StreamConn: stream, remoteAddr: destination}, nil
}

func (c *Client) openHTTP2(ctx context.Context, request http2client.Request) (*http2client.StreamConn, net.Conn, error) {
	stream, fallback, err := c.http2.Open(ctx, request)
	if err != nil || fallback != nil {
		return nil, fallback, err
	}
	err = stream.WaitResponse(ctx)
	if err != nil {
		stream.Close()
		if status, ok := err.(http2client.StatusError); ok {
			if mapped := proxyStatusError(int(status)); mapped != nil {
				return nil, nil, mapped
			}
		}
		return nil, nil, err
	}
	return stream, nil, nil
}

// openHTTP2FastOpen returns once the peer's SETTINGS have been checked and
// the request HEADERS have been flushed onto the wire, keeping HTTP/1 fallback
// working for peers without extended CONNECT or HTTP/2 ALPN. The response is
// verified asynchronously under handshakeDeadline (when the caller context had
// a deadline) or handshakeTimeout starting once HEADERS are written.
func (c *Client) openHTTP2FastOpen(ctx context.Context, request http2client.Request, handshakeDeadline time.Time, handshakeTimeout time.Duration) (net.Conn, net.Conn, error) {
	request.NotifyHeadersWritten = true
	stream, fallback, err := c.http2.Open(ctx, request)
	if err != nil || fallback != nil {
		return nil, fallback, err
	}
	err = stream.WaitHeadersWritten(ctx)
	if err != nil {
		stream.Close()
		return nil, nil, err
	}
	fallbackTimeout := handshakeTimeout
	if fallbackTimeout <= 0 {
		fallbackTimeout = c.effectiveHandshakeTimeout()
	}
	remaining := fastOpenRemaining(ctx, handshakeDeadline, fallbackTimeout)
	if remaining <= 0 {
		stream.Close()
		return nil, nil, context.DeadlineExceeded
	}
	stream.SetResponseDeadline(time.Now().Add(remaining))
	return newHTTP2EarlyConn(stream), nil, nil
}

// http2EarlyConn is returned once the HTTP/2 CONNECT HEADERS are flushed,
// before the server's response arrives. Writes go out immediately; the
// response is verified asynchronously and checked on the first read.
type http2EarlyConn struct {
	*http2client.StreamConn
	ready        chan struct{}
	handshakeErr error
	closed       atomic.Bool
	readDeadline pipe.Deadline
}

func newHTTP2EarlyConn(stream *http2client.StreamConn) *http2EarlyConn {
	earlyConn := &http2EarlyConn{
		StreamConn:   stream,
		ready:        make(chan struct{}),
		readDeadline: pipe.MakeDeadline(),
	}
	go earlyConn.waitResponse()
	return earlyConn
}

func (c *http2EarlyConn) mapHandshakeError(err error) error {
	switch {
	case c.closed.Load():
		return net.ErrClosed
	case errors.Is(err, os.ErrDeadlineExceeded):
		return context.DeadlineExceeded
	default:
		if status, ok := err.(http2client.StatusError); ok {
			if mapped := proxyStatusError(int(status)); mapped != nil {
				return mapped
			}
		}
		return err
	}
}

func (c *http2EarlyConn) waitResponse() {
	defer close(c.ready)
	err := c.StreamConn.WaitResponse(context.Background())
	if err == nil {
		return
	}
	c.handshakeErr = c.mapHandshakeError(err)
	_ = c.StreamConn.Close()
}

func (c *http2EarlyConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	select {
	case <-c.ready:
		if c.handshakeErr != nil {
			return 0, c.handshakeErr
		}
	default:
	}
	n, err := c.StreamConn.Write(p)
	if err == nil {
		return n, nil
	}
	if c.closed.Load() {
		return n, net.ErrClosed
	}
	select {
	case <-c.ready:
		if c.handshakeErr != nil {
			return n, c.handshakeErr
		}
	default:
	}
	if respErr, done := c.StreamConn.ResponseErr(); done && respErr != nil {
		return n, c.mapHandshakeError(respErr)
	}
	return n, err
}

func (c *http2EarlyConn) Read(p []byte) (int, error) {
	select {
	case <-c.ready:
	default:
		deadline := c.readDeadline.Wait()
		select {
		case <-c.ready:
		case <-deadline:
			return 0, os.ErrDeadlineExceeded
		}
	}
	if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	return c.StreamConn.Read(p)
}

func (c *http2EarlyConn) Close() error {
	c.closed.Store(true)
	err := c.StreamConn.Close()
	c.readDeadline.Set(time.Time{})
	return err
}

func (c *http2EarlyConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return c.StreamConn.SetDeadline(t)
}

func (c *http2EarlyConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return c.StreamConn.SetReadDeadline(t)
}

func (c *Client) connectAndClose(ctx context.Context, conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	result, err := c.connect(ctx, conn, destination)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return result, nil
}

type clientTunnelConn struct {
	*http2client.StreamConn
	remoteAddr net.Addr
}

func (c *clientTunnelConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *clientTunnelConn) Upstream() any {
	return c.StreamConn
}
