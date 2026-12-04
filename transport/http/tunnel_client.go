package http

import (
	std_bufio "bufio"
	"context"
	stdTLS "crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/http2client"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http/httpguts"
)

const (
	handshakePending int32 = iota
	handshakeSucceeded
	handshakeFailed
	handshakeTimedOut
	handshakeClosed
)

type ClientTunnelRequest struct {
	protocol            string
	url                 *url.URL
	http2PlainConnect   bool
	originAuthorization bool
	// fastOpen returns the tunnel once the request is sent, before the response
	// arrives. The response is verified asynchronously under handshakeDeadline
	// (if the caller context had a deadline) or handshakeTimeout (starting once
	// the request is sent) and checked on the first read.
	fastOpen          bool
	handshakeDeadline time.Time
	handshakeTimeout  time.Duration
}

func NewClientTunnelRequest(protocol string, path string, http2ConnectMode string) (*ClientTunnelRequest, error) {
	if !httpguts.ValidHeaderFieldName(protocol) {
		return nil, E.New("invalid tunnel protocol: ", protocol)
	}
	switch http2ConnectMode {
	case "", "extended", "plain":
	default:
		return nil, E.New("unknown HTTP/2 CONNECT mode: ", http2ConnectMode)
	}
	requestURL, err := url.ParseRequestURI(path)
	if err != nil {
		return nil, E.Cause(err, "parse tunnel path")
	}
	return &ClientTunnelRequest{
		protocol:            protocol,
		url:                 &url.URL{Path: requestURL.Path, RawPath: requestURL.RawPath, RawQuery: requestURL.RawQuery},
		http2PlainConnect:   http2ConnectMode == "plain",
		originAuthorization: true,
	}, nil
}

func (c *Client) OpenTunnel(ctx context.Context, request *ClientTunnelRequest) (io.ReadWriteCloser, error) {
	conn, stream, err := c.openTunnel(ctx, request)
	if err != nil {
		return nil, err
	}
	if stream != nil {
		return stream, nil
	}
	return conn, nil
}

func (c *Client) openTunnel(ctx context.Context, request *ClientTunnelRequest) (net.Conn, DatagramStream, error) {
	if request.fastOpen {
		requestCopy := *request
		if requestCopy.handshakeDeadline.IsZero() {
			if deadline, ok := ctx.Deadline(); ok {
				requestCopy.handshakeDeadline = deadline
			}
		}
		if requestCopy.handshakeTimeout <= 0 {
			requestCopy.handshakeTimeout = c.effectiveHandshakeTimeout()
		}
		request = &requestCopy
	}
	if c.http3Available() && (c.tunnelMode == TunnelModeCloudflareWARP || !c.http3ExtendedConnectUnsupported.Load()) {
		resetGen := c.http3ResetGeneration()
		attemptCtx, cancel := c.http3AttemptContext(ctx)
		stream, err := c.http3.OpenTunnel(attemptCtx, request)
		err = http3AttemptError(ctx, attemptCtx, err)
		cancel()
		if err == nil {
			c.clearHTTP3Broken()
			return nil, stream, nil
		}
		if c.disableVersionFallback {
			return nil, nil, err
		}
		if errors.Is(err, errHTTP3ExtendedConnectUnsupported) {
			c.markHTTP3ExtendedConnectUnsupportedForGen(resetGen)
		} else if errors.Is(err, ErrHTTP3Unavailable) {
			c.markHTTP3BrokenForGen(resetGen)
		} else {
			return nil, nil, err
		}
	}
	if c.tunnelMode == TunnelModeCloudflareWARP {
		if c.http2 == nil {
			return nil, nil, E.New("WARP HTTP/2 requires TLS")
		}
		session, conn, err := c.http2.Acquire(ctx)
		if err != nil {
			return nil, nil, err
		}
		if session == nil {
			if conn != nil {
				conn.Close()
			}
			return nil, nil, ErrHTTP2Unsupported
		}
		streamConn, connectErr := c.openTunnelHTTP2(ctx, session, request)
		if connectErr != nil {
			return nil, nil, connectErr
		}
		return streamConn, nil, nil
	}
	http2Available := c.http2 != nil && !c.http2Unsupported.Load()
	if http2Available && !request.http2PlainConnect {
		if !extendedConnectAvailable && c.disableVersionFallback {
			return nil, nil, errExtendedConnectUnavailable
		}
		http2Available = extendedConnectAvailable && !c.http2ExtendedConnectUnsupported.Load()
	}
	if http2Available {
		session, conn, err := c.http2.Acquire(ctx)
		if err != nil {
			return nil, nil, err
		}
		if session != nil {
			streamConn, connectErr := c.openTunnelHTTP2(ctx, session, request)
			if connectErr == nil {
				return streamConn, nil, nil
			}
			if !errors.Is(connectErr, errExtendedConnectUnsupported) || c.disableVersionFallback {
				return nil, nil, connectErr
			}
			c.http2ExtendedConnectUnsupported.Store(true)
		} else if c.disableVersionFallback {
			conn.Close()
			return nil, nil, ErrHTTP2Unsupported
		} else {
			return c.openTunnelHTTP1AndClose(ctx, conn, request)
		}
	}
	conn, err := c.http1Dialer.DialContext(ctx, N.NetworkTCP, c.server)
	if err != nil {
		return nil, nil, err
	}
	return c.openTunnelHTTP1AndClose(ctx, conn, request)
}

func (c *Client) openTunnelHTTP1AndClose(ctx context.Context, conn net.Conn, request *ClientTunnelRequest) (net.Conn, DatagramStream, error) {
	tunnelConn, err := c.openTunnelHTTP1(ctx, conn, request)
	if err != nil {
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	return tunnelConn, nil, nil
}

func (c *Client) openTunnelHTTP1(ctx context.Context, conn net.Conn, request *ClientTunnelRequest) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stop()
	httpRequest := &http.Request{
		Method: http.MethodGet,
		URL:    request.url,
		Host:   c.authority(),
		Header: buildRequestHeader(c.headers, c.authorization, request.originAuthorization),
	}
	httpRequest.Header.Set("Connection", "Upgrade")
	httpRequest.Header.Set("Upgrade", request.protocol)
	httpRequest.Header.Set("Capsule-Protocol", "?1")
	err := httpRequest.Write(conn)
	if err != nil {
		return nil, E.Cause(err, "write request")
	}
	if request.fastOpen {
		if !stop() {
			return nil, ctx.Err()
		}
		fallback := request.handshakeTimeout
		if fallback <= 0 {
			fallback = c.effectiveHandshakeTimeout()
		}
		remaining := fastOpenRemaining(ctx, request.handshakeDeadline, fallback)
		if remaining <= 0 {
			return nil, context.DeadlineExceeded
		}
		return newHTTP1EarlyConn(conn, httpRequest, request.protocol, remaining), nil
	}
	reader := std_bufio.NewReader(conn)
	err = readUpgradeResponse(reader, httpRequest, request.protocol)
	if err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if reader.Buffered() > 0 {
		buffer := buf.NewSize(reader.Buffered())
		_, err = buffer.ReadFullFrom(reader, buffer.FreeLen())
		if err != nil {
			buffer.Release()
			return nil, err
		}
		return bufio.NewCachedConn(conn, buffer), nil
	}
	return conn, nil
}

func readUpgradeResponse(reader *std_bufio.Reader, request *http.Request, protocol string) error {
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return E.Cause(err, "read response")
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return statusError(response)
	}
	if !strings.EqualFold(response.Header.Get("Upgrade"), protocol) {
		return E.New("unexpected upgrade protocol: ", response.Header.Get("Upgrade"))
	}
	return nil
}

// http1EarlyConn is returned before the upgrade response arrives.
// Writes go out immediately; the response is verified asynchronously
// under the handshake timeout and checked on the first read.
type http1EarlyConn struct {
	net.Conn
	reader         *std_bufio.Reader
	ready          chan struct{}
	handshakeErr   error
	handshakeState atomic.Int32
	handshakeTimer *time.Timer
	closeOnce      sync.Once
	closeErr       error
}

func newHTTP1EarlyConn(conn net.Conn, request *http.Request, protocol string, timeout time.Duration) *http1EarlyConn {
	earlyConn := &http1EarlyConn{
		Conn:   conn,
		reader: std_bufio.NewReader(conn),
		ready:  make(chan struct{}),
	}
	earlyConn.handshakeTimer = time.AfterFunc(timeout, func() {
		if earlyConn.handshakeState.CompareAndSwap(handshakePending, handshakeTimedOut) {
			_ = earlyConn.closeConn()
		}
	})
	go earlyConn.readResponse(request, protocol)
	return earlyConn
}

func (c *http1EarlyConn) closeConn() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *http1EarlyConn) readResponse(request *http.Request, protocol string) {
	defer close(c.ready)
	err := readUpgradeResponse(c.reader, request, protocol)
	c.handshakeTimer.Stop()
	if err != nil {
		switch c.handshakeState.Load() {
		case handshakeTimedOut:
			c.handshakeErr = context.DeadlineExceeded
		case handshakeClosed:
			c.handshakeErr = net.ErrClosed
		default:
			c.handshakeState.CompareAndSwap(handshakePending, handshakeFailed)
			c.handshakeErr = err
		}
		_ = c.closeConn()
		return
	}
	if !c.handshakeState.CompareAndSwap(handshakePending, handshakeSucceeded) {
		if c.handshakeState.Load() == handshakeTimedOut {
			c.handshakeErr = context.DeadlineExceeded
		} else {
			c.handshakeErr = net.ErrClosed
		}
		_ = c.closeConn()
	}
}

func (c *http1EarlyConn) Read(p []byte) (int, error) {
	<-c.ready
	if c.handshakeErr != nil {
		return 0, c.handshakeErr
	}
	return c.reader.Read(p)
}

func (c *http1EarlyConn) Close() error {
	c.handshakeState.CompareAndSwap(handshakePending, handshakeClosed)
	c.handshakeTimer.Stop()
	return c.closeConn()
}

func (c *http1EarlyConn) SetDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *http1EarlyConn) SetReadDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *http1EarlyConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *Client) openTunnelHTTP2(ctx context.Context, session *http2client.Session, request *ClientTunnelRequest) (net.Conn, error) {
	warpMode := c.tunnelMode == TunnelModeCloudflareWARP
	var header http.Header
	if warpMode {
		header = buildRequestHeader(c.headers, "", false)
		header.Del(":protocol")
		header.Del("Capsule-Protocol")
		header.Set("cf-connect-proto", request.protocol)
		header.Set("pq-enabled", "false")
	} else {
		header = buildRequestHeader(c.headers, c.authorization, request.originAuthorization)
	}
	httpRequest := &http.Request{
		Method: http.MethodConnect,
		Host:   c.authority(),
		Header: header,
	}
	if warpMode || request.http2PlainConnect {
		httpRequest.Host = parseAuthority(httpRequest.Host, 443).String()
		httpRequest.URL = &url.URL{Host: httpRequest.Host}
	} else {
		requestURL := *request.url
		requestURL.Scheme = "https"
		requestURL.Host = httpRequest.Host
		httpRequest.URL = &requestURL
		httpRequest.Header.Set(":protocol", request.protocol)
		httpRequest.Header.Set("Capsule-Protocol", "?1")
	}
	var (
		streamConn *http2client.StreamConn
		err        error
	)
	if request.fastOpen {
		streamConn, err = c.roundTripHTTP2FastOpen(ctx, session, httpRequest, request.handshakeDeadline, request.handshakeTimeout)
	} else {
		streamConn, err = roundTripHTTP2(ctx, session, httpRequest)
	}
	if err != nil {
		if warpMode {
			return nil, wrapWARPAuthError(err)
		}
		return nil, err
	}
	if warpMode {
		return newClientTunnelConn(streamConn, c.server), nil
	}
	return streamConn, nil
}

const warpAccessDeniedMessage = "WARP authentication rejected (tls: access denied): check that warp.private_key is enrolled for this Consumer/Zero Trust registration and tls.server_name matches"

var errWARPAuthRejected = E.New(warpAccessDeniedMessage)

func wrapWARPAuthError(err error) error {
	if err == nil {
		return nil
	}
	if alertErr, ok := errors.AsType[stdTLS.AlertError](err); ok && alertErr == 49 {
		return E.Cause1(errWARPAuthRejected, err)
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "remote error" && opErr.Err != nil && strings.Contains(opErr.Err.Error(), "tls: access denied") {
		return E.Cause1(errWARPAuthRejected, err)
	}
	return err
}

func (c *Client) authority() string {
	if c.host != "" {
		return c.host
	}
	if c.authorityOverride != "" {
		return c.authorityOverride
	}
	return c.server.String()
}
