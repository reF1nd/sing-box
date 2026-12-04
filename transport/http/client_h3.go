//go:build with_quic

package http

import (
	"context"
	stdTLS "crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/httpclient"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

func init() {
	NewHTTP3Client = newHTTP3Client
}

const (
	warpConnectionIDLength      = 20
	settingH3DatagramDraft00    = 0x276
	quicAlertAccessDeniedCode   = 0x100 + 49
	warpHTTP3MaxConnectAttempts = 2
)

type http3ClientImpl struct {
	dialer            N.Dialer
	tlsConfig         aTLS.Config
	server            M.Socksaddr
	authority         string
	headers           http.Header
	authorization     string
	quicConfig        *quic.Config
	congestionControl option.H3CongestionControl
	warpMode          bool
	allowFallback     bool
	rotationInterval  time.Duration
	transport         *http3.Transport
	readResponse      func(*http3.RequestStream) (*http.Response, error)
	closeIdle         *atomic.Bool
	access            sync.Mutex
	conn              *http3Conn
	draining          map[*http3Conn]struct{}
	dial              *dialOffer
}

type http3Conn struct {
	*http3.ClientConn
	streams  int
	rotateAt time.Time
}

func newHTTP3Client(options ClientOptions, authorization string, closeIdle *atomic.Bool) (http3Client, error) {
	if options.TLSConfig == nil {
		return nil, E.New("HTTP/3 requires TLS")
	}
	dialer := options.RawDialer
	if dialer == nil {
		dialer = N.SystemDialer
	}
	quicConfig := qtls.ConfigWithGSO(httpclient.NewQUICConfig(options.HTTP3Options), dialer)
	quicConfig.EnableDatagrams = true
	headers := options.Headers.Clone()
	authority := options.Server.String()
	if options.Authority != "" {
		authority = options.Authority
	}
	if headers != nil {
		if host := headers.Get("Host"); host != "" {
			authority = host
		}
		headers.Del("Host")
	}
	warpMode := options.TunnelMode == TunnelModeCloudflareWARP
	h3Transport := &http3.Transport{EnableDatagrams: true, DisableCompression: true}
	if warpMode {
		h3Transport.DisableExtendedConnectCheck = true
		h3Transport.AdditionalSettings = map[uint64]uint64{
			settingH3DatagramDraft00: 1,
		}
	}
	return &http3ClientImpl{
		dialer:            dialer,
		tlsConfig:         options.TLSConfig,
		server:            options.Server,
		authority:         authority,
		headers:           headers,
		authorization:     authorization,
		quicConfig:        quicConfig,
		congestionControl: options.H3CongestionControl,
		warpMode:          warpMode,
		allowFallback:     !options.DisableVersionFallback,
		rotationInterval:  options.ConnectionRotationInterval,
		transport:         h3Transport,
		closeIdle:         closeIdle,
	}, nil
}

func (c *http3ClientImpl) acquire(ctx context.Context) (*http3Conn, error) {
	for {
		c.access.Lock()
		if conn := c.conn; conn != nil && conn.Context().Err() == nil {
			if conn.rotateAt.IsZero() || time.Now().Before(conn.rotateAt) {
				conn.streams++
				c.access.Unlock()
				return conn, nil
			}
			c.retire()
		}
		offer := c.dial
		if offer == nil {
			offer = &dialOffer{done: make(chan struct{})}
			c.dial = offer
			c.access.Unlock()
			return c.dialConn(ctx, offer)
		}
		c.access.Unlock()
		select {
		case <-offer.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if offer.err != nil {
			return nil, offer.err
		}
	}
}

func (c *http3ClientImpl) dialConn(ctx context.Context, offer *dialOffer) (*http3Conn, error) {
	var quicConn *quic.Conn
	rawConn, err := c.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, c.server)
	if err == nil {
		dialOptions := qtls.DialOptions{Early: !c.warpMode}
		if c.warpMode {
			dialOptions.ConnectionIDLength = warpConnectionIDLength
		}
		quicConn, err = qtls.DialWithOptions(ctx, rawConn, c.tlsConfig, c.quicConfig, nil, dialOptions)
		if err != nil {
			rawConn.Close()
		} else {
			negotiatedProtocol := quicConn.ConnectionState().TLS.NegotiatedProtocol
			if c.warpMode && negotiatedProtocol != http3.NextProtoH3 {
				quicConn.CloseWithError(0, "")
				rawConn.Close()
				err = E.New("unexpected TLS ALPN for WARP HTTP/3: ", negotiatedProtocol)
			} else {
				applyH3Congestion(ctx, quicConn, c.congestionControl, false)
				context.AfterFunc(quicConn.Context(), func() {
					rawConn.Close()
				})
			}
		}
	}
	c.access.Lock()
	defer c.access.Unlock()
	defer close(offer.done)
	current := c.dial == offer
	if current {
		c.dial = nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.warpMode {
			err = wrapWARPQUICAuthError(err)
		}
		err = wrapHTTP3Error(err)
		offer.err = err
		return nil, err
	}
	if !current {
		quicConn.CloseWithError(0, "")
		return nil, net.ErrClosed
	}
	c.conn = &http3Conn{ClientConn: c.transport.NewClientConn(quicConn), streams: 1}
	if c.rotationInterval > 0 {
		c.conn.rotateAt = time.Now().Add(c.rotationInterval)
	}
	return c.conn, nil
}

func (c *http3ClientImpl) retire() {
	conn := c.conn
	c.conn = nil
	if conn.streams == 0 {
		conn.CloseWithError(0, "")
		return
	}
	if c.draining == nil {
		c.draining = make(map[*http3Conn]struct{})
	}
	c.draining[conn] = struct{}{}
}

func (c *http3ClientImpl) release(conn *http3Conn, keepSession bool) {
	c.access.Lock()
	defer c.access.Unlock()
	conn.streams--
	if conn.streams != 0 {
		return
	}
	if conn != c.conn {
		delete(c.draining, conn)
		conn.CloseWithError(0, "")
	} else if !keepSession && c.closeIdle.Load() {
		c.retire()
	}
}

func (c *http3ClientImpl) openRequestStream(ctx context.Context, extendedConnect bool, keepSession bool) (*http3Conn, *http3.RequestStream, error) {
	for retry := true; ; retry = false {
		conn, err := c.acquire(ctx)
		if err != nil {
			return nil, nil, err
		}
		discard := false
		if extendedConnect {
			select {
			case <-conn.ReceivedSettings():
				settings := conn.Settings()
				if c.warpMode {
					if !settings.EnableDatagrams {
						err = E.Cause1(ErrHTTP3Unavailable, E.New("server does not support HTTP/3 datagrams"))
						discard = true
					}
				} else if !settings.EnableExtendedConnect {
					err = errHTTP3ExtendedConnectUnsupported
				}
			case <-conn.Context().Done():
				cause := context.Cause(conn.Context())
				if c.warpMode {
					cause = wrapWARPQUICAuthError(cause)
				}
				err = wrapHTTP3Error(cause)
			case <-ctx.Done():
				err = E.Cause(ctx.Err(), "wait for HTTP/3 SETTINGS")
				if c.warpMode {
					discard = true
				}
			}
		}
		if err == nil {
			var stream *http3.RequestStream
			stream, err = conn.OpenRequestStream(ctx)
			if err == nil {
				return conn, stream, nil
			}
			if retry && errors.Is(err, http3.ErrNoMoreStreams) {
				c.access.Lock()
				if c.conn == conn {
					c.retire()
				}
				c.access.Unlock()
				c.release(conn, keepSession)
				continue
			}
			if ctx.Err() != nil {
				err = ctx.Err()
			} else {
				if c.warpMode {
					err = wrapWARPQUICAuthError(err)
				}
				err = wrapHTTP3Error(err)
			}
		}
		if discard {
			c.discardConn(conn)
		}
		c.release(conn, keepSession)
		return nil, nil, err
	}
}

func (c *http3ClientImpl) discardConn(conn *http3Conn) {
	c.access.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	delete(c.draining, conn)
	c.access.Unlock()
	_ = conn.CloseWithError(0, "")
}

func isQUICProtocolViolation(err error) bool {
	transportErr, ok := errors.AsType[*quic.TransportError](err)
	return ok && transportErr.ErrorCode == quic.ProtocolViolation
}

func wrapWARPQUICAuthError(err error) error {
	if err == nil {
		return nil
	}
	if transportErr, ok := errors.AsType[*quic.TransportError](err); ok && transportErr.ErrorCode == quicAlertAccessDeniedCode {
		return E.Cause1(errWARPAuthRejected, err)
	}
	return wrapWARPAuthError(err)
}

// openStream sends the request after opening a request stream (and waiting for the
// peer's SETTINGS when extendedConnect is set). Unless fastOpen is set, it also
// waits for a successful response; with fastOpen the caller reads it.
func (c *http3ClientImpl) openStream(ctx context.Context, request *http.Request, extendedConnect bool, keepSession bool, fastOpen bool) (*http3.RequestStream, *http3Conn, error) {
	maxAttempts := 1
	if c.warpMode && extendedConnect && !fastOpen {
		maxAttempts = warpHTTP3MaxConnectAttempts
	}
	var openDeadline time.Time
	if c.allowFallback {
		timeout := C.TCPConnectTimeout
		if deadline, ok := ctx.Deadline(); ok {
			timeout = min(timeout, time.Until(deadline)/2)
		}
		openDeadline = time.Now().Add(timeout)
	}
	for attempt := range maxAttempts {
		openCtx := ctx
		var cancel context.CancelFunc
		if !openDeadline.IsZero() {
			openCtx, cancel = context.WithDeadline(ctx, openDeadline)
		}
		conn, stream, err := c.openRequestStream(openCtx, extendedConnect, keepSession)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if openCtx.Err() == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded) {
				err = E.Cause1(ErrHTTP3Unavailable, err)
			}
			return nil, nil, err
		}
		stop := context.AfterFunc(ctx, func() {
			stream.CancelRead(0)
			stream.CancelWrite(0)
		})
		var (
			response    *http.Response
			readStarted bool
		)
		err = stream.SendRequestHeader(request)
		if err == nil && !fastOpen {
			readStarted = true
			if c.readResponse != nil {
				response, err = c.readResponse(stream)
			} else {
				response, err = stream.ReadResponse()
			}
		}
		if !stop() {
			err = ctx.Err()
		}
		if err != nil {
			stream.CancelRead(0)
			stream.Close()
			if attempt+1 < maxAttempts && readStarted && ctx.Err() == nil && isQUICProtocolViolation(err) {
				c.discardConn(conn)
				c.release(conn, keepSession)
				continue
			}
			c.release(conn, keepSession)
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			if c.warpMode {
				err = wrapWARPQUICAuthError(err)
			}
			return nil, nil, wrapHTTP3Error(E.Cause(err, "HTTP/3 CONNECT"))
		}
		if !fastOpen && response.StatusCode != http.StatusOK {
			stream.CancelRead(0)
			stream.Close()
			c.release(conn, keepSession)
			return nil, nil, statusError(response)
		}
		return stream, conn, nil
	}
	return nil, nil, E.New("HTTP/3 CONNECT failed")
}

func wrapHTTP3Error(err error) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errWARPAuthRejected) {
		return err
	}
	var certificateError *stdTLS.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return err
	}
	var transportError *quic.TransportError
	if errors.As(err, &transportError) && transportError.ErrorCode >= 0x100 && transportError.ErrorCode < 0x200 {
		// TLS failures must remain visible. An ALPN negotiation failure is
		// different: the peer may support HTTP over TCP but not HTTP/3.
		const noApplicationProtocol = 0x100 + 120
		if transportError.ErrorCode != noApplicationProtocol {
			return err
		}
	}
	return E.Cause1(ErrHTTP3Unavailable, err)
}

func (c *http3ClientImpl) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	keepSession := adapter.KeepSessionFromContext(ctx)
	stream, conn, err := c.openStream(ctx, &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: destination.String()},
		Host:   destination.String(),
		Header: buildRequestHeader(c.headers, c.authorization, false),
	}, false, keepSession, false)
	if err != nil {
		return nil, err
	}
	return &http3StreamConn{
		stream:     stream,
		remoteAddr: destination,
		onClose:    func() { c.release(conn, keepSession) },
	}, nil
}

func (c *http3ClientImpl) OpenTunnel(ctx context.Context, request *ClientTunnelRequest) (DatagramStream, error) {
	requestURL := *request.url
	requestURL.Scheme = "https"
	requestURL.Host = c.authority
	header := buildRequestHeader(c.headers, c.authorization, request.originAuthorization)
	if c.warpMode {
		for name := range header {
			if strings.EqualFold(name, ":protocol") {
				delete(header, name)
			}
		}
	}
	header.Set("Capsule-Protocol", "?1")
	keepSession := adapter.KeepSessionFromContext(ctx)
	stream, conn, err := c.openStream(ctx, &http.Request{
		Method: http.MethodConnect,
		Proto:  request.protocol,
		URL:    &requestURL,
		Host:   c.authority,
		Header: header,
	}, true, keepSession, request.fastOpen)
	if err != nil {
		return nil, err
	}
	tunnelStream := &datagramStream{
		http3DatagramStream: stream,
		requestStream:       stream,
		datagramsEnabled:    conn.Settings().EnableDatagrams,
		bypassIPCongestion:  c.congestionControl == option.H3CongestionNone && request.protocol != connectUDPProtocol,
		clientErrors:        true,
		onClose:             sync.OnceFunc(func() { c.release(conn, keepSession) }),
	}
	if request.fastOpen {
		remaining := fastOpenRemaining(ctx, request.handshakeDeadline, request.handshakeTimeout)
		if remaining <= 0 {
			_ = tunnelStream.abortAndClose()
			return nil, context.DeadlineExceeded
		}
		tunnelStream.responseDone = make(chan struct{})
		tunnelStream.handshakeTimer = time.AfterFunc(remaining, func() {
			if tunnelStream.handshakeState.CompareAndSwap(handshakePending, handshakeTimedOut) {
				_ = tunnelStream.abortAndClose()
			}
		})
		go tunnelStream.readResponse()
	}
	return tunnelStream, nil
}

func (c *http3ClientImpl) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn != nil && c.conn.streams == 0 {
		c.retire()
	}
}

func (c *http3ClientImpl) ResetConnection() {
	c.access.Lock()
	defer c.access.Unlock()
	c.dial = nil
	if c.conn != nil {
		c.conn.CloseWithError(0, "")
		c.conn = nil
	}
	for conn := range c.draining {
		conn.CloseWithError(0, "")
	}
	clear(c.draining)
}

func (c *http3ClientImpl) Close() error {
	c.ResetConnection()
	return c.transport.Close()
}

type http3StreamConn struct {
	stream      *http3.RequestStream
	remoteAddr  net.Addr
	onClose     func()
	writeAccess sync.Mutex
	closed      atomic.Bool
}

func (c *http3StreamConn) Read(p []byte) (int, error) {
	n, err := c.stream.Read(p)
	return n, c.wrapError(err)
}

func (c *http3StreamConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	n, err := c.stream.Write(p)
	return n, c.wrapError(err)
}

func (c *http3StreamConn) wrapError(err error) error {
	if err == nil {
		return nil
	}
	if c.closed.Load() {
		return net.ErrClosed
	}
	return qtls.WrapError(err)
}

func (c *http3StreamConn) CloseWrite() error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.stream.Close()
}

func (c *http3StreamConn) NotifyClose(callback func()) {
	context.AfterFunc(c.stream.Context(), callback)
}

func (c *http3StreamConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.stream.SetWriteDeadline(time.Now())
	c.writeAccess.Lock()
	c.stream.CancelRead(0)
	err := c.stream.Close()
	c.writeAccess.Unlock()
	c.onClose()
	return err
}

func (c *http3StreamConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *http3StreamConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *http3StreamConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *http3StreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *http3StreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *http3StreamConn) NeedAdditionalReadDeadline() bool {
	return true
}

var (
	_ net.Conn       = (*http3StreamConn)(nil)
	_ N.WriteCloser  = (*http3StreamConn)(nil)
	_ DatagramStream = (*datagramStream)(nil)
)
