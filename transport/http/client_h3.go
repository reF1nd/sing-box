//go:build with_quic

package http

import (
	"context"
	stdTLS "crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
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
	transport         *http3.Transport
	allowFallback     bool
	readResponse      func(*http3.RequestStream) (*http.Response, error)
	closeIdle         *atomic.Bool
	access            sync.Mutex
	conn              *http3Conn
	dial              *dialOffer
}

type http3Conn struct {
	*http3.ClientConn
	streams int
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
		transport:         h3Transport,
		allowFallback:     !options.DisableVersionFallback,
		closeIdle:         closeIdle,
	}, nil
}

func (c *http3ClientImpl) acquire(ctx context.Context) (*http3Conn, error) {
	for {
		c.access.Lock()
		if c.conn != nil && c.conn.Context().Err() == nil {
			conn := c.conn
			conn.streams++
			c.access.Unlock()
			return conn, nil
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
	applyH3Congestion(ctx, quicConn, c.congestionControl, false)
	c.conn = &http3Conn{ClientConn: c.transport.NewClientConn(quicConn), streams: 1}
	return c.conn, nil
}

func (c *http3ClientImpl) release(conn *http3Conn, keepSession bool) {
	c.access.Lock()
	defer c.access.Unlock()
	conn.streams--
	if conn.streams == 0 && !keepSession && c.closeIdle.Load() {
		conn.CloseWithError(0, "")
		if c.conn == conn {
			c.conn = nil
		}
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
					c.conn = nil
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
	datagramStream := &http3RequestDatagramStream{
		stream:             stream,
		datagramsEnabled:   conn.Settings().EnableDatagrams,
		bypassIPCongestion: c.congestionControl == option.H3CongestionNone && request.protocol != connectUDPProtocol,
		onClose:            sync.OnceFunc(func() { c.release(conn, keepSession) }),
	}
	if request.fastOpen {
		remaining := fastOpenRemaining(ctx, request.handshakeDeadline, request.handshakeTimeout)
		if remaining <= 0 {
			_ = datagramStream.abortAndClose()
			return nil, context.DeadlineExceeded
		}
		datagramStream.responseDone = make(chan struct{})
		datagramStream.handshakeTimer = time.AfterFunc(remaining, func() {
			if datagramStream.handshakeState.CompareAndSwap(handshakePending, handshakeTimedOut) {
				_ = datagramStream.abortAndClose()
			}
		})
		go datagramStream.readResponse()
	}
	return datagramStream, nil
}

func (c *http3ClientImpl) CloseIdleConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn != nil && c.conn.streams == 0 {
		c.conn.CloseWithError(0, "")
		c.conn = nil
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

type http3RequestDatagramStream struct {
	stream             *http3.RequestStream
	datagramsEnabled   bool
	bypassIPCongestion bool
	onClose            func()
	writeAccess        sync.Mutex
	closed             atomic.Bool
	closeOnce          sync.Once
	closeErr           error
	// responseDone is set for fast open streams and closed once the response
	// was read; responseErr is valid after that.
	responseDone   chan struct{}
	responseErr    error
	handshakeState atomic.Int32
	handshakeTimer *time.Timer
}

func (s *http3RequestDatagramStream) readResponse() {
	defer close(s.responseDone)
	response, err := s.stream.ReadResponse()
	if s.handshakeTimer != nil {
		s.handshakeTimer.Stop()
	}
	if err != nil {
		switch s.handshakeState.Load() {
		case handshakeTimedOut:
			s.responseErr = context.DeadlineExceeded
		case handshakeClosed:
			s.responseErr = net.ErrClosed
		default:
			s.handshakeState.CompareAndSwap(handshakePending, handshakeFailed)
			s.responseErr = s.wrapError(E.Cause(err, "HTTP/3 CONNECT"))
		}
		_ = s.abortAndClose()
		return
	}
	if response.StatusCode != http.StatusOK {
		switch s.handshakeState.Load() {
		case handshakeTimedOut:
			s.responseErr = context.DeadlineExceeded
		case handshakeClosed:
			s.responseErr = net.ErrClosed
		default:
			s.handshakeState.CompareAndSwap(handshakePending, handshakeFailed)
			s.responseErr = statusError(response)
		}
		_ = s.abortAndClose()
		return
	}
	if !s.handshakeState.CompareAndSwap(handshakePending, handshakeSucceeded) {
		if s.handshakeState.Load() == handshakeTimedOut {
			s.responseErr = context.DeadlineExceeded
		} else {
			s.responseErr = net.ErrClosed
		}
		_ = s.abortAndClose()
	}
}

func (s *http3RequestDatagramStream) waitResponse(ctx context.Context) error {
	if s.responseDone == nil {
		return nil
	}
	select {
	case <-s.responseDone:
		return s.responseErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *http3RequestDatagramStream) Read(p []byte) (int, error) {
	err := s.waitResponse(context.Background())
	if err != nil {
		return 0, err
	}
	n, err := s.stream.Read(p)
	return n, s.wrapError(err)
}

func (s *http3RequestDatagramStream) Write(p []byte) (int, error) {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.stream.Write(p)
	return n, s.wrapError(err)
}

func (s *http3RequestDatagramStream) wrapError(err error) error {
	if err == nil || s.closed.Load() {
		return err
	}
	var streamError *quic.StreamError
	if errors.As(err, &streamError) && !streamError.Remote {
		return err
	}
	var applicationError *quic.ApplicationError
	if errors.As(err, &applicationError) && !applicationError.Remote {
		return err
	}
	return wrapHTTP3Error(err)
}

func (s *http3RequestDatagramStream) abortAndClose() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		s.stream.SetWriteDeadline(time.Now())
		s.writeAccess.Lock()
		s.stream.CancelRead(0)
		s.closeErr = s.stream.Close()
		s.writeAccess.Unlock()
		if s.onClose != nil {
			s.onClose()
		}
	})
	return s.closeErr
}

func (s *http3RequestDatagramStream) Close() error {
	s.handshakeState.CompareAndSwap(handshakePending, handshakeClosed)
	if s.handshakeTimer != nil {
		s.handshakeTimer.Stop()
	}
	return s.abortAndClose()
}

func (s *http3RequestDatagramStream) SendDatagram(payload []byte) error {
	return s.sendDatagram(payload, false)
}

func (s *http3RequestDatagramStream) SendIPDatagram(payload []byte) error {
	return s.sendDatagram(payload, s.bypassIPCongestion)
}

func (s *http3RequestDatagramStream) sendDatagram(payload []byte, bypass bool) error {
	if !s.datagramsEnabled {
		return ErrDatagramUnsupported
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	var err error
	if bypass {
		err = s.stream.SendDatagramWithoutCongestionControl(payload)
	} else {
		err = s.stream.SendDatagram(payload)
	}
	if err == nil {
		return nil
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return &DatagramTooLargeError{MaxPayloadSize: int(tooLarge.MaxDatagramPayloadSize) - VarintLen(uint64(s.stream.StreamID()/4))}
	}
	return s.wrapError(err)
}

func (s *http3RequestDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	err := s.waitResponse(ctx)
	if err != nil {
		return nil, err
	}
	datagram, err := s.stream.ReceiveDatagram(ctx)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return datagram, s.wrapError(err)
}

var (
	_ net.Conn       = (*http3StreamConn)(nil)
	_ N.WriteCloser  = (*http3StreamConn)(nil)
	_ DatagramStream = (*http3RequestDatagramStream)(nil)
)
