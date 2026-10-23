//go:build with_quic

package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

func init() {
	ConfigureHTTP3ListenerFunc = func(ctx context.Context, logger logger.Logger, listener *listener.Listener, handler http.Handler, tlsConfig tls.ServerConfig, options option.QUICOptions, congestionControl option.H3CongestionControl) (io.Closer, error) {
		err := qtls.ConfigureHTTP3(tlsConfig)
		if err != nil {
			return nil, err
		}
		udpConn, err := listener.ListenUDP()
		if err != nil {
			return nil, err
		}
		listenerCtx := ctx
		quicConfig := httpclient.NewQUICConfig(options)
		if quicConfig.MaxIncomingStreams == 0 {
			quicConfig.MaxIncomingStreams = 1 << 60
		}
		quicConfig.Allow0RTT = true
		quicConfig.DisablePathManager = true
		quicConfig.EnableDatagrams = true
		quicListener, err := qtls.ListenEarly(udpConn, tlsConfig, quicConfig, qtls.ListenOptions{})
		if err != nil {
			udpConn.Close()
			return nil, err
		}
		http3Server := &http3.Server{
			Handler:         handler,
			EnableDatagrams: true,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				applyH3Congestion(listenerCtx, conn, congestionControl, true)
				ctx = context.WithValue(ctx, h3CongestionContextKey{}, congestionControl)
				return log.ContextWithNewID(ctx)
			},
		}
		go func() {
			serveErr := http3Server.ServeListener(quicListener)
			udpConn.Close()
			if serveErr != nil && !E.IsClosedOrCanceled(serveErr) {
				logger.Error("http3 server closed: ", serveErr)
			}
		}()
		return quicListener, nil
	}
	HTTP3StreamFunc = func(ctx context.Context, writer http.ResponseWriter) (DatagramStream, bool) {
		streamer, isStreamer := writer.(http3.HTTPStreamer)
		if !isStreamer {
			return nil, false
		}
		settingser, isSettingser := writer.(http3.Settingser)
		if !isSettingser {
			return nil, false
		}
		select {
		case <-settingser.ReceivedSettings():
		case <-ctx.Done():
			return nil, false
		}
		return &datagramStream{
			http3DatagramStream: streamer.HTTPStream(),
			datagramsEnabled:    settingser.Settings().EnableDatagrams,
			bypassIPCongestion:  ctx.Value(h3CongestionContextKey{}) == option.H3CongestionNone,
		}, true
	}
}

type http3DatagramStream interface {
	DatagramStream
	SendDatagramWithoutCongestionControl([]byte) error
	StreamID() quic.StreamID
	CancelRead(quic.StreamErrorCode)
	SetWriteDeadline(time.Time) error
}

type datagramStream struct {
	http3DatagramStream
	requestStream      *http3.RequestStream
	datagramsEnabled   bool
	bypassIPCongestion bool
	clientErrors       bool
	onClose            func()
	writeAccess        sync.Mutex
	closed             atomic.Bool
	closeOnce          sync.Once
	closeErr           error
	// responseDone is set for fast open client streams and closed once the
	// response was read; responseErr is valid after that.
	responseDone   chan struct{}
	responseErr    error
	handshakeState atomic.Int32
	handshakeTimer *time.Timer
}

func (s *datagramStream) readResponse() {
	defer close(s.responseDone)
	response, err := s.requestStream.ReadResponse()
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

func (s *datagramStream) waitResponse(ctx context.Context) error {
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

func (s *datagramStream) wrapError(err error) error {
	if !s.clientErrors || err == nil || s.closed.Load() {
		return err
	}
	if streamError, ok := errors.AsType[*quic.StreamError](err); ok && !streamError.Remote {
		return err
	}
	if applicationError, ok := errors.AsType[*quic.ApplicationError](err); ok && !applicationError.Remote {
		return err
	}
	return wrapHTTP3Error(err)
}

func (s *datagramStream) Read(p []byte) (int, error) {
	if err := s.waitResponse(context.Background()); err != nil {
		return 0, err
	}
	n, err := s.http3DatagramStream.Read(p)
	return n, s.wrapError(err)
}

func (s *datagramStream) Write(p []byte) (int, error) {
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.http3DatagramStream.Write(p)
	return n, s.wrapError(err)
}

func (s *datagramStream) SendDatagram(payload []byte) error { return s.sendDatagram(payload, false) }

func (s *datagramStream) SendIPDatagram(payload []byte) error {
	return s.sendDatagram(payload, s.bypassIPCongestion)
}

func (s *datagramStream) sendDatagram(payload []byte, bypass bool) error {
	if !s.datagramsEnabled {
		return ErrDatagramUnsupported
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	var err error
	if bypass {
		err = s.http3DatagramStream.SendDatagramWithoutCongestionControl(payload)
	} else {
		err = s.http3DatagramStream.SendDatagram(payload)
	}
	if err == nil {
		return nil
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return &DatagramTooLargeError{MaxPayloadSize: int(tooLarge.MaxDatagramPayloadSize) - VarintLen(uint64(s.StreamID()/4))}
	}
	return s.wrapError(err)
}

func (s *datagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if err := s.waitResponse(ctx); err != nil {
		return nil, err
	}
	datagram, err := s.http3DatagramStream.ReceiveDatagram(ctx)
	if s.clientErrors && err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return datagram, s.wrapError(err)
}

func (s *datagramStream) abortAndClose() error {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		s.SetWriteDeadline(time.Now())
		s.writeAccess.Lock()
		s.CancelRead(0)
		s.closeErr = s.http3DatagramStream.Close()
		s.writeAccess.Unlock()
		if s.onClose != nil {
			s.onClose()
		}
	})
	return s.closeErr
}

func (s *datagramStream) Close() error {
	s.handshakeState.CompareAndSwap(handshakePending, handshakeClosed)
	if s.handshakeTimer != nil {
		s.handshakeTimer.Stop()
	}
	return s.abortAndClose()
}
