package clashapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

type wsStream struct {
	ctx         context.Context
	cancel      context.CancelFunc
	conn        net.Conn
	writeLock   sync.Mutex
	writeClosed bool
	closeOnce   func()
	stopClose   func() bool
	readDone    chan struct{}
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*wsStream, error) {
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	upgrader := ws.HTTPUpgrader{
		Timeout: C.TCPTimeout,
	}
	conn, rw, _, err := upgrader.Upgrade(r, w)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	return newWSStream(ctx, conn, rw)
}

func newWSStream(parentCtx context.Context, conn net.Conn, rw *bufio.ReadWriter) (*wsStream, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	closeConn := sync.OnceFunc(func() {
		_ = conn.Close()
	})
	stopClose := context.AfterFunc(ctx, closeConn)
	if err := ctx.Err(); err != nil {
		stopClose()
		closeConn()
		cancel()
		return nil, err
	}
	var source io.Reader = conn
	if rw != nil && rw.Reader != nil {
		source = rw.Reader
	}
	stream := &wsStream{
		ctx:       ctx,
		cancel:    cancel,
		conn:      conn,
		closeOnce: closeConn,
		stopClose: stopClose,
		readDone:  make(chan struct{}),
	}
	go stream.readLoop(source)
	return stream, nil
}

func (s *wsStream) Context() context.Context {
	return s.ctx
}

func (s *wsStream) WriteText(content []byte) error {
	return s.writeFrame(ws.OpText, content)
}

func (s *wsStream) writeFrame(op ws.OpCode, content []byte) error {
	s.writeLock.Lock()
	defer s.writeLock.Unlock()
	if s.writeClosed {
		return net.ErrClosed
	}
	if op == ws.OpClose {
		s.writeClosed = true
	}
	if err := s.conn.SetWriteDeadline(time.Now().Add(C.TCPTimeout)); err != nil {
		return err
	}
	if err := wsutil.WriteServerMessage(s.conn, op, content); err != nil {
		return err
	}
	return s.conn.SetWriteDeadline(time.Time{})
}

func (s *wsStream) readLoop(source io.Reader) {
	defer func() {
		s.stopClose()
		s.closeOnce()
		s.cancel()
		close(s.readDone)
	}()

	reader := wsutil.NewServerSideReader(source)
	reader.OnIntermediate = s.handleControlFrame
	for {
		hdr, err := reader.NextFrame()
		if err != nil {
			return
		}
		if hdr.OpCode.IsControl() {
			if err = s.handleControlFrame(hdr, reader); err != nil {
				return
			}
			continue
		}
		if err = reader.Discard(); err != nil {
			return
		}
	}
}

func (s *wsStream) handleControlFrame(hdr ws.Header, r io.Reader) error {
	if hdr.Length > ws.MaxControlFramePayloadSize {
		return ws.ErrProtocolControlPayloadOverflow
	}
	var payload [ws.MaxControlFramePayloadSize]byte
	body := payload[:hdr.Length]
	if len(body) > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
	}
	switch hdr.OpCode {
	case ws.OpPong:
		return nil
	case ws.OpPing:
		return s.writeFrame(ws.OpPong, body)
	case ws.OpClose:
		if s.ctx.Err() == nil {
			var reply []byte
			if len(body) == 1 {
				reply = ws.NewCloseFrameBody(ws.StatusProtocolError, "")
			} else if len(body) >= 2 {
				code, reason := ws.ParseCloseFrameData(body)
				if ws.CheckCloseFrameData(code, reason) != nil {
					reply = ws.NewCloseFrameBody(ws.StatusProtocolError, "")
				} else {
					reply = body[:2]
				}
			}
			_ = s.writeFrame(ws.OpClose, reply)
		}
		return wsutil.ClosedError{Code: ws.StatusNoStatusRcvd}
	default:
		return wsutil.ErrNotControlFrame
	}
}

func (s *wsStream) Close() {
	s.stopClose()
	s.closeOnce()
	s.cancel()
	<-s.readDone
}

type httpStreamWriter struct {
	writer     http.ResponseWriter
	controller *http.ResponseController
}

func newHTTPStreamWriter(w http.ResponseWriter) *httpStreamWriter {
	return &httpStreamWriter{
		writer:     w,
		controller: http.NewResponseController(w),
	}
}

func (w *httpStreamWriter) Write(content []byte) error {
	hasDeadline := true
	if err := w.controller.SetWriteDeadline(time.Now().Add(C.TCPTimeout)); err != nil {
		if !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		hasDeadline = false
	}
	if _, err := w.writer.Write(content); err != nil {
		return err
	}
	if err := w.controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if hasDeadline {
		if err := w.controller.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
	}
	return nil
}
