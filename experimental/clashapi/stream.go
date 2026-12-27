package clashapi

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

type wsStream struct {
	ctx       context.Context
	conn      net.Conn
	rw        *bufio.ReadWriter
	closeOnce func()
	stopClose func() bool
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

func newWSStream(ctx context.Context, conn net.Conn, rw *bufio.ReadWriter) (*wsStream, error) {
	closeConn := sync.OnceFunc(func() {
		_ = conn.Close()
	})
	stopClose := context.AfterFunc(ctx, closeConn)
	if err := ctx.Err(); err != nil {
		stopClose()
		closeConn()
		return nil, err
	}
	return &wsStream{
		ctx:       ctx,
		conn:      conn,
		rw:        rw,
		closeOnce: closeConn,
		stopClose: stopClose,
	}, nil
}

func (s *wsStream) Context() context.Context {
	return s.ctx
}

func (s *wsStream) WriteText(content []byte) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(C.TCPTimeout)); err != nil {
		return err
	}
	if err := wsutil.WriteServerText(s.conn, content); err != nil {
		return err
	}
	return s.conn.SetWriteDeadline(time.Time{})
}

func (s *wsStream) handleClientControlMessage(message wsutil.Message) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(C.TCPTimeout)); err != nil {
		return err
	}
	if err := wsutil.HandleClientControlMessage(s.conn, message); err != nil {
		return err
	}
	return s.conn.SetWriteDeadline(time.Time{})
}

func (s *wsStream) Close() {
	s.stopClose()
	s.closeOnce()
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
