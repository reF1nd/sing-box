package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	satomic "github.com/sagernet/sing/common/atomic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	"github.com/stretchr/testify/require"
)

type lifecycleCountingConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *lifecycleCountingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func (c *lifecycleCountingConn) Upstream() any {
	return c.Conn
}

type lifecycleFakeTLSConn struct {
	net.Conn
	alpn string
}

func (c *lifecycleFakeTLSConn) NetConn() net.Conn {
	return c.Conn
}

func (c *lifecycleFakeTLSConn) HandshakeContext(context.Context) error {
	return nil
}

func (c *lifecycleFakeTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{NegotiatedProtocol: c.alpn}
}

func (c *lifecycleFakeTLSConn) Upstream() any {
	return c.Conn
}

type lifecycleTestRouter struct {
	adapter.ConnectionRouterEx
	onRoute func(conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc)
}

func (r *lifecycleTestRouter) RouteConnectionEx(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if r.onRoute != nil {
		r.onRoute(conn, metadata, onClose)
		return
	}
	_, _ = io.WriteString(conn, "ok")
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func newAnyTLSInboundTestPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	serverConn, err := ln.Accept()
	if err != nil {
		clientConn.Close()
	}
	require.NoError(t, err)
	return clientConn, serverConn
}

func writeAnyTLSHandshake(t *testing.T, conn net.Conn, password string) {
	t.Helper()
	sum := sha256.Sum256([]byte(password))
	prologue := binary.BigEndian.AppendUint16(append([]byte(nil), sum[:]...), 0)
	_, err := conn.Write(prologue)
	require.NoError(t, err)
}

func newAnyTLSClientSession(t *testing.T, conn net.Conn) *session.Session {
	t.Helper()
	var padFactory satomic.TypedValue[*padding.PaddingFactory]
	require.True(t, padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &padFactory))
	clientSess := session.NewClientSession(conn, &padFactory, log.NewNOPFactory().NewLogger("anytls-client"))
	clientSess.Run()
	return clientSess
}

func waitAnyTLSSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func requireAnyTLSPeerClosedNotTimeout(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err, "bad stream must be closed by server")
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "must not pass via read timeout")
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "must not pass via net.Error timeout: %v", err)
	}
	require.True(t, errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe), "unexpected close error: %v", err)
}

func TestAnyTLSInboundCloseAndOnCloseOwnership(t *testing.T) {
	t.Parallel()
	passwordHash := sha256.Sum256([]byte("secret-pw"))
	paddingHeader := binary.BigEndian.AppendUint16(append([]byte(nil), passwordHash[:]...), 16)

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"eof-before-read", nil},
		{"fallback-disabled", []byte("GET / HTTP/1.0\r\n\r\n")},
		{"truncated-padding-len", append(append([]byte(nil), passwordHash[:]...), 0x00)},
		{"truncated-padding-body", append(append([]byte(nil), paddingHeader...), 'x')},
	} {
		t.Run("handshake-failure/"+tc.name, func(t *testing.T) {
			t.Parallel()
			created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
				Users: []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
			})
			require.NoError(t, err)
			inb := created.(*Inbound)
			inb.router = &lifecycleTestRouter{}

			clientConn, serverConn := newAnyTLSInboundTestPair(t)
			counted := &lifecycleCountingConn{Conn: serverConn}
			var onCloseCalls atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
					onCloseCalls.Add(1)
				})
			}()

			if len(tc.payload) > 0 {
				_, err = clientConn.Write(tc.payload)
				require.NoError(t, err)
			}
			require.NoError(t, clientConn.Close())

			<-done
			require.Equal(t, int32(1), counted.closes.Load())
			require.Equal(t, int32(1), onCloseCalls.Load())
		})
	}

	t.Run("zero-streams", func(t *testing.T) {
		t.Parallel()
		created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
			Users: []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &lifecycleTestRouter{}

		clientConn, serverConn := newAnyTLSInboundTestPair(t)
		counted := &lifecycleCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		writeAnyTLSHandshake(t, clientConn, "secret-pw")
		require.NoError(t, clientConn.Close())

		<-done
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("two-sequential-streams-single-session-onClose", func(t *testing.T) {
		t.Parallel()
		streamOnClose := make(chan N.CloseHandlerFunc, 2)
		created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
			Users: []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &lifecycleTestRouter{
			onRoute: func(conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
				_, _ = io.WriteString(conn, "ok")
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
				streamOnClose <- onClose
			},
		}

		clientConn, serverConn := newAnyTLSInboundTestPair(t)
		counted := &lifecycleCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		writeAnyTLSHandshake(t, clientConn, "secret-pw")
		clientSess := newAnyTLSClientSession(t, clientConn)

		for range 2 {
			stream, openErr := clientSess.OpenStream()
			require.NoError(t, openErr)
			require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(stream, M.ParseSocksaddr("example.com:443")))
			got := make([]byte, 2)
			_, readErr := io.ReadFull(stream, got)
			require.NoError(t, readErr)
			require.Equal(t, "ok", string(got))
			_ = stream.Close()
			select {
			case gotCB := <-streamOnClose:
				require.Nil(t, gotCB, "logical stream must not inherit session onClose")
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for stream completion")
			}
			require.Zero(t, onCloseCalls.Load(), "session onClose must not fire before session closes")
		}
		require.NoError(t, clientSess.Close())
		<-done
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("two-concurrent-streams", func(t *testing.T) {
		t.Parallel()
		firstEntered := make(chan struct{})
		releaseFirst := make(chan struct{})
		firstFinished := make(chan struct{})
		secondReady := make(chan struct{})
		var nonNilStreamOnClose atomic.Int32
		created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
			Users: []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &lifecycleTestRouter{
			onRoute: func(conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
				if onClose != nil {
					nonNilStreamOnClose.Add(1)
				}
				switch metadata.Destination.Fqdn {
				case "s1.example":
					close(firstEntered)
					<-releaseFirst
					_, _ = io.WriteString(conn, "s1")
					_ = conn.Close()
					close(firstFinished)
				case "s2.example":
					close(secondReady)
					_, _ = io.WriteString(conn, "s2")
					_ = conn.Close()
				default:
					_ = conn.Close()
				}
			},
		}

		clientConn, serverConn := newAnyTLSInboundTestPair(t)
		counted := &lifecycleCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		writeAnyTLSHandshake(t, clientConn, "secret-pw")
		clientSess := newAnyTLSClientSession(t, clientConn)

		s1, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, s1.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s1, M.ParseSocksaddr("s1.example:443")))
		waitAnyTLSSignal(t, firstEntered, "first stream handler entry")

		s2, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, s2.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(s2, M.ParseSocksaddr("s2.example:443")))
		waitAnyTLSSignal(t, secondReady, "second stream handler entry")
		buf2 := make([]byte, 2)
		_, err = io.ReadFull(s2, buf2)
		require.NoError(t, err)
		require.Equal(t, "s2", string(buf2))
		_ = s2.Close()
		require.Zero(t, onCloseCalls.Load())

		close(releaseFirst)
		buf1 := make([]byte, 2)
		_, err = io.ReadFull(s1, buf1)
		require.NoError(t, err)
		require.Equal(t, "s1", string(buf1))
		_ = s1.Close()
		waitAnyTLSSignal(t, firstFinished, "first stream completion")
		require.Zero(t, onCloseCalls.Load())

		require.NoError(t, clientSess.Close())
		waitAnyTLSSignal(t, done, "two-concurrent-streams NewConnection")
		require.Zero(t, nonNilStreamOnClose.Load())
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("readaddrport-failure-and-subsequent-stream", func(t *testing.T) {
		t.Parallel()
		streamHandled := make(chan N.CloseHandlerFunc, 1)
		created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
			Users: []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &lifecycleTestRouter{
			onRoute: func(conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
				_, _ = io.WriteString(conn, "alive")
				_ = conn.Close()
				streamHandled <- onClose
			},
		}

		clientConn, serverConn := newAnyTLSInboundTestPair(t)
		counted := &lifecycleCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		writeAnyTLSHandshake(t, clientConn, "secret-pw")
		clientSess := newAnyTLSClientSession(t, clientConn)

		bad, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, bad.SetReadDeadline(time.Now().Add(5*time.Second)))
		_, err = bad.Write([]byte{0xff, 't', 'r', 'a', 'i', 'l'})
		require.NoError(t, err)
		_, _ = bad.Write([]byte("extra-psh-payload"))
		_, err = bad.Read(make([]byte, 1))
		requireAnyTLSPeerClosedNotTimeout(t, err)
		_ = bad.Close()
		require.Zero(t, onCloseCalls.Load())

		good, err := clientSess.OpenStream()
		require.NoError(t, err)
		require.NoError(t, good.SetReadDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, M.SocksaddrSerializer.WriteAddrPort(good, M.ParseSocksaddr("example.com:443")))
		got := make([]byte, 5)
		_, err = io.ReadFull(good, got)
		require.NoError(t, err)
		require.Equal(t, "alive", string(got))
		_ = good.Close()
		require.Nil(t, <-streamHandled)
		require.Zero(t, onCloseCalls.Load())

		require.NoError(t, clientSess.Close())
		waitAnyTLSSignal(t, done, "readaddrport-failure NewConnection")
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("fallback-handoff-default", func(t *testing.T) {
		t.Parallel()
		routed := make(chan M.Socksaddr, 1)
		created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
			Users:    []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
			Fallback: &option.ServerOptions{Server: "fallback.example", ServerPort: 80},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &lifecycleTestRouter{
			onRoute: func(conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
				routed <- metadata.Destination
				_ = conn.Close()
				if onClose != nil {
					onClose(nil)
				}
			},
		}

		clientConn, serverConn := newAnyTLSInboundTestPair(t)
		defer clientConn.Close()
		counted := &lifecycleCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		_, err = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: fallback.example\r\n\r\n"))
		require.NoError(t, err)
		<-done
		require.Equal(t, M.ParseSocksaddr("fallback.example:80"), <-routed)
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("fallback-alpn-matched-and-disabled", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name        string
			alpn        string
			expectRoute bool
		}{
			{"matched-h2", "h2", true},
			{"disabled-http11", "http/1.1", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				routed := make(chan M.Socksaddr, 1)
				created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("anytls"), "anytls-in", option.AnyTLSInboundOptions{
					Users:    []option.AnyTLSUser{{Name: "u", Password: "secret-pw"}},
					Fallback: &option.ServerOptions{Server: "fallback.example", ServerPort: 80},
				})
				require.NoError(t, err)
				inb := created.(*Inbound)
				inb.fallbackAddrTLSNextProto = map[string]M.Socksaddr{
					"h2": M.ParseSocksaddr("alpn.example:443"),
				}
				inb.router = &lifecycleTestRouter{
					onRoute: func(conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
						routed <- metadata.Destination
						_ = conn.Close()
						if onClose != nil {
							onClose(nil)
						}
					},
				}

				clientConn, serverConn := newAnyTLSInboundTestPair(t)
				defer clientConn.Close()
				counted := &lifecycleCountingConn{Conn: serverConn}
				fakeTLS := &lifecycleFakeTLSConn{Conn: counted, alpn: tc.alpn}
				var onCloseCalls atomic.Int32
				done := make(chan struct{})
				go func() {
					defer close(done)
					inb.NewConnection(t.Context(), fakeTLS, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
						onCloseCalls.Add(1)
					})
				}()

				_, err = clientConn.Write([]byte("GET / HTTP/1.1\r\nHost: alpn.example\r\n\r\n"))
				require.NoError(t, err)
				<-done
				if tc.expectRoute {
					require.Equal(t, M.ParseSocksaddr("alpn.example:443"), <-routed)
				} else {
					require.Empty(t, routed)
				}
				require.Equal(t, int32(1), counted.closes.Load())
				require.Equal(t, int32(1), onCloseCalls.Load())
			})
		}
	})
}
