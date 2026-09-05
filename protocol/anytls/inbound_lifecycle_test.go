package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	anytls "github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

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

		prologue := binary.BigEndian.AppendUint16(append([]byte(nil), passwordHash[:]...), 0)
		_, err = clientConn.Write(prologue)
		require.NoError(t, err)
		require.NoError(t, clientConn.Close())

		<-done
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("two-streams-single-session-onClose", func(t *testing.T) {
		t.Parallel()
		streamDone := make(chan struct{}, 2)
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
				streamDone <- struct{}{}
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

		var dialed atomic.Bool
		client, err := anytls.NewClient(anytls.ClientOptions{
			Password: "secret-pw",
			DialOut: func(context.Context) (net.Conn, error) {
				if !dialed.CompareAndSwap(false, true) {
					return nil, net.ErrClosed
				}
				return clientConn, nil
			},
			Logger: log.NewNOPFactory().NewLogger("anytls-client"),
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })

		for range 2 {
			stream, dialErr := client.DialContext(t.Context(), M.ParseSocksaddr("example.com:443"))
			require.NoError(t, dialErr)
			got, readErr := io.ReadAll(stream)
			require.NoError(t, readErr)
			require.Equal(t, "ok", string(got))
			require.NoError(t, stream.Close())
			select {
			case <-streamDone:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for stream completion")
			}
			require.Zero(t, onCloseCalls.Load(), "session onClose must not fire before session closes")
		}
		require.NoError(t, client.Close())
		<-done
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})

	t.Run("fallback-handoff-preserves-single-close-and-onClose", func(t *testing.T) {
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
}
