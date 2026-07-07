package snell

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	snellprotocol "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type inboundCountingConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *inboundCountingConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func (c *inboundCountingConn) Upstream() any {
	return c.Conn
}

type inboundCaptureLogger struct {
	logger.ContextLogger
	mu     sync.Mutex
	debugs []string
	errors []string
}

func (l *inboundCaptureLogger) TraceContext(context.Context, ...any) {}
func (l *inboundCaptureLogger) InfoContext(context.Context, ...any)  {}
func (l *inboundCaptureLogger) WarnContext(context.Context, ...any)  {}

func (l *inboundCaptureLogger) DebugContext(_ context.Context, args ...any) {
	l.mu.Lock()
	l.debugs = append(l.debugs, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *inboundCaptureLogger) ErrorContext(_ context.Context, args ...any) {
	l.mu.Lock()
	l.errors = append(l.errors, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *inboundCaptureLogger) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.debugs), len(l.errors)
}

type inboundCallbackRouter struct {
	adapter.ConnectionRouterEx
	onRoute func(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc)
}

func (r *inboundCallbackRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if r.onRoute != nil {
		r.onRoute(ctx, conn, metadata, onClose)
		return
	}
	go func() {
		data, _ := io.ReadAll(conn)
		_, _ = conn.Write(data)
		_ = N.CloseWrite(conn)
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
}

func waitInboundSignal(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func waitInboundErr(t *testing.T, ch <-chan error, desc string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
		return nil
	}
}

func newSnellInboundTestPair(t *testing.T) (net.Conn, net.Conn) {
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

type testSnellRawClient struct {
	conn     net.Conn
	psk      []byte
	reqAEAD  cipher.AEAD
	reqNonce []byte
	resAEAD  cipher.AEAD
	resNonce []byte
}

func (c *testSnellRawClient) writeFirst(t *testing.T, payload []byte) {
	t.Helper()
	salt := make([]byte, snellprotocol.SaltLen)
	_, err := rand.Read(salt)
	require.NoError(t, err)
	c.reqAEAD, err = snellprotocol.NewAEAD(snellprotocol.DeriveKey(c.psk, salt))
	require.NoError(t, err)
	c.reqNonce = make([]byte, snellprotocol.NonceLen)
	wire := append(append([]byte(nil), salt...), c.seal(payload)...)
	_, err = c.conn.Write(wire)
	require.NoError(t, err)
}

func (c *testSnellRawClient) writeRecord(t *testing.T, payload []byte) {
	t.Helper()
	_, err := c.conn.Write(c.seal(payload))
	require.NoError(t, err)
}

func (c *testSnellRawClient) seal(payload []byte) []byte {
	var header [snellprotocol.HeaderPlainLen]byte
	header[0] = snellprotocol.HeaderVersion
	binary.BigEndian.PutUint16(header[5:7], uint16(len(payload)))
	out := c.reqAEAD.Seal(nil, c.reqNonce, header[:], nil)
	snellprotocol.IncreaseNonce(c.reqNonce)
	if len(payload) > 0 {
		out = append(out, c.reqAEAD.Seal(nil, c.reqNonce, payload, nil)...)
		snellprotocol.IncreaseNonce(c.reqNonce)
	}
	return out
}

func (c *testSnellRawClient) readFirst(t *testing.T) []byte {
	t.Helper()
	salt := make([]byte, snellprotocol.SaltLen)
	_, err := io.ReadFull(c.conn, salt)
	require.NoError(t, err)
	c.resAEAD, err = snellprotocol.NewAEAD(snellprotocol.DeriveKey(c.psk, salt))
	require.NoError(t, err)
	c.resNonce = make([]byte, snellprotocol.NonceLen)
	data, isZero := c.readRecord(t)
	require.False(t, isZero)
	return data
}

func (c *testSnellRawClient) readRecord(t *testing.T) ([]byte, bool) {
	t.Helper()
	hdrCipher := make([]byte, snellprotocol.HeaderCipherLen)
	_, err := io.ReadFull(c.conn, hdrCipher)
	require.NoError(t, err)
	hdrPlain, err := c.resAEAD.Open(hdrCipher[:0], c.resNonce, hdrCipher, nil)
	require.NoError(t, err)
	snellprotocol.IncreaseNonce(c.resNonce)
	padLen := int(binary.BigEndian.Uint16(hdrPlain[3:5]))
	payLen := int(binary.BigEndian.Uint16(hdrPlain[5:7]))
	if payLen == 0 {
		return nil, true
	}
	var pad []byte
	if padLen > 0 {
		pad = make([]byte, padLen)
		_, err = io.ReadFull(c.conn, pad)
		require.NoError(t, err)
	}
	bodyCipher := make([]byte, payLen+snellprotocol.AEADTagLen)
	_, err = io.ReadFull(c.conn, bodyCipher)
	require.NoError(t, err)
	if len(pad) > 0 {
		limit := min(len(bodyCipher), len(pad))
		for i := 0; i < limit; i += 2 {
			bodyCipher[i], pad[i] = pad[i], bodyCipher[i]
		}
	}
	plain, err := c.resAEAD.Open(bodyCipher[:0], c.resNonce, bodyCipher, nil)
	require.NoError(t, err)
	snellprotocol.IncreaseNonce(c.resNonce)
	return plain, false
}

func buildInboundSnellConnect(command byte, userKey []byte, host string, port uint16, payload []byte) []byte {
	req := make([]byte, 0, 4+len(userKey)+len(host)+2+len(payload))
	req = append(req, snellprotocol.RequestVersion, command, byte(len(userKey)))
	req = append(req, userKey...)
	req = append(req, byte(len(host)))
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, port)
	req = append(req, payload...)
	return req
}

func TestSnellInboundCloseAndOnCloseOwnership(t *testing.T) {
	t.Parallel()
	const psk = "test-password-123456"

	for _, version := range []int{5, 6} {
		t.Run(fmt.Sprintf("v%d/initial-ping", version), func(t *testing.T) {
			t.Parallel()
			capLog := &inboundCaptureLogger{}
			opts := option.SnellInboundOptions{
				Version: version,
				AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
					PSK: psk,
				},
			}
			if version == 6 {
				opts.V6Options.Mode = "unshaped"
			}
			created, err := NewInbound(t.Context(), nil, capLog, "snell-in", opts)
			require.NoError(t, err)
			inb := created.(*Inbound)
			inb.router = &inboundCallbackRouter{}

			clientConn, serverConn := newSnellInboundTestPair(t)
			defer clientConn.Close()
			counted := &inboundCountingConn{Conn: serverConn}
			var onCloseCalls atomic.Int32
			onCloseErr := make(chan error, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(err error) {
					if onCloseCalls.Add(1) == 1 {
						onCloseErr <- err
					}
				})
			}()

			raw := &testSnellRawClient{conn: clientConn, psk: []byte(psk)}
			raw.writeFirst(t, []byte{snellprotocol.RequestVersion, snellprotocol.CommandPing, 0})
			reply := raw.readFirst(t)
			require.Equal(t, []byte{snellprotocol.ReplyPong}, reply)
			waitInboundSignal(t, done, "initial-ping NewConnection")
			require.Equal(t, int32(1), counted.closes.Load())
			require.Equal(t, int32(1), onCloseCalls.Load())
			require.NoError(t, waitInboundErr(t, onCloseErr, "initial-ping onClose"))
			debugs, errs := capLog.counts()
			require.Zero(t, debugs)
			require.Zero(t, errs)
		})

		t.Run(fmt.Sprintf("v%d/initial-reuse-auth-fail", version), func(t *testing.T) {
			t.Parallel()
			capLog := &inboundCaptureLogger{}
			opts := option.SnellInboundOptions{
				Version: version,
				AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
					PSK:   psk,
					Users: []option.SnellUser{{Name: "alice", UserKey: "valid-key"}},
				},
			}
			if version == 6 {
				opts.V6Options.Mode = "unshaped"
			}
			created, err := NewInbound(t.Context(), nil, capLog, "snell-in", opts)
			require.NoError(t, err)
			inb := created.(*Inbound)
			inb.router = &inboundCallbackRouter{}

			clientConn, serverConn := newSnellInboundTestPair(t)
			defer clientConn.Close()
			counted := &inboundCountingConn{Conn: serverConn}
			var onCloseCalls atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
					onCloseCalls.Add(1)
				})
			}()

			raw := &testSnellRawClient{conn: clientConn, psk: []byte(psk)}
			raw.writeFirst(t, buildInboundSnellConnect(snellprotocol.CommandConnectV2, []byte("wrong-key"), "127.0.0.1", 443, []byte("hi")))
			<-done
			require.Equal(t, int32(1), counted.closes.Load())
			require.Equal(t, int32(1), onCloseCalls.Load())
			_, errs := capLog.counts()
			require.Equal(t, 1, errs)
		})

		t.Run(fmt.Sprintf("v%d/second-reuse-request-decode-fail-logs-and-closes-once", version), func(t *testing.T) {
			t.Parallel()
			capLog := &inboundCaptureLogger{}
			opts := option.SnellInboundOptions{
				Version: version,
				AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
					PSK: psk,
				},
			}
			if version == 6 {
				opts.V6Options.Mode = "unshaped"
			}
			created, err := NewInbound(t.Context(), nil, capLog, "snell-in", opts)
			require.NoError(t, err)
			inb := created.(*Inbound)
			inb.router = &inboundCallbackRouter{}

			clientConn, serverConn := newSnellInboundTestPair(t)
			defer clientConn.Close()
			counted := &inboundCountingConn{Conn: serverConn}
			var onCloseCalls atomic.Int32
			onCloseErr := make(chan error, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(err error) {
					if onCloseCalls.Add(1) == 1 {
						onCloseErr <- err
					}
				})
			}()

			raw := &testSnellRawClient{conn: clientConn, psk: []byte(psk)}
			raw.writeFirst(t, buildInboundSnellConnect(snellprotocol.CommandConnectV2, nil, "127.0.0.1", 443, []byte("ok")))
			raw.writeRecord(t, nil)
			reply := raw.readFirst(t)
			require.Equal(t, []byte{snellprotocol.ReplyTunnel, 'o', 'k'}, reply)
			_, isZero := raw.readRecord(t)
			require.True(t, isZero)

			// Malformed second request must log once via Snell's Logger and close/onClose once!
			raw.writeRecord(t, []byte{0x99, 0x01, 0x00})
			waitInboundSignal(t, done, "reuse-second-request NewConnection")
			require.Equal(t, int32(1), counted.closes.Load())
			require.Equal(t, int32(1), onCloseCalls.Load())
			require.ErrorContains(t, waitInboundErr(t, onCloseErr, "reuse-second-request onClose"), "decode request")
			_, errs := capLog.counts()
			require.Equal(t, 1, errs, "session error must remain observable in inbound logs")
		})
	}

	t.Run("v5/http-obfs-reject-single-close-and-onClose", func(t *testing.T) {
		t.Parallel()
		capLog := &inboundCaptureLogger{}
		created, err := NewInbound(t.Context(), nil, capLog, "snell-in", option.SnellInboundOptions{
			Version: 5,
			AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
				PSK: psk,
			},
			ObfsOptions: option.SnellObfsServerOptions{
				ObfsMode: "http",
			},
		})
		require.NoError(t, err)
		inb := created.(*Inbound)
		inb.router = &inboundCallbackRouter{}

		clientConn, serverConn := newSnellInboundTestPair(t)
		defer clientConn.Close()
		counted := &inboundCountingConn{Conn: serverConn}
		var onCloseCalls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.ParseSocksaddr("127.0.0.1:10000")}, func(error) {
				onCloseCalls.Add(1)
			})
		}()

		_, err = clientConn.Write([]byte("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1048576\r\n\r\n"))
		require.NoError(t, err)
		<-done
		require.Equal(t, int32(1), counted.closes.Load())
		require.Equal(t, int32(1), onCloseCalls.Load())
	})
}

type halfCloseBackendDialer struct {
	backendAddr string
}

func (d halfCloseBackendDialer) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, d.backendAddr)
}

func (halfCloseBackendDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

type countingReuseDialer struct {
	dials      atomic.Int32
	serverAddr string
}

func (d *countingReuseDialer) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, d.serverAddr)
}

func (*countingReuseDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

// TestSnellCoreOldRelayHalfCloseReuse exercises real sing-box Inbound.NewConnection
// wired into route.ConnectionManager across half-close, response-tail delivery,
// and connection reuse on both testing (NewConnRelay) and stable (finishConnectionCopy).
func TestSnellCoreOldRelayHalfCloseReuse(t *testing.T) {
	t.Parallel()
	const psk = "test-password-123456"

	// Backend TCP server that waits for client EOF (CloseWrite), then sends back payload + "-tail".
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = backendLn.Close() })
	go func() {
		for {
			conn, acceptErr := backendLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, readErr := io.ReadAll(c)
				if readErr != nil {
					return
				}
				_, _ = c.Write(append(req, []byte("-tail")...))
			}(conn)
		}
	}()

	for _, version := range []int{5, 6} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			t.Parallel()
			connMgr := route.NewConnectionManager(t.Context(), log.NewNOPFactory().NewLogger("conn"))
			backendDialer := halfCloseBackendDialer{backendAddr: backendLn.Addr().String()}
			opts := option.SnellInboundOptions{
				Version: version,
				AbstractSnellInboundOptions: option.AbstractSnellInboundOptions{
					PSK: psk,
				},
			}
			if version == 6 {
				opts.V6Options.Mode = "unshaped"
			}
			created, err := NewInbound(t.Context(), nil, log.NewNOPFactory().NewLogger("snell"), "snell-in", opts)
			require.NoError(t, err)
			inb := created.(*Inbound)
			inb.router = &inboundCallbackRouter{
				onRoute: func(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
					connMgr.NewConnection(ctx, backendDialer, conn, metadata, onClose)
				},
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })

			var transportCloses atomic.Int32
			var sessionOnClose atomic.Int32
			sessionDone := make(chan struct{}, 1)
			go func() {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				counted := &inboundCountingConn{Conn: conn}
				inb.NewConnection(t.Context(), counted, adapter.InboundContext{Source: M.SocksaddrFromNet(conn.RemoteAddr())}, func(error) {
					sessionOnClose.Add(1)
				})
				transportCloses.Store(counted.closes.Load())
				sessionDone <- struct{}{}
			}()

			dialer := &countingReuseDialer{serverAddr: ln.Addr().String()}
			var dial func(context.Context, M.Socksaddr) (net.Conn, error)
			var closeClient func() error
			if version == 5 {
				client, err := snellv4.NewClient(snellv4.ClientOptions{
					PSK:    []byte(psk),
					Reuse:  true,
					Dialer: dialer,
					Server: M.ParseSocksaddr(ln.Addr().String()),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				dial = client.DialContext
				closeClient = client.Close
			} else {
				client, err := snellv6.NewClient(snellv6.ClientOptions{
					PSK:    []byte(psk),
					Mode:   snellv6.ModeUnshaped,
					Reuse:  true,
					Dialer: dialer,
					Server: M.ParseSocksaddr(ln.Addr().String()),
				})
				require.NoError(t, err)
				client.SetKeepIdleConnections(true)
				dial = client.DialContext
				closeClient = client.Close
			}

			for i := range 2 {
				payload := fmt.Sprintf("req-%d", i)
				proxyConn, dialErr := dial(t.Context(), M.ParseSocksaddr(backendLn.Addr().String()))
				require.NoError(t, dialErr)
				_, writeErr := proxyConn.Write([]byte(payload))
				require.NoError(t, writeErr)
				require.NoError(t, N.CloseWrite(proxyConn))
				got, readErr := io.ReadAll(proxyConn)
				require.NoError(t, readErr)
				require.Equal(t, payload+"-tail", string(got))
				require.NoError(t, proxyConn.Close())
				require.Zero(t, sessionOnClose.Load(), "underlying session onClose must stay 0 across reused requests")
			}

			require.Equal(t, int32(1), dialer.dials.Load(), "expected both requests to reuse one TCP transport")
			require.NoError(t, closeClient())
			select {
			case <-sessionDone:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for Snell inbound session shutdown")
			}
			require.Equal(t, int32(1), transportCloses.Load())
			require.Equal(t, int32(1), sessionOnClose.Load())
		})
	}
}
