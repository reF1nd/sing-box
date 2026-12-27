package mixed_test

import (
	std_bufio "bufio"
	"context"
	stdTLS "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	stdHTTP "net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	protocolHTTP "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/mixed"
	protocolSOCKS "github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"github.com/stretchr/testify/require"
)

type stubRouter struct {
	adapter.Router
	tcpFn func(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc)
	udpFn func(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc)
}

func (r *stubRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if r.tcpFn != nil {
		r.tcpFn(ctx, conn, metadata, onClose)
		return
	}
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func (r *stubRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if r.udpFn != nil {
		r.udpFn(ctx, conn, metadata, onClose)
		return
	}
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

type countCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countCloseConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func recvWithTimeout[T any](t *testing.T, ch <-chan T, label string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		var zero T
		return zero
	}
}

func newLoopbackTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			acceptErr <- aErr
			return
		}
		accepted <- conn
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	select {
	case srv := <-accepted:
		t.Cleanup(func() { _ = srv.Close() })
		return cli, srv
	case aErr := <-acceptErr:
		require.NoError(t, aErr)
		return nil, nil
	case <-time.After(3 * time.Second):
		t.Fatal("timed out accepting loopback TCP connection")
		return nil, nil
	}
}

func startEchoBackend(t *testing.T) string {
	t.Helper()
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = backendLn.Close() })
	go func() {
		for {
			c, acceptErr := backendLn.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				req, readErr := stdHTTP.ReadRequest(std_bufio.NewReader(c))
				if readErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}()
		}
	}()
	return backendLn.Addr().String()
}

func dialEchoRouter(t *testing.T) *stubRouter {
	t.Helper()
	return &stubRouter{
		tcpFn: func(_ context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
			backend, err := net.Dial("tcp", metadata.Destination.String())
			if err != nil {
				_ = conn.Close()
				if onClose != nil {
					onClose(err)
				}
				return
			}
			var wg sync.WaitGroup
			wg.Go(func() {
				_, _ = io.Copy(backend, conn)
				_ = backend.Close()
			})
			_, _ = io.Copy(conn, backend)
			_ = conn.Close()
			wg.Wait()
			if onClose != nil {
				onClose(nil)
			}
		},
	}
}

func startLifecycle(t *testing.T, parentCtx context.Context, component adapter.Lifecycle) (*adapter.Scope, func()) {
	t.Helper()
	scope := adapter.NewScope(parentCtx, log.NewNOPFactory().Logger())
	require.NoError(t, component.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, component.Start(adapter.StartStateStart, scope))
	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			_ = scope.Close()
		})
	}
	t.Cleanup(closeFn)
	return scope, closeFn
}

func assertPeerClosed(t *testing.T, conn net.Conn, label string) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	var b [1]byte
	_, err := conn.Read(b[:])
	require.Error(t, err, "%s should observe peer close after shutdown", label)
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		t.Fatalf("%s timed out waiting for peer close: %v", label, err)
	}
}

func selfSignedTLSOption(t *testing.T) *option.InboundTLSOptions {
	t.Helper()
	ts := httptest.NewTLSServer(nil)
	cert := ts.TLS.Certificates[0]
	ts.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return &option.InboundTLSOptions{
		Enabled:     true,
		Certificate: badoption.Listable[string]{string(certPEM)},
		Key:         badoption.Listable[string]{string(keyPEM)},
	}
}

func listenLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	require.NoError(t, ln.Close())
	return port
}

func TestMixedInboundDirectScopeCloseInterruptsAllPendingStages(t *testing.T) {
	backend := startEchoBackend(t)

	// Outer parentCtx stays alive to specifically prove direct Scope.Close() / Box.Close() works.
	parentCtx := context.Background()
	port := listenLoopbackPort(t)
	rawInbound, err := mixed.NewInbound(parentCtx, dialEchoRouter(t), log.NewNOPFactory().Logger(), "mixed-in", option.HTTPMixedInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
			ListenPort: port,
		},
	})
	require.NoError(t, err)
	_, closeScope := startLifecycle(t, parentCtx, rawInbound)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// 1. 0-byte connection blocked in mixed reader.Peek(1).
	zeroByte, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = zeroByte.Close() })

	// 2. Partial HTTP/1 request blocked in serverConn.serveRequest.
	partialHTTP, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = partialHTTP.Close() })
	_, err = partialHTTP.Write([]byte("GET http://example.com/"))
	require.NoError(t, err)

	// 3. Idle HTTP/1 keep-alive connection after completing a real 200 forward request.
	keepAliveHTTP, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = keepAliveHTTP.Close() })
	require.NoError(t, keepAliveHTTP.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = fmt.Fprintf(keepAliveHTTP, "GET http://%s/hello HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", backend, backend)
	require.NoError(t, err)
	resp, err := stdHTTP.ReadResponse(std_bufio.NewReader(keepAliveHTTP), nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "ok", string(body))
	require.NoError(t, keepAliveHTTP.SetDeadline(time.Time{}))

	// 4. SOCKS5 connection blocked mid-handshake.
	socksHalf, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = socksHalf.Close() })
	_, err = socksHalf.Write([]byte{socks5.Version, 0x01, socks5.AuthTypeNotRequired})
	require.NoError(t, err)
	var authReply [2]byte
	require.NoError(t, socksHalf.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.ReadFull(socksHalf, authReply[:])
	require.NoError(t, err)
	require.NoError(t, socksHalf.SetDeadline(time.Time{}))

	// 5. SOCKS5 UDP ASSOCIATE blocked waiting for first UDP packet (5m udpTimeout).
	socksUDP, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = socksUDP.Close() })
	require.NoError(t, socksUDP.SetDeadline(time.Now().Add(3*time.Second)))
	udpResp, err := socks.ClientHandshake5(socksUDP, socks5.CommandUDPAssociate, M.ParseSocksaddrHostPort("0.0.0.0", 0), "", "")
	require.NoError(t, err)
	require.Equal(t, socks5.ReplyCodeSuccess, udpResp.ReplyCode)
	require.NoError(t, socksUDP.SetDeadline(time.Time{}))

	time.Sleep(30 * time.Millisecond)

	// Close scope directly WITHOUT canceling parentCtx.
	closeScope()
	require.NoError(t, parentCtx.Err(), "parentCtx must remain uncanceled in direct Scope.Close test")

	assertPeerClosed(t, zeroByte, "mixed zero-byte Peek(1)")
	assertPeerClosed(t, partialHTTP, "mixed partial HTTP")
	assertPeerClosed(t, keepAliveHTTP, "mixed idle keep-alive HTTP")
	assertPeerClosed(t, socksHalf, "mixed SOCKS5 handshake")
	assertPeerClosed(t, socksUDP, "mixed SOCKS5 UDP ASSOCIATE")
}

func TestHTTPAndSOCKSInboundsDirectScopeCloseAndCallbacks(t *testing.T) {
	t.Run("http_inbound_tls_and_idle_scope_close", func(t *testing.T) {
		parentCtx := context.Background()
		port := listenLoopbackPort(t)
		rawInbound, err := protocolHTTP.NewInbound(parentCtx, &stubRouter{}, log.NewNOPFactory().Logger(), "http-in", option.HTTPInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: port,
			},
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: selfSignedTLSOption(t),
			},
		})
		require.NoError(t, err)
		_, closeScope := startLifecycle(t, parentCtx, rawInbound)
		addr := fmt.Sprintf("127.0.0.1:%d", port)

		// 1. Stalled before TLS ClientHello.
		stalledTLS, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = stalledTLS.Close() })

		// 2. Completed TLS handshake, then idle before HTTP request.
		tlsClient, err := stdTLS.Dial("tcp", addr, &stdTLS.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		t.Cleanup(func() { _ = tlsClient.Close() })

		time.Sleep(30 * time.Millisecond)
		closeScope()
		require.NoError(t, parentCtx.Err())

		assertPeerClosed(t, stalledTLS, "http stalled TLS handshake")
		assertPeerClosed(t, tlsClient, "http idle post-TLS")
	})

	t.Run("socks_inbound_scope_close_and_handoff_onclose_contract", func(t *testing.T) {
		parentCtx := context.Background()
		port := listenLoopbackPort(t)

		handedConnCh := make(chan net.Conn, 1)
		handedOnCloseCh := make(chan N.CloseHandlerFunc, 1)
		router := &stubRouter{
			tcpFn: func(_ context.Context, conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
				handedConnCh <- conn
				handedOnCloseCh <- onClose
			},
		}
		rawInbound, err := protocolSOCKS.NewInbound(parentCtx, router, log.NewNOPFactory().Logger(), "socks-in", option.SocksInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: port,
			},
		})
		require.NoError(t, err)
		socksInbound := rawInbound.(adapter.TCPInjectableInbound)
		_, closeScope := startLifecycle(t, parentCtx, rawInbound)
		addr := fmt.Sprintf("127.0.0.1:%d", port)

		// Part A: verify non-nil onClose is NOT invoked prematurely on successful CONNECT handoff.
		cli, srv := newLoopbackTCPPair(t)

		var onCloseCount atomic.Int32
		doneInject := make(chan struct{})
		go func() {
			defer close(doneInject)
			socksInbound.NewConnection(parentCtx, srv, adapter.InboundContext{
				Source: M.SocksaddrFromNet(srv.RemoteAddr()).Unwrap(),
			}, func(error) {
				onCloseCount.Add(1)
			})
		}()

		require.NoError(t, cli.SetDeadline(time.Now().Add(3*time.Second)))
		_, err = cli.Write([]byte{socks5.Version, 0x01, socks5.AuthTypeNotRequired})
		require.NoError(t, err)
		var authReply [2]byte
		_, err = io.ReadFull(cli, authReply[:])
		require.NoError(t, err)
		require.NoError(t, socks5.WriteRequest(cli, socks5.Request{
			Command:     socks5.CommandConnect,
			Destination: M.ParseSocksaddrHostPort("127.0.0.1", 80),
		}))

		recvWithTimeout(t, doneInject, "SOCKS NewConnection handoff")
		require.Equal(t, int32(0), onCloseCount.Load(), "onClose must not be invoked prematurely on successful SOCKS CONNECT handoff")
		handedConn := recvWithTimeout(t, handedConnCh, "SOCKS handed conn")
		handedOnClose := recvWithTimeout(t, handedOnCloseCh, "SOCKS handed onClose")
		_ = handedConn.Close()
		handedOnClose(nil)
		require.Equal(t, int32(1), onCloseCount.Load())

		// Part B: injected SOCKS connection canceled via Scope.Close() must close TCP exactly once
		// and deliver clean context.Canceled without net.ErrClosed pollution.
		cliCancel, srvCancel := newLoopbackTCPPair(t)
		countedCancel := &countCloseConn{Conn: srvCancel}
		var cancelOnCloseCount atomic.Int32
		cancelOnCloseErrCh := make(chan error, 1)
		doneCancel := make(chan struct{})
		go func() {
			defer close(doneCancel)
			socksInbound.NewConnection(parentCtx, countedCancel, adapter.InboundContext{
				Source: M.SocksaddrFromNet(srvCancel.RemoteAddr()).Unwrap(),
			}, func(it error) {
				cancelOnCloseCount.Add(1)
				cancelOnCloseErrCh <- it
			})
		}()
		require.NoError(t, cliCancel.SetDeadline(time.Now().Add(3*time.Second)))
		_, err = cliCancel.Write([]byte{socks5.Version, 0x01, socks5.AuthTypeNotRequired})
		require.NoError(t, err)
		_, err = io.ReadFull(cliCancel, authReply[:])
		require.NoError(t, err)
		require.NoError(t, cliCancel.SetDeadline(time.Time{}))

		// Part C: idle SOCKS5 handshake & UDP ASSOCIATE on listener close immediately on Scope.Close().
		idleClient, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = idleClient.Close() })

		udpClient, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = udpClient.Close() })
		require.NoError(t, udpClient.SetDeadline(time.Now().Add(3*time.Second)))
		resp, err := socks.ClientHandshake5(udpClient, socks5.CommandUDPAssociate, M.ParseSocksaddrHostPort("0.0.0.0", 0), "", "")
		require.NoError(t, err)
		require.Equal(t, socks5.ReplyCodeSuccess, resp.ReplyCode)
		require.NoError(t, udpClient.SetDeadline(time.Time{}))

		time.Sleep(30 * time.Millisecond)
		closeScope()
		require.NoError(t, parentCtx.Err())

		recvWithTimeout(t, doneCancel, "injected SOCKS cancel exit")
		require.Equal(t, int32(1), countedCancel.closes.Load(), "SOCKS cancel must close TCP conn exactly once")
		require.Equal(t, int32(1), cancelOnCloseCount.Load())
		cancelErr := recvWithTimeout(t, cancelOnCloseErrCh, "injected SOCKS onClose err")
		require.ErrorIs(t, cancelErr, context.Canceled)
		require.NotErrorIs(t, cancelErr, net.ErrClosed)

		assertPeerClosed(t, idleClient, "socks idle client")
		assertPeerClosed(t, udpClient, "socks UDP ASSOCIATE client")
	})

	t.Run("mixed_injected_handoff_and_socks_cancel_single_close", func(t *testing.T) {
		parentCtx := context.Background()
		handedCh := make(chan N.CloseHandlerFunc, 2)
		router := &stubRouter{
			tcpFn: func(_ context.Context, conn net.Conn, _ adapter.InboundContext, onClose N.CloseHandlerFunc) {
				_ = conn.Close()
				handedCh <- onClose
			},
		}
		rawInbound, err := mixed.NewInbound(parentCtx, router, log.NewNOPFactory().Logger(), "mixed-inj", option.HTTPMixedInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: listenLoopbackPort(t),
			},
		})
		require.NoError(t, err)
		mixedInbound := rawInbound.(adapter.TCPInjectableInbound)
		_, closeScope := startLifecycle(t, parentCtx, rawInbound)

		for _, proto := range []string{"http", "socks5"} {
			cli, srv := newLoopbackTCPPair(t)

			var onCloseCount atomic.Int32
			done := make(chan struct{})
			go func() {
				defer close(done)
				mixedInbound.NewConnection(parentCtx, srv, adapter.InboundContext{
					Source: M.SocksaddrFromNet(srv.RemoteAddr()).Unwrap(),
				}, func(error) {
					onCloseCount.Add(1)
				})
			}()

			require.NoError(t, cli.SetDeadline(time.Now().Add(3*time.Second)))
			if proto == "http" {
				_, err = cli.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
				require.NoError(t, err)
				r := std_bufio.NewReader(cli)
				line, readErr := r.ReadString('\n')
				require.NoError(t, readErr)
				require.Contains(t, line, "200 Connection established")
			} else {
				_, err = cli.Write([]byte{socks5.Version, 0x01, socks5.AuthTypeNotRequired})
				require.NoError(t, err)
				var reply [2]byte
				_, err = io.ReadFull(cli, reply[:])
				require.NoError(t, err)
				require.NoError(t, socks5.WriteRequest(cli, socks5.Request{
					Command:     socks5.CommandConnect,
					Destination: M.ParseSocksaddrHostPort("127.0.0.1", 80),
				}))
			}

			recvWithTimeout(t, done, fmt.Sprintf("mixed %s NewConnection", proto))
			require.Equal(t, int32(0), onCloseCount.Load(), "mixed %s CONNECT must not invoke onClose before handler finishes", proto)
			cb := recvWithTimeout(t, handedCh, fmt.Sprintf("mixed %s handed onClose", proto))
			cb(nil)
			require.Equal(t, int32(1), onCloseCount.Load())
		}

		// Verify mixed SOCKS5 branch closes TCP exactly once on Scope.Close().
		cliCancel, srvCancel := newLoopbackTCPPair(t)
		countedCancel := &countCloseConn{Conn: srvCancel}
		var cancelOnCloseCount atomic.Int32
		cancelErrCh := make(chan error, 1)
		doneCancel := make(chan struct{})
		go func() {
			defer close(doneCancel)
			mixedInbound.NewConnection(parentCtx, countedCancel, adapter.InboundContext{
				Source: M.SocksaddrFromNet(srvCancel.RemoteAddr()).Unwrap(),
			}, func(it error) {
				cancelOnCloseCount.Add(1)
				cancelErrCh <- it
			})
		}()
		require.NoError(t, cliCancel.SetDeadline(time.Now().Add(3*time.Second)))
		_, err = cliCancel.Write([]byte{socks5.Version, 0x01, socks5.AuthTypeNotRequired})
		require.NoError(t, err)
		var reply [2]byte
		_, err = io.ReadFull(cliCancel, reply[:])
		require.NoError(t, err)
		require.NoError(t, cliCancel.SetDeadline(time.Time{}))

		time.Sleep(25 * time.Millisecond)
		closeScope()
		recvWithTimeout(t, doneCancel, "mixed SOCKS5 cancel exit")
		require.Equal(t, int32(1), countedCancel.closes.Load())
		require.Equal(t, int32(1), cancelOnCloseCount.Load())
		cancelErr := recvWithTimeout(t, cancelErrCh, "mixed SOCKS5 cancel onClose err")
		require.ErrorIs(t, cancelErr, context.Canceled)
		require.NotErrorIs(t, cancelErr, net.ErrClosed)
	})

	t.Run("injected_http_and_mixed_non_keepalive_forward_invokes_onclose_once", func(t *testing.T) {
		backend := startEchoBackend(t)
		parentCtx := context.Background()

		httpRaw, err := protocolHTTP.NewInbound(parentCtx, dialEchoRouter(t), log.NewNOPFactory().Logger(), "http-detour", option.HTTPInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: listenLoopbackPort(t),
			},
		})
		require.NoError(t, err)
		_, _ = startLifecycle(t, parentCtx, httpRaw)

		mixedRaw, err := mixed.NewInbound(parentCtx, dialEchoRouter(t), log.NewNOPFactory().Logger(), "mixed-detour", option.HTTPMixedInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: listenLoopbackPort(t),
			},
		})
		require.NoError(t, err)
		_, _ = startLifecycle(t, parentCtx, mixedRaw)

		for _, tc := range []struct {
			name string
			in   adapter.TCPInjectableInbound
		}{
			{name: "http", in: httpRaw.(adapter.TCPInjectableInbound)},
			{name: "mixed", in: mixedRaw.(adapter.TCPInjectableInbound)},
		} {
			cli, srv := newLoopbackTCPPair(t)
			counted := &countCloseConn{Conn: srv}
			var onCloseCount atomic.Int32
			onCloseDone := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				tc.in.NewConnection(parentCtx, counted, adapter.InboundContext{
					Source: M.SocksaddrFromNet(srv.RemoteAddr()).Unwrap(),
				}, func(error) {
					if onCloseCount.Add(1) == 1 {
						close(onCloseDone)
					}
				})
			}()

			require.NoError(t, cli.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = fmt.Fprintf(cli, "GET http://%s/detour HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", backend, backend)
			require.NoError(t, err)
			resp, err := stdHTTP.ReadResponse(std_bufio.NewReader(cli), nil)
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, "ok", string(body))

			recvWithTimeout(t, done, tc.name+" detour forward exit")
			recvWithTimeout(t, onCloseDone, tc.name+" detour forward onClose")
			require.Equal(t, int32(1), onCloseCount.Load())
			require.Equal(t, int32(1), counted.closes.Load())
		}
	})
}
