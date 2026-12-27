package mixed_test

import (
	std_bufio "bufio"
	"context"
	"fmt"
	"io"
	"net"
	stdHTTP "net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/leakcheck"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"github.com/stretchr/testify/require"
)

func TestMixedInboundServiceLeakCheck(t *testing.T) {
	t.Run("positive_control_catches_leaked_goroutine", func(t *testing.T) {
		var check leakcheck.Check
		reported := make(chan leakcheck.Result, 1)
		check.Start(func() func(leakcheck.Result) {
			return func(result leakcheck.Result) {
				reported <- result
			}
		})

		release := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-release
		})
		t.Cleanup(func() {
			close(release)
			wg.Wait()
		})

		check.Finish(leakcheck.ReasonStop)
		select {
		case result := <-reported:
			require.GreaterOrEqual(t, result.LeakedGoroutines, 1)
			require.Contains(t, string(result.Stacks), "TestMixedInboundServiceLeakCheck")
		case <-time.After(C.StopTimeout + 3*time.Second):
			t.Fatal("positive control leakcheck did not report leaked goroutine")
		}
	})

	t.Run("stalled_mixed_connections_leave_zero_leaks_across_reload_and_stop", func(t *testing.T) {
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
					req, readErr := stdHTTP.ReadRequest(std_bufio.NewReader(c))
					if readErr != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				}()
			}
		}()

		var check leakcheck.Check
		reported := make(chan leakcheck.Result, 1)
		check.Start(func() func(leakcheck.Result) {
			return func(result leakcheck.Result) {
				reported <- result
			}
		})

		var keptOpen []net.Conn
		t.Cleanup(func() {
			for _, c := range keptOpen {
				_ = c.Close()
			}
		})

		runGeneration := func(cancelParent bool) {
			parentCtx, cancelParentFn := context.WithCancel(context.Background())
			t.Cleanup(cancelParentFn)

			port := listenLoopbackPort(t)
			rawInbound, newErr := mixed.NewInbound(parentCtx, dialEchoRouter(t), log.NewNOPFactory().Logger(), "mixed-leak", option.HTTPMixedInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     new(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
					ListenPort: port,
				},
			})
			require.NoError(t, newErr)
			scope := adapter.NewScope(parentCtx, log.NewNOPFactory().Logger())
			require.NoError(t, rawInbound.Start(adapter.StartStateInitialize, scope))
			require.NoError(t, rawInbound.Start(adapter.StartStateStart, scope))
			addr := fmt.Sprintf("127.0.0.1:%d", port)
			backend := backendLn.Addr().String()

			// Open 6 HTTP connections (2 zero-byte Peek, 2 partial HTTP, 2 idle keep-alive after 200)
			// plus 1 SOCKS5 UDP ASSOCIATE waiting for first packet; keep ALL clients open across stop.
			var genClients []net.Conn
			for range 2 {
				c, dErr := net.Dial("tcp", addr)
				require.NoError(t, dErr)
				genClients = append(genClients, c)
			}
			for range 2 {
				c, dErr := net.Dial("tcp", addr)
				require.NoError(t, dErr)
				_, wErr := c.Write([]byte("GET http://example.com/"))
				require.NoError(t, wErr)
				genClients = append(genClients, c)
			}
			for range 2 {
				c, dErr := net.Dial("tcp", addr)
				require.NoError(t, dErr)
				require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
				_, wErr := fmt.Fprintf(c, "GET http://%s/keep HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", backend, backend)
				require.NoError(t, wErr)
				resp, rErr := stdHTTP.ReadResponse(std_bufio.NewReader(c), nil)
				require.NoError(t, rErr)
				_, _ = io.Copy(io.Discard, resp.Body)
				require.NoError(t, c.SetDeadline(time.Time{}))
				genClients = append(genClients, c)
			}
			udpClient, dErr := net.Dial("tcp", addr)
			require.NoError(t, dErr)
			require.NoError(t, udpClient.SetDeadline(time.Now().Add(3*time.Second)))
			udpResp, hErr := socks.ClientHandshake5(udpClient, socks5.CommandUDPAssociate, M.ParseSocksaddrHostPort("0.0.0.0", 0), "", "")
			require.NoError(t, hErr)
			require.Equal(t, socks5.ReplyCodeSuccess, udpResp.ReplyCode)
			require.NoError(t, udpClient.SetDeadline(time.Time{}))
			genClients = append(genClients, udpClient)
			keptOpen = append(keptOpen, genClients...)

			// Confirm the exact production serveRequest stack is actually blocked before shutdown.
			deadline := time.Now().Add(2 * time.Second)
			foundServeRequest := false
			for time.Now().Before(deadline) {
				dump := leakcheck.Dump(4 << 20)
				require.NotNil(t, dump, "leakcheck.Dump must not return nil")
				if strings.Contains(string(dump), "transport/http.(*serverConn).serveRequest") {
					foundServeRequest = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			require.True(t, foundServeRequest, "expected blocked transport/http.(*serverConn).serveRequest goroutines before shutdown")

			if cancelParent {
				cancelParentFn()
			}
			require.NoError(t, scope.Close())
			if !cancelParent {
				require.NoError(t, parentCtx.Err())
			}

			for i, c := range genClients {
				assertPeerClosed(t, c, fmt.Sprintf("generation client %d", i))
			}
		}

		// Generation 1: direct Scope.Close (Box.Close without outer cancel).
		runGeneration(false)
		// Generation 2: SFA-style cancel + Scope.Close.
		runGeneration(true)

		check.Finish(leakcheck.ReasonStop)
		select {
		case result := <-reported:
			t.Fatalf("unexpected goroutine leak reported (%d leaked):\n%s", result.LeakedGoroutines, string(result.Stacks))
		case <-time.After(C.StopTimeout + 2*time.Second):
		}
	})
}
