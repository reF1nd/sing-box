package clashapi

import (
	"bytes"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/leakcheck"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

func TestClashStreamServiceLeakCheck(t *testing.T) {
	// Positive control: prove leakcheck.Check catches a goroutine surviving past StopTimeout.
	t.Run("positive control catches real leaked goroutine", func(t *testing.T) {
		var check leakcheck.Check
		reported := make(chan leakcheck.Result, 1)
		check.Start(func() func(leakcheck.Result) {
			return func(result leakcheck.Result) {
				reported <- result
			}
		})

		release := make(chan struct{})
		var leakedWG sync.WaitGroup
		leakedWG.Go(func() {
			<-release
		})
		t.Cleanup(func() {
			close(release)
			leakedWG.Wait()
		})

		check.Finish(leakcheck.ReasonStop)
		select {
		case result := <-reported:
			require.GreaterOrEqual(t, result.LeakedGoroutines, 1)
			require.Contains(t, string(result.Stacks), "TestClashStreamServiceLeakCheck")
		case <-time.After(C.StopTimeout + 3*time.Second):
			t.Fatal("positive control leakcheck did not report leaked goroutine")
		}
	})

	// End-to-end multi-generation reload + stop check using real TCP backpressure on /connections and /logs.
	t.Run("stalled WebSockets leave zero leaks across reload and stop", func(t *testing.T) {
		var check leakcheck.Check
		reported := make(chan leakcheck.Result, 1)
		check.Start(func() func(leakcheck.Result) {
			return func(result leakcheck.Result) {
				reported <- result
			}
		})

		runGeneration := func() {
			parentCtx := context.Background()
			logFactory := newTrackingLogFactory(t, parentCtx)
			t.Cleanup(func() { _ = logFactory.Close() })
			trafficManager := trafficcontrol.NewManager()
			ctx := service.ContextWithPtr(parentCtx, trafficManager)
			ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
			ctx = service.ContextWithPtr(ctx, clashmode.NewManager(ctx, logFactory.Logger(), "", nil))

			rawServer, err := NewServer(ctx, logFactory, option.ClashAPIOptions{
				ExternalController: "127.0.0.1:0",
			})
			require.NoError(t, err)
			server := rawServer.(*Server)
			scope := adapter.NewScope(ctx, logFactory.Logger())
			scope.Add(logFactory.Close)
			t.Cleanup(func() { _ = scope.Close() })

			p1, p2 := net.Pipe()
			tracked := trafficManager.RoutedConnection(parentCtx, p1, adapter.InboundContext{
				Network:       "tcp",
				Source:        M.ParseSocksaddr("192.0.2.1:12345"),
				Destination:   M.ParseSocksaddr("198.51.100.2:443"),
				Domain:        strings.Repeat("b", 8192) + ".example",
				OutboundChain: []adapter.Outbound{stubStreamOutbound{}},
			}, nil, stubStreamOutbound{})
			t.Cleanup(func() {
				_ = tracked.Close()
				_ = p2.Close()
			})

			rawListener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			listener := &observingTCPListener{Listener: rawListener}
			serveCtx := scope.Context()
			server.httpServer.BaseContext = func(net.Listener) context.Context {
				return serveCtx
			}
			scope.Add(server.httpServer.Close)
			var serveWG sync.WaitGroup
			serveWG.Go(func() {
				_ = server.httpServer.Serve(listener)
			})
			t.Cleanup(func() {
				_ = scope.Close()
				serveWG.Wait()
			})

			dialSmall := func(path string) *testWSClient {
				dialer := ws.Dialer{
					NetDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
						var d net.Dialer
						conn, err := d.DialContext(ctx, network, addr)
						if tcpConn, ok := conn.(*net.TCPConn); ok {
							_ = tcpConn.SetReadBuffer(4096)
							_ = tcpConn.SetWriteBuffer(4096)
						}
						return conn, err
					},
				}
				// Intentionally keep client sockets open until test cleanup so server-side shutdown alone must release handlers.
				return dialTestWS(t, dialer, "ws://"+listener.Addr().String()+path)
			}

			connWS := dialSmall("/connections?interval=5")
			_ = connWS.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err = wsutil.ReadServerText(connWS)
			require.NoError(t, err)

			logsWS := dialSmall("/logs?level=info")
			<-logFactory.subscribed
			logFactory.Logger().Info("seed-log")
			_ = logsWS.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err = wsutil.ReadServerText(logsWS)
			require.NoError(t, err)

			var serverConnObs, serverLogsObs *observedConn
			require.Eventually(t, func() bool {
				conns := listener.snapshotConns()
				if len(conns) >= 2 {
					serverConnObs = conns[0]
					serverLogsObs = conns[1]
					return true
				}
				return false
			}, 3*time.Second, 5*time.Millisecond)

			stopEmit := make(chan struct{})
			var emitWG sync.WaitGroup
			largePayload := strings.Repeat("y", 16384)
			emitWG.Go(func() {
				for {
					select {
					case <-stopEmit:
						return
					default:
						logFactory.Logger().Info(largePayload)
						time.Sleep(time.Millisecond)
					}
				}
			})
			t.Cleanup(func() {
				select {
				case <-stopEmit:
				default:
					close(stopEmit)
				}
				emitWG.Wait()
			})

			require.Eventually(t, func() bool {
				if serverConnObs.inWrite.Load() == 0 || serverLogsObs.inWrite.Load() == 0 {
					return false
				}
				c1 := serverConnObs.writeCalls.Load()
				l1 := serverLogsObs.writeCalls.Load()
				time.Sleep(50 * time.Millisecond)
				if serverConnObs.inWrite.Load() == 0 || serverLogsObs.inWrite.Load() == 0 ||
					serverConnObs.writeCalls.Load() != c1 || serverLogsObs.writeCalls.Load() != l1 {
					return false
				}
				dump := leakcheck.Dump(4 << 20)
				return bytes.Contains(dump, []byte("getConnections")) &&
					bytes.Contains(dump, []byte("getLogs")) &&
					bytes.Contains(dump, []byte("ws.WriteFrame")) &&
					bytes.Contains(dump, []byte("(*wsStream).readLoop"))
			}, 5*time.Second, 20*time.Millisecond)

			close(stopEmit)
			emitWG.Wait()

			// Keep both client sockets open while stopping the service scope, simulating stalled dashboards.
			require.NoError(t, scope.Close())
			serveWG.Wait()
			require.Eventually(t, func() bool {
				return serverConnObs.inWrite.Load() == 0 &&
					serverLogsObs.inWrite.Load() == 0 &&
					logFactory.activeSubs.Load() == 0
			}, 3*time.Second, 10*time.Millisecond)
		}

		// Two consecutive generations simulate SFW StartOrReloadService keeping one leakcheck session.
		runGeneration()
		runGeneration()

		dumpAfter := leakcheck.Dump(4 << 20)
		require.NotNil(t, dumpAfter)
		require.NotContains(t, string(dumpAfter), "getConnections")
		require.NotContains(t, string(dumpAfter), "getLogs")
		require.NotContains(t, string(dumpAfter), "(*wsStream).readLoop")

		check.Finish(leakcheck.ReasonStop)
		select {
		case result := <-reported:
			t.Fatalf("unexpected leaked goroutines reported (%d):\n%s", result.LeakedGoroutines, string(result.Stacks))
		case <-time.After(C.StopTimeout + 500*time.Millisecond):
		}
	})
}
