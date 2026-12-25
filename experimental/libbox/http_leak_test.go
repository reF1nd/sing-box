package libbox

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/leakcheck"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

type noopCommandServerHandler struct{}

func (noopCommandServerHandler) ServiceStop() error   { return nil }
func (noopCommandServerHandler) ServiceReload() error { return nil }
func (noopCommandServerHandler) GetSystemProxyStatus() (SystemProxyStatus, error) {
	return SystemProxyStatus{}, nil
}
func (noopCommandServerHandler) SetSystemProxyEnabled(bool) error { return nil }
func (noopCommandServerHandler) TriggerNativeCrash() error        { return nil }
func (noopCommandServerHandler) WriteDebugMessage(string)         {}
func (noopCommandServerHandler) ConnectSSHAgent() (int32, error)  { return 0, nil }

func newTestCommandServerWithCheck(t *testing.T, check *leakcheck.Check) *CommandServer {
	t.Helper()
	ctx := baseContext(nil)
	return newCommandServer(ctx, &platformHandler{noopCommandServerHandler{}}, check)
}

func isolateLibboxPaths(t *testing.T) string {
	t.Helper()
	origBasePath := sBasePath
	origWorkingPath := sWorkingPath
	tempDir := t.TempDir()
	sBasePath = tempDir
	sWorkingPath = tempDir
	t.Cleanup(func() {
		sBasePath = origBasePath
		sWorkingPath = origWorkingPath
		invalidateLeakReports()
	})
	return tempDir
}

func startLabeledTestServer(t *testing.T, handler http.Handler, enableHTTP2 bool, useTLS bool) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = enableHTTP2
	// Tag the in-process test server fixture so its per-connection serve goroutines
	// do not pollute client leakcheck assertions.
	leakcheck.DoNonService(context.Background(), func(context.Context) {
		if useTLS {
			server.StartTLS()
		} else {
			server.Start()
		}
	})
	t.Cleanup(server.Close)
	return server
}

func waitSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func currentGoroutineHeader() []byte {
	buf := make([]byte, 4096)
	n := runtime.Stack(buf, false)
	header, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	return header
}

func TestCommandServerStartErrorDuringStandaloneDial(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")
	tempDir := isolateLibboxPaths(t)

	dialStarted := make(chan struct{})
	dialRelease := make(chan struct{})
	var (
		releaseOnce sync.Once
		dialWG      sync.WaitGroup
	)
	releaseDial := func() {
		releaseOnce.Do(func() {
			close(dialRelease)
		})
	}

	// Exercise the real NewCommandServer + NewLeakReporter + start_error shutdown sequence
	// across the full C.StopTimeout window.
	server, err := NewCommandServer(noopCommandServerHandler{}, nil)
	require.NoError(t, err)
	var closeServerOnce sync.Once
	closeServer := func() {
		closeServerOnce.Do(func() {
			server.Close()
		})
	}
	t.Cleanup(closeServer)

	client := NewHTTPClient().(*httpClient)
	t.Cleanup(func() {
		releaseDial()
		dialWG.Wait()
		client.Close()
	})
	client.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		standaloneBlockedDialMarker(dialStarted, dialRelease)
		return nil, errors.New("aborted test dial")
	}

	dialWG.Go(func() {
		req := client.NewRequest()
		if setErr := req.SetURL("http://127.0.0.1:1/releases"); setErr != nil {
			return
		}
		_, _ = req.Execute()
	})

	waitSignal(t, dialStarted, "standalone dial start")

	// Reproduce a config decode failure (removed match_only field) like the user's crash report.
	err = server.StartOrReloadService(`{"route":{"rules":[{"action":"resolve","match_only":true}]}}`, OverrideOptions{})
	require.Error(t, err)
	require.ErrorContains(t, err, "match_only")

	// Run the same shutdown sequence as SFA BoxService.closeCommandServer().
	require.NoError(t, server.CloseService())
	closeServer()

	// Confirm the standalone dial goroutine stays alive across the full C.StopTimeout window.
	dump := leakcheck.Dump(4 << 20)
	require.True(t, bytes.Contains(dump, []byte("standaloneBlockedDialMarker")), "expected live standalone HTTP dial goroutine in dump")

	time.Sleep(C.StopTimeout + 300*time.Millisecond)

	entries, readErr := os.ReadDir(filepath.Join(tempDir, "crash_reports"))
	if readErr != nil {
		require.ErrorIs(t, readErr, os.ErrNotExist)
	} else {
		require.Empty(t, entries, "expected no leak report archive for standalone HTTP dial")
	}
}

func TestStandaloneHTTP1KeepAliveAfterCreatorExits(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	var connCount atomic.Int32
	targetServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "keepalive-ok")
	}))
	targetServer.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connCount.Add(1)
		}
	}
	leakcheck.DoNonService(context.Background(), func(context.Context) {
		targetServer.Start()
	})
	t.Cleanup(targetServer.Close)

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	client := NewHTTPClient().(*httpClient)
	t.Cleanup(client.Close)
	client.KeepAlive()

	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)
	content, err := resp.GetContent()
	require.NoError(t, err)
	require.Equal(t, "keepalive-ok", content)

	// Wait for dialConn creator to exit while persistConn readLoop/writeLoop remain alive.
	require.Eventually(t, func() bool {
		dump := leakcheck.Dump(4 << 20)
		return bytes.Contains(dump, []byte("net/http.(*persistConn).readLoop")) &&
			bytes.Contains(dump, []byte("net/http.(*persistConn).writeLoop")) &&
			!bytes.Contains(dump, []byte("net/http.(*Transport).dialConn("))
	}, 2*time.Second, 10*time.Millisecond)

	// Check.Finish invokes newReporter synchronously only when candidates is non-empty.
	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "expected zero leak candidates for standalone HTTP/1.1 KeepAlive loops")

	// Verify connection reuse still works.
	req2 := client.NewRequest()
	require.NoError(t, req2.SetURL(targetServer.URL))
	resp2, err := req2.Execute()
	require.NoError(t, err)
	content2, err := resp2.GetContent()
	require.NoError(t, err)
	require.Equal(t, "keepalive-ok", content2)
	require.Equal(t, int32(1), connCount.Load())
}

func TestStandaloneHTTP2KeepAliveAfterCreatorExits(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	targetServer := startLabeledTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "h2-ok")
	}), true, true)

	pool := x509.NewCertPool()
	pool.AddCert(targetServer.Certificate())

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	client := NewHTTPClient().(*httpClient)
	t.Cleanup(client.Close)
	client.KeepAlive()
	client.tls.RootCAs = pool

	req := client.NewRequest()
	require.NoError(t, req.SetURL(targetServer.URL))
	resp, err := req.Execute()
	require.NoError(t, err)
	rawResp := resp.(*httpResponse)
	require.Equal(t, 2, rawResp.ProtoMajor)
	content, err := resp.GetContent()
	require.NoError(t, err)
	require.Equal(t, "h2-ok", content)

	require.Eventually(t, func() bool {
		dump := leakcheck.Dump(4 << 20)
		return bytes.Contains(dump, []byte("ClientConn).readLoop")) &&
			!bytes.Contains(dump, []byte("net/http.(*Transport).dialConn("))
	}, 2*time.Second, 10*time.Millisecond)

	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "expected zero leak candidates for standalone HTTP/2 KeepAlive loop")
}

func TestStandaloneHTTPRedirectTLSAndErrorBodyExcluded(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	finalServer := startLabeledTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/error" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "upstream failure")
			return
		}
		_, _ = io.WriteString(w, "redirect-ok")
	}), false, false)

	redirectServer := startLabeledTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, finalServer.URL+r.URL.Path, http.StatusFound)
	}), false, false)

	// Prepare a TCP listener that accepts and stalls before TLS handshake.
	tlsListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tlsAccepted := make(chan struct{})
	tlsRelease := make(chan struct{})
	var (
		tlsReleaseOnce sync.Once
		tlsServerWG    sync.WaitGroup
		tlsClientWG    sync.WaitGroup
	)
	releaseTLS := func() {
		tlsReleaseOnce.Do(func() {
			close(tlsRelease)
		})
	}
	t.Cleanup(func() {
		releaseTLS()
		_ = tlsListener.Close()
		tlsServerWG.Wait()
		tlsClientWG.Wait()
	})
	leakcheck.DoNonService(context.Background(), func(context.Context) {
		tlsServerWG.Go(func() {
			conn, acceptErr := tlsListener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			close(tlsAccepted)
			<-tlsRelease
		})
	})

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	// 1. Redirect + KeepAlive across two servers + non-200 error body.
	redirectClient := NewHTTPClient().(*httpClient)
	t.Cleanup(redirectClient.Close)
	redirectClient.KeepAlive()

	req := redirectClient.NewRequest()
	require.NoError(t, req.SetURL(redirectServer.URL+"/ok"))
	resp, err := req.Execute()
	require.NoError(t, err)
	content, err := resp.GetContent()
	require.NoError(t, err)
	require.Equal(t, "redirect-ok", content)

	errReq := redirectClient.NewRequest()
	require.NoError(t, errReq.SetURL(redirectServer.URL+"/error"))
	_, err = errReq.Execute()
	require.ErrorContains(t, err, "HTTP 500")

	// 2. Stalled TLS handshake.
	tlsClient := NewHTTPClient().(*httpClient)
	t.Cleanup(tlsClient.Close)
	tlsClientWG.Go(func() {
		tlsReq := tlsClient.NewRequest()
		if setErr := tlsReq.SetURL("https://" + tlsListener.Addr().String() + "/"); setErr != nil {
			return
		}
		_, _ = tlsReq.Execute()
	})
	waitSignal(t, tlsAccepted, "stalled TLS accept")
	require.Eventually(t, func() bool {
		return bytes.Contains(leakcheck.Dump(4<<20), []byte("addTLS"))
	}, 2*time.Second, 10*time.Millisecond)

	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "expected zero leak candidates for standalone redirect/TLS/error-body HTTP")
}

type reentrantProgressHandler struct {
	onFirstUpdate func()
	once          sync.Once
}

func (h *reentrantProgressHandler) Update(int64, int64) {
	h.once.Do(func() {
		if h.onFirstUpdate != nil {
			h.onFirstUpdate()
		}
	})
}

func TestServiceHTTPLeakTunneledClientAndCallbackReentrancyRemainTracked(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")
	isolateLibboxPaths(t)

	streamServer := startLabeledTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "0123456789")
	}), false, false)

	// Create CommandServer before Check.Start so its own observers stay in baseline.
	server := newTestCommandServerWithCheck(t, nil)
	t.Cleanup(server.Close)

	var (
		standaloneDialStarted = make(chan struct{})
		serviceDialStarted    = make(chan struct{})
		tunneledDialStarted   = make(chan struct{})
		callbackChildStarted  = make(chan struct{})
		releaseAll            = make(chan struct{})
		releaseOnce           sync.Once
		wg                    sync.WaitGroup
	)
	release := func() {
		releaseOnce.Do(func() {
			close(releaseAll)
		})
	}

	var check leakcheck.Check
	reports := make(chan leakcheck.Result, 1)
	check.Start(func() func(leakcheck.Result) {
		return func(r leakcheck.Result) {
			reports <- r
		}
	})

	// 1. Standalone libbox HTTP dial (MUST be excluded).
	standaloneClient := NewHTTPClient().(*httpClient)
	standaloneClient.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		standaloneBlockedDialMarker(standaloneDialStarted, releaseAll)
		return nil, errors.New("standalone dial released")
	}

	// 2. Standalone libbox HTTP/1.1 KeepAlive idle connection (MUST be excluded).
	keepAliveClient := NewHTTPClient().(*httpClient)

	// 3. Plain unlabeled service HTTP transport dial (MUST be detected).
	serviceTransport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			serviceBlockedDialMarker(serviceDialStarted, releaseAll)
			return nil, errors.New("service dial released")
		},
	}
	serviceHTTPClient := &http.Client{Transport: serviceTransport}

	// 4. CommandServer.NewHTTPClient() (tunneled == true, MUST be detected).
	tunneledClient := server.NewHTTPClient().(*httpClient)
	require.True(t, tunneledClient.tunneled)
	tunneledClient.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		tunneledBlockedDialMarker(tunneledDialStarted, releaseAll)
		return nil, errors.New("tunneled dial released")
	}

	// 5. Download client for callback re-entrancy check.
	downloadClient := NewHTTPClient().(*httpClient)

	t.Cleanup(func() {
		release()
		wg.Wait()
		standaloneClient.Close()
		keepAliveClient.Close()
		serviceTransport.CloseIdleConnections()
		tunneledClient.Close()
		downloadClient.Close()
	})

	wg.Go(func() {
		req := standaloneClient.NewRequest()
		if err := req.SetURL("http://127.0.0.1:1/standalone"); err != nil {
			return
		}
		_, _ = req.Execute()
	})

	keepAliveClient.KeepAlive()
	kaReq := keepAliveClient.NewRequest()
	require.NoError(t, kaReq.SetURL(streamServer.URL))
	kaResp, err := kaReq.Execute()
	require.NoError(t, err)
	_, err = kaResp.GetContent()
	require.NoError(t, err)

	wg.Go(func() {
		_, _ = serviceHTTPClient.Get("http://127.0.0.1:1/service")
	})

	wg.Go(func() {
		req := tunneledClient.NewRequest()
		if err := req.SetURL("http://127.0.0.1:1/tunneled"); err != nil {
			return
		}
		_, _ = req.Execute()
	})

	dlReq := downloadClient.NewRequest()
	require.NoError(t, dlReq.SetURL(streamServer.URL))
	dlResp, err := dlReq.Execute()
	require.NoError(t, err)
	require.NoError(t, dlResp.WriteToWithProgress(filepath.Join(t.TempDir(), "file.bin"), &reentrantProgressHandler{
		onFirstUpdate: func() {
			wg.Go(func() {
				callbackSpawnedMarker(callbackChildStarted, releaseAll)
			})
		},
	}))

	waitSignal(t, standaloneDialStarted, "standalone dial start")
	waitSignal(t, serviceDialStarted, "service dial start")
	waitSignal(t, tunneledDialStarted, "tunneled dial start")
	waitSignal(t, callbackChildStarted, "callback child start")

	// Trigger real C.StopTimeout (5s) leak check.
	check.Finish(leakcheck.ReasonStartError)

	select {
	case result := <-reports:
		stacks := string(result.Stacks)
		require.NotContains(t, stacks, "standaloneBlockedDialMarker", "standalone HTTP dial must be excluded")
		require.NotContains(t, stacks, "net/http.(*persistConn).writeLoop", "standalone KeepAlive writeLoop must be excluded")
		require.Contains(t, stacks, "serviceBlockedDialMarker", "unlabeled service HTTP dial must be reported")
		require.Contains(t, stacks, "tunneledBlockedDialMarker", "tunneled CommandServer HTTP dial must be reported")
		require.Contains(t, stacks, "callbackSpawnedMarker", "goroutine spawned inside progress callback must be reported")
	case <-time.After(C.StopTimeout + 3*time.Second):
		t.Fatal("timed out waiting for real leak report")
	}
}

//go:noinline
func standaloneBlockedDialMarker(started chan<- struct{}, release <-chan struct{}) {
	close(started)
	<-release
}

//go:noinline
func serviceBlockedDialMarker(started chan<- struct{}, release <-chan struct{}) {
	close(started)
	<-release
}

//go:noinline
func tunneledBlockedDialMarker(started chan<- struct{}, release <-chan struct{}) {
	close(started)
	<-release
}

//go:noinline
func callbackSpawnedMarker(started chan<- struct{}, release <-chan struct{}) {
	close(started)
	<-release
}

type testNQHandler struct {
	onError func(string)
}

func (h *testNQHandler) OnProgress(NetworkQualityProgress) {}
func (h *testNQHandler) OnResult(NetworkQualityResult)     {}
func (h *testNQHandler) OnError(msg string) {
	if h.onError != nil {
		h.onError(msg)
	}
}

type testSTUNHandler struct {
	onError func(string)
}

func (h *testSTUNHandler) OnProgress(STUNTestProgress) {}
func (h *testSTUNHandler) OnResult(STUNTestResult)     {}
func (h *testSTUNHandler) OnError(msg string) {
	if h.onError != nil {
		h.onError(msg)
	}
}

func TestStandaloneNetworkQualityAndSTUNExcludedAndCallbackCleared(t *testing.T) {
	t.Setenv("GODEBUG", "tracebacklabels=1")

	nqHit := make(chan struct{})
	nqRelease := make(chan struct{})
	nqServer := startLabeledTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-nqHit:
		default:
			close(nqHit)
		}
		select {
		case <-nqRelease:
		case <-r.Context().Done():
		}
	}), false, false)

	stunConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	stunHit := make(chan struct{})
	stunWake := make(chan struct{})
	var stunReaderWG sync.WaitGroup
	leakcheck.DoNonService(context.Background(), func(context.Context) {
		stunReaderWG.Go(func() {
			buf := make([]byte, 2048)
			n, addr, readErr := stunConn.ReadFrom(buf)
			if readErr != nil || n < 20 {
				return
			}
			close(stunHit)
			<-stunWake
			// Reply with a malformed STUN response carrying the same transaction ID so
			// stun.Run terminates promptly after the leak check completes.
			reply := make([]byte, 24)
			reply[0], reply[1] = 0x01, 0x01 // Binding Success Response
			reply[2], reply[3] = 0x00, 0xFF // Declared length exceeds packet size -> parse error
			copy(reply[4:20], buf[4:20])    // Magic cookie + transaction ID
			_, _ = stunConn.WriteTo(reply, addr)
		})
	})

	var (
		check          leakcheck.Check
		reporterCalled atomic.Bool
	)
	check.Start(func() func(leakcheck.Result) {
		reporterCalled.Store(true)
		return func(leakcheck.Result) {}
	})

	nqErrHeader := make(chan string, 1)
	nq := NewNetworkQualityTest()
	stunErrHeader := make(chan string, 1)
	st := NewSTUNTest()

	var releaseOnce sync.Once
	releaseTasks := func() {
		releaseOnce.Do(func() {
			nq.Cancel()
			st.Cancel()
			close(nqRelease)
			close(stunWake)
		})
	}
	// Registered after startLabeledTestServer so tasks and blocked handlers unwind
	// before nqServer.Close() runs even when an assertion fails.
	t.Cleanup(func() {
		releaseTasks()
		_ = stunConn.Close()
		stunReaderWG.Wait()
	})

	nq.Start(nqServer.URL, true, 5, false, &testNQHandler{
		onError: func(string) {
			nqErrHeader <- string(currentGoroutineHeader())
		},
	})
	st.Start(stunConn.LocalAddr().String(), &testSTUNHandler{
		onError: func(string) {
			stunErrHeader <- string(currentGoroutineHeader())
		},
	})

	waitSignal(t, nqHit, "NetworkQualityTest HTTP config request")
	waitSignal(t, stunHit, "STUNTest UDP probe")

	check.Finish(leakcheck.ReasonStartError)
	require.False(t, reporterCalled.Load(), "expected zero leak candidates for standalone NetworkQualityTest and STUNTest")

	releaseTasks()

	select {
	case header := <-nqErrHeader:
		require.NotContains(t, header, "sing_box.leakcheck", "NetworkQualityTest callback must clear non-service label")
	case <-time.After(2 * time.Second):
		t.Fatal("NetworkQualityTest did not finish after Cancel")
	}
	select {
	case header := <-stunErrHeader:
		require.NotContains(t, header, "sing_box.leakcheck", "STUNTest callback must clear non-service label")
	case <-time.After(2 * time.Second):
		t.Fatal("STUNTest did not finish after Cancel")
	}
}
