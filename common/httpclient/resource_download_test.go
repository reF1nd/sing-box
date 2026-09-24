package httpclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type downloadTestDialer struct {
	N.Dialer
	access   sync.Mutex
	policies []bool
}

func (d *downloadTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.policies = append(d.policies, interrupt.IsResourceDownloadFromContext(ctx))
	d.access.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

func TestResourceDownloadConnectionPoolIsolation(t *testing.T) {
	for _, version := range []int{1, 2} {
		for _, firstDownload := range []bool{false, true} {
			name := "ordinary-first"
			if firstDownload {
				name = "download-first"
			}
			t.Run(fmt.Sprintf("http%d/%s", version, name), func(t *testing.T) {
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
				server.EnableHTTP2 = version == 2
				var tlsConfig boxTLS.Config
				if version == 2 {
					server.StartTLS()
					var err error
					tlsConfig, err = boxTLS.NewSTDClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{Enabled: true, Insecure: true})
					require.NoError(t, err)
				} else {
					server.Start()
				}
				defer server.Close()
				dialer := new(downloadTestDialer)
				transport := &ManagedTransport{cheapRebuild: true, factory: func(fallback *versionFallback, download bool) (innerTransport, error) {
					return newTransport(resourceDownloadDialer(dialer, download), tlsConfig, option.HTTPClientOptions{Version: version, DisableVersionFallback: true}, fallback)
				}}
				defer transport.close()
				shared := new(sharedState)
				clients := []*http.Client{{Transport: newSharedRef(transport, shared)}, {Transport: newSharedRef(transport, shared)}}
				request := func(download bool) {
					ctx := context.Background()
					if download {
						ctx = interrupt.ContextWithIsResourceDownload(ctx, true)
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
					require.NoError(t, err)
					index := 0
					if download {
						index = 1
					}
					resp, err := clients[index].Do(req)
					require.NoError(t, err)
					require.Equal(t, version, resp.ProtoMajor)
					_, err = io.ReadAll(resp.Body)
					require.NoError(t, err)
					require.NoError(t, resp.Body.Close())
				}
				for range 2 {
					request(firstDownload)
					request(!firstDownload)
				}
				dialer.access.Lock()
				require.Equal(t, []bool{firstDownload, !firstDownload}, dialer.policies)
				dialer.access.Unlock()
				transport.Reset()
				request(firstDownload)
				request(!firstDownload)
				transport.CloseIdleConnections()
				request(firstDownload)
				request(!firstDownload)
				dialer.access.Lock()
				require.Equal(t, []bool{firstDownload, !firstDownload, firstDownload, !firstDownload, firstDownload, !firstDownload}, dialer.policies)
				dialer.access.Unlock()
			})
		}
	}
}

func TestResourceDownloadResetPreservesActiveBody(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-release:
			_, _ = io.WriteString(w, "second")
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	dialer := new(downloadTestDialer)
	transport := &ManagedTransport{cheapRebuild: true, factory: func(_ *versionFallback, download bool) (innerTransport, error) {
		return newHTTP1Transport(resourceDownloadDialer(dialer, download), nil), nil
	}}
	defer transport.close()
	ctx, cancel := context.WithCancel(interrupt.ContextWithIsResourceDownload(context.Background(), true))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	first := make([]byte, 5)
	_, err = io.ReadFull(resp.Body, first)
	require.NoError(t, err)
	transport.Reset()
	transport.CloseIdleConnections()
	close(release)
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "firstsecond", string(first)+string(rest))
}

func TestManagedTransportClosePreventsRebuild(t *testing.T) {
	factoryStarted := make(chan struct{})
	releaseFactory := make(chan struct{})
	var closeCalls sync.Mutex
	closedCount := 0

	var calls int
	transport := &ManagedTransport{
		cheapRebuild: true,
		factory: func(_ *versionFallback, download bool) (innerTransport, error) {
			calls++
			if download {
				close(factoryStarted)
				<-releaseFactory
			}
			return &closeCountingTransport{
				onClose: func() {
					closeCalls.Lock()
					closedCount++
					closeCalls.Unlock()
				},
			}, nil
		},
	}

	reqDone := make(chan error, 1)
	go func() {
		ctx := interrupt.ContextWithIsResourceDownload(context.Background(), true)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid", nil)
		require.NoError(t, err)
		_, err = transport.RoundTrip(req)
		reqDone <- err
	}()

	<-factoryStarted
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- transport.close()
	}()

	time.Sleep(15 * time.Millisecond)
	close(releaseFactory)
	require.NoError(t, <-closeDone)
	<-reqDone

	// After close, neither pool may publish or rebuild new transports.
	require.Nil(t, transport.epoch.Load())
	require.Nil(t, transport.downloadEpoch.Load())
	req, err := http.NewRequestWithContext(interrupt.ContextWithIsResourceDownload(context.Background(), true), http.MethodGet, "http://example.invalid", nil)
	require.NoError(t, err)
	_, err = transport.RoundTrip(req)
	require.ErrorIs(t, err, net.ErrClosed)
	transport.Reset()
	require.Nil(t, transport.epoch.Load())
	require.Nil(t, transport.downloadEpoch.Load())

	closeCalls.Lock()
	require.GreaterOrEqual(t, closedCount, 1)
	closeCalls.Unlock()
}

type closeCountingTransport struct {
	onClose func()
}

func (c *closeCountingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, net.ErrClosed
}

func (c *closeCountingTransport) CloseIdleConnections() {}

func (c *closeCountingTransport) Close() error {
	c.onClose()
	return nil
}

func TestResourceDownloadPoolRotationAndIsolatedFallback(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	tlsConfig, err := boxTLS.NewSTDClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{Enabled: true, Insecure: true})
	require.NoError(t, err)

	var (
		access           sync.Mutex
		ordinaryFallback []*versionFallback
		downloadFallback []*versionFallback
	)
	dialer := new(downloadTestDialer)
	transport := &ManagedTransport{
		allowFallback:    true,
		rotationInterval: 20 * time.Millisecond,
		cheapRebuild:     true,
		factory: func(fallback *versionFallback, download bool) (innerTransport, error) {
			access.Lock()
			if download {
				downloadFallback = append(downloadFallback, fallback)
			} else {
				ordinaryFallback = append(ordinaryFallback, fallback)
			}
			access.Unlock()
			return newTransport(resourceDownloadDialer(dialer, download), tlsConfig, option.HTTPClientOptions{Version: 2}, fallback)
		},
	}
	defer transport.close()

	doReq := func(download bool) {
		ctx := context.Background()
		if download {
			ctx = interrupt.ContextWithIsResourceDownload(ctx, true)
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		require.NoError(t, reqErr)
		resp, respErr := transport.RoundTrip(req)
		require.NoError(t, respErr)
		_, _ = io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
	}

	doReq(false)
	doReq(true)
	time.Sleep(30 * time.Millisecond)
	doReq(false)
	doReq(true)

	access.Lock()
	require.Len(t, ordinaryFallback, 2)
	require.Len(t, downloadFallback, 2)
	require.NotNil(t, ordinaryFallback[0])
	require.NotNil(t, downloadFallback[0])
	require.Same(t, ordinaryFallback[0], ordinaryFallback[1], "rotation should preserve ordinary pool fallback state")
	require.Same(t, downloadFallback[0], downloadFallback[1], "rotation should preserve download pool fallback state")
	require.NotSame(t, ordinaryFallback[0], downloadFallback[0], "ordinary and download pools must have isolated fallback state")
	access.Unlock()

	transport.Reset()
	doReq(false)
	doReq(true)

	access.Lock()
	require.GreaterOrEqual(t, len(ordinaryFallback), 3)
	require.GreaterOrEqual(t, len(downloadFallback), 3)
	require.NotNil(t, ordinaryFallback[len(ordinaryFallback)-1])
	require.NotNil(t, downloadFallback[len(downloadFallback)-1])
	require.NotSame(t, ordinaryFallback[0], ordinaryFallback[len(ordinaryFallback)-1], "reset should allocate fresh ordinary fallback state")
	require.NotSame(t, downloadFallback[0], downloadFallback[len(downloadFallback)-1], "reset should allocate fresh download fallback state")
	access.Unlock()
}

func TestResourceDownloadDialerPreservesUpstreamGSO(t *testing.T) {
	enabledTrue, enabledFalse := true, false
	for _, enabled := range []*bool{nil, &enabledTrue, &enabledFalse} {
		raw, err := dialer.NewDefault(context.Background(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled},
		})
		require.NoError(t, err)
		wrapped := resourceDownloadDialer(raw, true)
		want := enabled != nil && !*enabled
		require.Equal(t, want, N.IsGSODisabled(wrapped))
	}
}
