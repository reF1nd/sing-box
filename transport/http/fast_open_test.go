package http

import (
	std_bufio "bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	stdHTTP "net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http2client"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func serveHTTP1UpgradeCapsuleEcho(conn net.Conn, mode string, requestArrived chan<- struct{}, done <-chan struct{}) {
	defer conn.Close()
	reader := std_bufio.NewReader(conn)
	_, err := stdHTTP.ReadRequest(reader)
	if err != nil {
		return
	}
	if requestArrived != nil {
		select {
		case requestArrived <- struct{}{}:
		default:
		}
	}
	switch mode {
	case "silent":
		<-done
		return
	case "reject":
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		return
	case "echo":
		_, err = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n")
		if err != nil {
			return
		}
		_, _ = io.Copy(conn, reader)
	}
}

func TestHTTP1FastOpenHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	serverDone := make(chan struct{})
	t.Cleanup(func() { close(serverDone) })
	requestArrived := make(chan struct{}, 2)
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveHTTP1UpgradeCapsuleEcho(conn, "silent", requestArrived, serverDone)
		}
	}()

	client, err := NewClient(ClientOptions{
		Server:      M.SocksaddrFromNet(listener.Addr()),
		Version:     1,
		UDPFastOpen: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.handshakeTimeout = 100 * time.Millisecond

	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	for _, delayedRead := range []bool{false, true} {
		name := "immediate_read"
		if delayedRead {
			name = "delayed_read"
		}
		t.Run(name, func(t *testing.T) {
			packetConn, dialErr := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
			require.NoError(t, dialErr)
			defer packetConn.Close()

			_, writeErr := packetConn.WriteTo([]byte("early"), destination)
			require.NoError(t, writeErr)

			select {
			case <-requestArrived:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for HTTP/1 upgrade request")
			}

			if delayedRead {
				time.Sleep(180 * time.Millisecond)
			}

			_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
			require.ErrorIs(t, readErr, context.DeadlineExceeded)
			require.NoError(t, packetConn.Close())
		})
	}
}

func TestHTTP1FastOpenDelayedReadAndSurvivesPastHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	serverDone := make(chan struct{})
	t.Cleanup(func() { close(serverDone) })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go serveHTTP1UpgradeCapsuleEcho(conn, "echo", nil, serverDone)
		}
	}()

	client, err := NewClient(ClientOptions{
		Server:      M.SocksaddrFromNet(listener.Addr()),
		Version:     1,
		UDPFastOpen: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.handshakeTimeout = 80 * time.Millisecond

	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	defer packetConn.Close()

	_, err = packetConn.WriteTo([]byte("early"), destination)
	require.NoError(t, err)

	// Delay the first Read well past handshakeTimeout; background response
	// validation must already have disarmed the handshake timer.
	time.Sleep(180 * time.Millisecond)

	buf := make([]byte, 64)
	packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := packetConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "early", string(buf[:n]))

	// Subsequent traffic after handshakeTimeout must still succeed.
	_, err = packetConn.WriteTo([]byte("after-timeout"), destination)
	require.NoError(t, err)
	packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = packetConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "after-timeout", string(buf[:n]))
}

func TestHTTP1FastOpenSetDeadlineDoesNotAbortBackgroundHandshake(t *testing.T) {
	for _, readBeforeExtend := range []bool{false, true} {
		name := "expire_before_first_read"
		if readBeforeExtend {
			name = "read_timeout_then_extend"
		}
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })

			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				defer conn.Close()
				reader := std_bufio.NewReader(conn)
				if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
					return
				}
				// Delay 101 past the caller's short SetDeadline, but well inside handshakeTimeout.
				time.Sleep(120 * time.Millisecond)
				if _, writeErr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"); writeErr != nil {
					return
				}
				_, _ = io.Copy(conn, reader)
			}()

			client, err := NewClient(ClientOptions{
				Server:      M.SocksaddrFromNet(listener.Addr()),
				Version:     1,
				UDPFastOpen: true,
			})
			require.NoError(t, err)
			t.Cleanup(func() { client.Close() })
			client.handshakeTimeout = 2 * time.Second

			destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
			packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination).Unwrap())
			require.NoError(t, err)
			defer packetConn.Close()

			// Before setting any read deadline, deadlinePacketConn is replaceable.
			readerWithUpstream, hasReaderWithUpstream := packetConn.(N.ReaderWithUpstream)
			require.True(t, hasReaderWithUpstream)
			require.True(t, readerWithUpstream.ReaderReplaceable())

			_, err = packetConn.WriteTo([]byte("early"), destination)
			require.NoError(t, err)

			// Set a short combined SetDeadline that expires before 101 arrives.
			require.NoError(t, packetConn.SetDeadline(time.Now().Add(30*time.Millisecond)))
			require.False(t, readerWithUpstream.ReaderReplaceable())
			if readBeforeExtend {
				_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
				require.ErrorIs(t, readErr, os.ErrDeadlineExceeded)
			} else {
				time.Sleep(60 * time.Millisecond)
			}

			// Extend deadline; background handshake must still complete and deliver traffic.
			require.NoError(t, packetConn.SetDeadline(time.Now().Add(2*time.Second)))
			buf := make([]byte, 64)
			n, _, err := packetConn.ReadFrom(buf)
			require.NoError(t, err)
			require.Equal(t, "early", string(buf[:n]))

			_, err = packetConn.WriteTo([]byte("after-extend"), destination)
			require.NoError(t, err)
			n, _, err = packetConn.ReadFrom(buf)
			require.NoError(t, err)
			require.Equal(t, "after-extend", string(buf[:n]))

			// Clearing the deadline with no active read or pending result restores replaceability.
			require.NoError(t, packetConn.SetDeadline(time.Time{}))
			require.True(t, readerWithUpstream.ReaderReplaceable())
		})
	}
}

func TestHTTP1FastOpenMidReadSetDeadline(t *testing.T) {
	t.Run("before_101", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		requestArrived := make(chan struct{}, 1)
		send101 := make(chan struct{})
		serverDone := make(chan struct{})
		t.Cleanup(func() {
			close(serverDone)
		})
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
				return
			}
			select {
			case requestArrived <- struct{}{}:
			default:
			}
			select {
			case <-send101:
			case <-serverDone:
				return
			}
			if _, writeErr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"); writeErr != nil {
				return
			}
			_, _ = io.Copy(conn, reader)
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 5 * time.Second

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination).Unwrap())
		require.NoError(t, err)
		defer packetConn.Close()

		readerWithUpstream, hasReaderWithUpstream := packetConn.(N.ReaderWithUpstream)
		require.True(t, hasReaderWithUpstream)
		require.True(t, readerWithUpstream.ReaderReplaceable())

		_, err = packetConn.WriteTo([]byte("early-mid-read"), destination)
		require.NoError(t, err)
		select {
		case <-requestArrived:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for HTTP/1 upgrade request")
		}

		// Block ReadFrom with zero initial deadline, then expire deadline mid-read.
		readErrCh := make(chan error, 1)
		go func() {
			_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
			readErrCh <- readErr
		}()
		require.Eventually(t, func() bool {
			return !readerWithUpstream.ReaderReplaceable()
		}, 2*time.Second, 2*time.Millisecond)

		require.NoError(t, packetConn.SetReadDeadline(time.Now()))
		select {
		case readErr := <-readErrCh:
			require.ErrorIs(t, readErr, os.ErrDeadlineExceeded)
		case <-time.After(2 * time.Second):
			t.Fatal("pre-101 ReadFrom did not wake on mid-read SetReadDeadline")
		}

		// Extend deadline and allow 101; buffered early packet must still arrive.
		require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		close(send101)
		buf := make([]byte, 64)
		n, _, err := packetConn.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "early-mid-read", string(buf[:n]))

		require.NoError(t, packetConn.SetReadDeadline(time.Time{}))
		require.True(t, readerWithUpstream.ReaderReplaceable())
	})

	t.Run("after_101_silent_target", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		holdSecond := make(chan struct{})
		releaseSecond := make(chan struct{})
		serverDone := make(chan struct{})
		t.Cleanup(func() {
			close(serverDone)
		})
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
				return
			}
			if _, writeErr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"); writeErr != nil {
				return
			}
			// Echo the first priming capsule immediately so client confirms 101 completed.
			buf := make([]byte, 4096)
			n, readErr := reader.Read(buf)
			if readErr != nil {
				return
			}
			if _, writeErr := conn.Write(buf[:n]); writeErr != nil {
				return
			}
			close(holdSecond)
			// Hold subsequent echoes until test releases them.
			select {
			case <-releaseSecond:
			case <-serverDone:
				return
			}
			_, _ = io.Copy(conn, reader)
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 5 * time.Second

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination).Unwrap())
		require.NoError(t, err)
		defer packetConn.Close()

		readerWithUpstream, hasReaderWithUpstream := packetConn.(N.ReaderWithUpstream)
		require.True(t, hasReaderWithUpstream)

		// Complete 101 deterministically with one echoed packet.
		_, err = packetConn.WriteTo([]byte("prime"), destination)
		require.NoError(t, err)
		buf := make([]byte, 64)
		require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, _, err := packetConn.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "prime", string(buf[:n]))
		<-holdSecond

		// Clear deadline so the next post-101 read enters with zero deadline.
		require.NoError(t, packetConn.SetReadDeadline(time.Time{}))
		require.True(t, readerWithUpstream.ReaderReplaceable())

		readErrCh := make(chan error, 1)
		go func() {
			_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
			readErrCh <- readErr
		}()
		require.Eventually(t, func() bool {
			return !readerWithUpstream.ReaderReplaceable()
		}, 2*time.Second, 2*time.Millisecond)

		require.NoError(t, packetConn.SetReadDeadline(time.Now()))
		select {
		case readErr := <-readErrCh:
			require.ErrorIs(t, readErr, os.ErrDeadlineExceeded)
		case <-time.After(2 * time.Second):
			t.Fatal("post-101 ReadFrom did not wake on mid-read SetReadDeadline")
		}

		// Extend deadline and release echo; subsequent traffic still flows cleanly.
		require.NoError(t, packetConn.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, err = packetConn.WriteTo([]byte("after-101-deadline"), destination)
		require.NoError(t, err)
		close(releaseSecond)
		n, _, err = packetConn.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "after-101-deadline", string(buf[:n]))

		require.NoError(t, packetConn.SetReadDeadline(time.Time{}))
		require.True(t, readerWithUpstream.ReaderReplaceable())
	})
}

func TestHTTP1FastOpenRejectionAndConcurrentClose(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		serverDone := make(chan struct{})
		t.Cleanup(func() { close(serverDone) })
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				go serveHTTP1UpgradeCapsuleEcho(conn, "reject", nil, serverDone)
			}
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 2 * time.Second

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
		require.NoError(t, err)
		defer packetConn.Close()

		_, _ = packetConn.WriteTo([]byte("early"), destination)
		_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
		require.Error(t, readErr)
		require.False(t, E.IsTimeout(readErr))
		require.ErrorContains(t, readErr, "authentication required")
	})

	t.Run("concurrent_close", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		serverDone := make(chan struct{})
		t.Cleanup(func() { close(serverDone) })
		go func() {
			for {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					return
				}
				go serveHTTP1UpgradeCapsuleEcho(conn, "silent", nil, serverDone)
			}
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 5 * time.Second

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
		require.NoError(t, err)

		var waitGroup sync.WaitGroup
		waitGroup.Add(2)
		go func() {
			defer waitGroup.Done()
			for range 16 {
				if _, writeErr := packetConn.WriteTo([]byte("burst"), destination); writeErr != nil {
					return
				}
			}
		}()
		go func() {
			defer waitGroup.Done()
			_, _, _ = packetConn.ReadFrom(make([]byte, 64))
		}()

		time.Sleep(20 * time.Millisecond)
		require.NoError(t, packetConn.Close())
		require.NoError(t, packetConn.Close())
		waitGroup.Wait()
	})
}

func newTestTLSConfig(t *testing.T, nextProtos []string) *tls.Config {
	t.Helper()
	certificateServer := httptest.NewTLSServer(nil)
	tlsConfig := certificateServer.TLS.Clone()
	certificateServer.Close()
	tlsConfig.NextProtos = nextProtos
	return tlsConfig
}

func newTestHTTP2FastOpenClient(t *testing.T, address M.Socksaddr, handshakeTimeout time.Duration) *Client {
	t.Helper()
	client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), N.SystemDialer,
		option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
		option.OutboundTLSOptions{Enabled: true, Insecure: true}, nil,
		ClientOptions{
			Version:                2,
			DisableVersionFallback: true,
			UDPFastOpen:            true,
		})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.handshakeTimeout = handshakeTimeout
	return client
}

func http2SessionStreamCount(client *Client) int {
	if client.http2 == nil {
		return 0
	}
	return client.http2.ActiveStreams()
}

func TestHTTP2FastOpenSilentPeerBeforeSettingsTimesOut(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	serverDone := make(chan struct{})
	t.Cleanup(func() { close(serverDone) })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				// Read client preface but never send HTTP/2 SETTINGS.
				_, _ = io.ReadFull(conn, make([]byte, len(http2.ClientPreface)))
				<-serverDone
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 5*time.Second)
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	_, err = client.ListenPacket(ctx, M.SocksaddrFromNet(destination))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(started), 2*time.Second)
	require.Equal(t, 0, http2SessionStreamCount(client))
}

func TestHTTP2FastOpenSilentPeerTimesOutAndIsolatesOtherStreams(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	silentArrived := make(chan struct{}, 2)
	h2Server := &http2.Server{}
	handler := stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
		if strings.HasSuffix(request.URL.Path, "/53/") {
			select {
			case silentArrived <- struct{}{}:
			default:
			}
			<-request.Context().Done()
			return
		}
		writer.Header().Set("Capsule-Protocol", "?1")
		writer.WriteHeader(stdHTTP.StatusOK)
		flusher := writer.(stdHTTP.Flusher)
		flusher.Flush()
		buffer := make([]byte, 4096)
		for {
			n, readErr := request.Body.Read(buffer)
			if n > 0 {
				if _, writeErr := writer.Write(buffer[:n]); writeErr != nil {
					return
				}
				flusher.Flush()
			}
			if readErr != nil {
				return
			}
		}
	})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: handler,
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 120*time.Millisecond)
	healthyDest := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 54}
	silentDest := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}

	healthyConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(healthyDest))
	require.NoError(t, err)
	defer healthyConn.Close()
	_, err = healthyConn.WriteTo([]byte("early-ok"), healthyDest)
	require.NoError(t, err)

	silentConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(silentDest))
	require.NoError(t, err)
	_, err = silentConn.WriteTo([]byte("early-silent"), silentDest)
	require.NoError(t, err)

	select {
	case <-silentArrived:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for silent HTTP/2 CONNECT request")
	}

	// Wait past handshakeTimeout before first Read on both streams:
	// the silent stream must time out, while the healthy stream must stay open.
	time.Sleep(220 * time.Millisecond)

	_, _, silentErr := silentConn.ReadFrom(make([]byte, 64))
	require.ErrorIs(t, silentErr, context.DeadlineExceeded)
	require.NoError(t, silentConn.Close())
	require.NoError(t, silentConn.Close())

	// Only the healthy stream must remain accounted on the shared HTTP/2 session.
	require.Equal(t, 1, http2SessionStreamCount(client))

	buf := make([]byte, 64)
	healthyConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := healthyConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "early-ok", string(buf[:n]))

	_, err = healthyConn.WriteTo([]byte("still-alive"), healthyDest)
	require.NoError(t, err)
	healthyConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = healthyConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "still-alive", string(buf[:n]))

	require.NoError(t, healthyConn.Close())
	require.Equal(t, 0, http2SessionStreamCount(client))
}

func TestHTTP2FastOpenConcurrentCloseReleasesOnce(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
						<-request.Context().Done()
					}),
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 5*time.Second)
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)

	var waitGroup sync.WaitGroup
	waitGroup.Add(2)
	go func() {
		defer waitGroup.Done()
		for range 16 {
			if _, writeErr := packetConn.WriteTo([]byte("burst"), destination); writeErr != nil {
				return
			}
		}
	}()
	go func() {
		defer waitGroup.Done()
		_, _, _ = packetConn.ReadFrom(make([]byte, 64))
	}()

	time.Sleep(20 * time.Millisecond)
	require.NoError(t, packetConn.Close())
	require.NoError(t, packetConn.Close())
	waitGroup.Wait()
	require.Equal(t, 0, http2SessionStreamCount(client))
}

func TestHTTP1FastOpenInheritsCallerDeadlineAndSurvivesCancel(t *testing.T) {
	t.Run("inherits_longer_deadline_after_cancel", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
				return
			}
			time.Sleep(110 * time.Millisecond)
			if _, writeErr := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"); writeErr != nil {
				return
			}
			_, _ = io.Copy(conn, reader)
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 40 * time.Millisecond

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		packetConn, err := client.ListenPacket(ctx, M.SocksaddrFromNet(destination))
		cancel()
		require.NoError(t, err)
		defer packetConn.Close()

		_, err = packetConn.WriteTo([]byte("early-deadline"), destination)
		require.NoError(t, err)

		buf := make([]byte, 64)
		packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := packetConn.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "early-deadline", string(buf[:n]))
	})

	t.Run("inherits_shorter_deadline_on_silent_peer", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		serverDone := make(chan struct{})
		t.Cleanup(func() { close(serverDone) })
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			serveHTTP1UpgradeCapsuleEcho(conn, "silent", nil, serverDone)
		}()

		client, err := NewClient(ClientOptions{
			Server:      M.SocksaddrFromNet(listener.Addr()),
			Version:     1,
			UDPFastOpen: true,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 5 * time.Second

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		packetConn, err := client.ListenPacket(ctx, M.SocksaddrFromNet(destination))
		cancel()
		require.NoError(t, err)
		defer packetConn.Close()

		_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
		require.ErrorIs(t, readErr, context.DeadlineExceeded)
		require.Less(t, time.Since(started), time.Second)
	})
}

func TestHTTP2FastOpenInheritsCallerDeadlineAndSurvivesCancel(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	handler := stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
		if strings.HasSuffix(request.URL.Path, "/53/") {
			<-request.Context().Done()
			return
		}
		time.Sleep(110 * time.Millisecond)
		writer.Header().Set("Capsule-Protocol", "?1")
		writer.WriteHeader(stdHTTP.StatusOK)
		flusher := writer.(stdHTTP.Flusher)
		flusher.Flush()
		buffer := make([]byte, 4096)
		for {
			n, readErr := request.Body.Read(buffer)
			if n > 0 {
				if _, writeErr := writer.Write(buffer[:n]); writeErr != nil {
					return
				}
				flusher.Flush()
			}
			if readErr != nil {
				return
			}
		}
	})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: handler,
				})
			}()
		}
	}()

	t.Run("inherits_longer_deadline_after_cancel", func(t *testing.T) {
		client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 40*time.Millisecond)
		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 54}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		packetConn, dialErr := client.ListenPacket(ctx, M.SocksaddrFromNet(destination))
		cancel()
		require.NoError(t, dialErr)
		defer packetConn.Close()

		_, err = packetConn.WriteTo([]byte("h2-early-deadline"), destination)
		require.NoError(t, err)

		buf := make([]byte, 64)
		packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := packetConn.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "h2-early-deadline", string(buf[:n]))
	})

	t.Run("inherits_shorter_deadline_on_silent_peer", func(t *testing.T) {
		client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 5*time.Second)
		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		packetConn, dialErr := client.ListenPacket(ctx, M.SocksaddrFromNet(destination))
		cancel()
		require.NoError(t, dialErr)
		defer packetConn.Close()

		_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
		require.ErrorIs(t, readErr, context.DeadlineExceeded)
		require.Less(t, time.Since(started), time.Second)
		require.NoError(t, packetConn.Close())
		require.Equal(t, 0, http2SessionStreamCount(client))
	})
}

func TestNonFastOpenHandshakeFollowsCallerContext(t *testing.T) {
	t.Run("http1_connect", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
				return
			}
			time.Sleep(110 * time.Millisecond)
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		}()

		client, err := NewClient(ClientOptions{
			Server:  M.SocksaddrFromNet(listener.Addr()),
			Version: 1,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 40 * time.Millisecond

		conn, err := client.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	})

	t.Run("http1_open_tunnel", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			if _, reqErr := stdHTTP.ReadRequest(reader); reqErr != nil {
				return
			}
			time.Sleep(110 * time.Millisecond)
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n")
		}()

		client, err := NewClient(ClientOptions{
			Server:  M.SocksaddrFromNet(listener.Addr()),
			Version: 1,
		})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 40 * time.Millisecond

		destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
		packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
		require.NoError(t, err)
		require.NoError(t, packetConn.Close())
	})

	t.Run("http2_connect", func(t *testing.T) {
		tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
		listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })

		h2Server := &http2.Server{}
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			tlsConn := conn.(*tls.Conn)
			if tlsConn.HandshakeContext(t.Context()) != nil {
				return
			}
			h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
				Context: t.Context(),
				Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
					time.Sleep(110 * time.Millisecond)
					writer.WriteHeader(stdHTTP.StatusOK)
					writer.(stdHTTP.Flusher).Flush()
				}),
			})
		}()

		address := M.SocksaddrFromNet(listener.Addr())
		client, err := NewClientWithTLS(t.Context(), log.NewNOPFactory().Logger(), N.SystemDialer,
			option.ServerOptions{Server: address.AddrString(), ServerPort: address.Port},
			option.OutboundTLSOptions{Enabled: true, Insecure: true}, nil,
			ClientOptions{Version: 2, DisableVersionFallback: true})
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		client.handshakeTimeout = 40 * time.Millisecond

		conn, err := client.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:80"))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	})
}

type delayedTestDialer struct {
	delay time.Duration
}

func (d *delayedTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	select {
	case <-time.After(d.delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (d *delayedTestDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func TestHTTP1FastOpenSlowDialDoesNotConsumeHandshakeBudget(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	serverDone := make(chan struct{})
	t.Cleanup(func() { close(serverDone) })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		serveHTTP1UpgradeCapsuleEcho(conn, "echo", nil, serverDone)
	}()

	client, err := NewClient(ClientOptions{
		Dialer:      &delayedTestDialer{delay: 150 * time.Millisecond},
		Server:      M.SocksaddrFromNet(listener.Addr()),
		Version:     1,
		UDPFastOpen: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	client.handshakeTimeout = 80 * time.Millisecond

	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	defer packetConn.Close()

	_, err = packetConn.WriteTo([]byte("after-slow-dial"), destination)
	require.NoError(t, err)

	buf := make([]byte, 64)
	packetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := packetConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "after-slow-dial", string(buf[:n]))
}

func TestHTTP2FastOpenCanceledRequestDoesNotLeakReservation(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	var acceptAccess sync.Mutex
	acceptCount := 0
	h2Server := &http2.Server{MaxConcurrentStreams: 1}
	handler := stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
		writer.Header().Set("Capsule-Protocol", "?1")
		writer.WriteHeader(stdHTTP.StatusOK)
		flusher := writer.(stdHTTP.Flusher)
		flusher.Flush()
		buffer := make([]byte, 4096)
		for {
			n, readErr := request.Body.Read(buffer)
			if n > 0 {
				if _, writeErr := writer.Write(buffer[:n]); writeErr != nil {
					return
				}
				flusher.Flush()
			}
			if readErr != nil {
				return
			}
		}
	})
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			acceptAccess.Lock()
			acceptCount++
			acceptAccess.Unlock()
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: handler,
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 2*time.Second)
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}

	firstConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	_, err = firstConn.WriteTo([]byte("first"), destination)
	require.NoError(t, err)
	buf := make([]byte, 64)
	firstConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := firstConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "first", string(buf[:n]))
	require.NoError(t, firstConn.Close())

	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = client.ListenPacket(canceledCtx, M.SocksaddrFromNet(destination))
	require.ErrorIs(t, err, context.Canceled)

	secondConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	defer secondConn.Close()
	_, err = secondConn.WriteTo([]byte("reused"), destination)
	require.NoError(t, err)
	secondConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = secondConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "reused", string(buf[:n]))

	acceptAccess.Lock()
	totalAccepts := acceptCount
	acceptAccess.Unlock()
	require.Equal(t, 1, totalAccepts, "canceled fast-open request must not leak H2 stream reservation")
}

func TestHTTP2FastOpenRejectionReleasesStreamImmediately(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
						writer.WriteHeader(stdHTTP.StatusProxyAuthRequired)
					}),
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 2*time.Second)
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	defer packetConn.Close()

	_, _ = packetConn.WriteTo([]byte("early"), destination)
	_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
	require.Error(t, readErr)
	require.False(t, E.IsTimeout(readErr))
	require.ErrorContains(t, readErr, "authentication required")
	// Even before caller invokes packetConn.Close(), the failed fast-open stream must release its slot.
	require.Equal(t, 0, http2SessionStreamCount(client))

	// Subsequent writes must surface the same mapped authentication error instead of raw StatusError(407).
	_, writeErr := packetConn.WriteTo([]byte("after-reject"), destination)
	require.Error(t, writeErr)
	require.ErrorContains(t, writeErr, "authentication required")
}

func TestHTTP2FastOpenWriteReturnsMappedHandshakeTimeoutAndHonorsWriteDeadline(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
						<-request.Context().Done()
					}),
				})
			}()
		}
	}()

	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}

	t.Run("handshake_timeout_mapped_on_write", func(t *testing.T) {
		client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 80*time.Millisecond)
		packetConn, dialErr := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
		require.NoError(t, dialErr)
		defer packetConn.Close()

		time.Sleep(160 * time.Millisecond)
		_, writeErr := packetConn.WriteTo([]byte("after-timeout"), destination)
		require.ErrorIs(t, writeErr, context.DeadlineExceeded)
	})

	t.Run("caller_write_deadline_stays_os_deadline_exceeded", func(t *testing.T) {
		client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 5*time.Second)
		packetConn, dialErr := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
		require.NoError(t, dialErr)
		defer packetConn.Close()

		require.NoError(t, packetConn.SetWriteDeadline(time.Now().Add(-time.Second)))
		_, writeErr := packetConn.WriteTo([]byte("expired-write"), destination)
		require.ErrorIs(t, writeErr, os.ErrDeadlineExceeded)
		require.NotErrorIs(t, writeErr, context.DeadlineExceeded)
	})
}

func TestHTTP2EarlyConnDirectSetReadDeadlineDoesNotAbortHandshake(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
						time.Sleep(120 * time.Millisecond)
						writer.Header().Set("Capsule-Protocol", "?1")
						writer.WriteHeader(stdHTTP.StatusOK)
						flusher := writer.(stdHTTP.Flusher)
						flusher.Flush()
						buf := make([]byte, 64)
						n, readErr := request.Body.Read(buf)
						if n > 0 {
							_, _ = writer.Write(buf[:n])
							flusher.Flush()
						}
						if readErr != nil {
							return
						}
					}),
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 2*time.Second)
	header, err := http2client.NewHeader(stdHTTP.Header{"Capsule-Protocol": []string{"?1"}})
	require.NoError(t, err)
	conn, fallback, err := client.openHTTP2FastOpen(t.Context(), http2client.Request{
		Method:    stdHTTP.MethodConnect,
		Authority: client.authority(),
		Scheme:    "https",
		Path:      "/.well-known/masque/udp/127.0.0.1/53/",
		Protocol:  connectUDPProtocol,
		Header:    header,
	}, time.Time{}, 2*time.Second)
	require.NoError(t, err)
	require.Nil(t, fallback)
	defer conn.Close()
	_, isEarly := conn.(*http2EarlyConn)
	require.True(t, isEarly)

	_, err = conn.Write([]byte("direct-early"))
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
	_, readErr := conn.Read(make([]byte, 64))
	require.ErrorIs(t, readErr, os.ErrDeadlineExceeded)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	reply := make([]byte, len("direct-early"))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "direct-early", string(reply))
}

func TestHTTP2FastOpenSetDeadlineDoesNotAbortBackgroundHandshake(t *testing.T) {
	tlsConfig := newTestTLSConfig(t, []string{http2.NextProtoTLS})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })

	h2Server := &http2.Server{}
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				tlsConn := conn.(*tls.Conn)
				if tlsConn.HandshakeContext(t.Context()) != nil {
					return
				}
				h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{
					Context: t.Context(),
					Handler: stdHTTP.HandlerFunc(func(writer stdHTTP.ResponseWriter, request *stdHTTP.Request) {
						time.Sleep(120 * time.Millisecond)
						writer.Header().Set("Capsule-Protocol", "?1")
						writer.WriteHeader(stdHTTP.StatusOK)
						flusher := writer.(stdHTTP.Flusher)
						flusher.Flush()
						buffer := make([]byte, 4096)
						for {
							n, readErr := request.Body.Read(buffer)
							if n > 0 {
								if _, writeErr := writer.Write(buffer[:n]); writeErr != nil {
									return
								}
								flusher.Flush()
							}
							if readErr != nil {
								return
							}
						}
					}),
				})
			}()
		}
	}()

	client := newTestHTTP2FastOpenClient(t, M.SocksaddrFromNet(listener.Addr()), 2*time.Second)
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 53}
	packetConn, err := client.ListenPacket(t.Context(), M.SocksaddrFromNet(destination))
	require.NoError(t, err)
	defer packetConn.Close()

	_, err = packetConn.WriteTo([]byte("early-h2"), destination)
	require.NoError(t, err)

	require.NoError(t, packetConn.SetDeadline(time.Now().Add(30*time.Millisecond)))
	_, _, readErr := packetConn.ReadFrom(make([]byte, 64))
	require.ErrorIs(t, readErr, os.ErrDeadlineExceeded)

	require.NoError(t, packetConn.SetDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, _, err := packetConn.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "early-h2", string(buf[:n]))
}
