package http2client

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestWaitHeadersWrittenUnblocksOnGOAWAYWithWriteBackpressure(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()

	// Wrap clientRaw so we can pause writes after the first stream establishes the H2 session.
	gate := make(chan struct{})
	blockWrites := make(chan struct{}, 1)
	blocked := make(chan struct{}, 1)
	wrappedClient := &gateWriteConn{
		Conn:        clientRaw,
		blockWrites: blockWrites,
		blocked:     blocked,
		release:     gate,
	}

	client := NewClient(Config{}, func(context.Context) (net.Conn, bool, error) {
		return wrappedClient, true, nil
	})
	defer func() {
		close(gate)
		client.Close()
	}()

	serverReady := make(chan struct{})
	sendGoAway := make(chan struct{})
	go func() {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(serverRaw, preface); err != nil {
			return
		}
		framer := http2.NewFramer(serverRaw, serverRaw)
		if err := framer.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1}); err != nil {
			return
		}
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = framer.WriteSettingsAck()
				}
			case *http2.HeadersFrame:
				var hdrBuf bytes.Buffer
				enc := hpack.NewEncoder(&hdrBuf)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      f.StreamID,
					BlockFragment: hdrBuf.Bytes(),
					EndHeaders:    true,
				})
				close(serverReady)
				<-sendGoAway
				// Keep the connection open for stream 1 while rejecting all newer streams via GOAWAY.
				_ = framer.WriteGoAway(f.StreamID, http2.ErrCodeNo, nil)
				return
			}
		}
	}()

	// Open stream 1 so the connection is established and stays open after GOAWAY(LastStreamID=1).
	stream1, _, err := client.Open(t.Context(), Request{
		Method:    http.MethodConnect,
		Authority: "example.com:443",
		Scheme:    "https",
		Path:      "/.well-known/masque/udp/127.0.0.1/53/",
		Protocol:  "connect-udp",
	})
	require.NoError(t, err)
	defer stream1.Close()
	require.NoError(t, stream1.WaitResponse(t.Context()))
	<-serverReady

	// Arm write backpressure so stream 3's HEADERS cannot flush yet.
	blockWrites <- struct{}{}
	stream3, _, err := client.Open(t.Context(), Request{
		Method:               http.MethodConnect,
		Authority:            "example.com:443",
		Scheme:               "https",
		Path:                 "/.well-known/masque/udp/127.0.0.1/54/",
		Protocol:             "connect-udp",
		NotifyHeadersWritten: true,
	})
	require.NoError(t, err)
	defer stream3.Close()

	// Ensure writeLoop is blocked inside output.Flush for stream 3.
	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for write backpressure")
	}

	// Peer sends GOAWAY(LastStreamID=1) while the underlying connection remains alive for stream 1.
	close(sendGoAway)

	// WaitHeadersWritten with a background context (no deadline) must unblock immediately with GOAWAY.
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- stream3.WaitHeadersWritten(context.Background())
	}()
	select {
	case waitErr := <-waitDone:
		require.ErrorContains(t, waitErr, "GOAWAY")
	case <-time.After(2 * time.Second):
		t.Fatal("WaitHeadersWritten hung after GOAWAY on write-blocked connection")
	}
}

func TestSetResponseDeadlineResetIgnoresStaleTimer(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()
	client := NewClient(Config{}, func(context.Context) (net.Conn, bool, error) {
		return clientRaw, true, nil
	})
	defer client.Close()

	go func() {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(serverRaw, preface); err != nil {
			return
		}
		framer := http2.NewFramer(serverRaw, serverRaw)
		_ = framer.WriteSettings()
		for {
			if _, err := framer.ReadFrame(); err != nil {
				return
			}
		}
	}()

	stream, _, err := client.Open(t.Context(), Request{
		Method:    http.MethodConnect,
		Authority: "example.com:443",
	})
	require.NoError(t, err)
	defer stream.Close()

	// Arm a short deadline, record its generation, then clear it and invoke the stale callback directly.
	stream.SetResponseDeadline(time.Now().Add(time.Hour))
	stream.conn.access.Lock()
	staleGen := stream.responseTimerGen
	stream.conn.access.Unlock()

	stream.SetResponseDeadline(time.Time{})
	stream.responseTimeout(staleGen)

	_, done := stream.ResponseErr()
	require.False(t, done, "stale responseTimeout generation must not reset the stream")
}

type gateWriteConn struct {
	net.Conn
	blockWrites chan struct{}
	blocked     chan struct{}
	release     <-chan struct{}
}

func (c *gateWriteConn) Write(p []byte) (int, error) {
	select {
	case <-c.blockWrites:
		select {
		case c.blocked <- struct{}{}:
		default:
		}
		<-c.release
	default:
	}
	return c.Conn.Write(p)
}
