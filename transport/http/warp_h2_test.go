package http

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	stdHTTP "net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func generateTestWARPCert(t *testing.T) (stdTLS.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{}, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	sum := sha256.Sum256(spki)
	return stdTLS.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, sum[:]
}

type observedH2Request struct {
	headers []hpack.HeaderField
	alpn    string
	sni     string
	hasCert bool
}

func startMockWARPH2Server(t *testing.T, serverCert stdTLS.Certificate, statusCode string, onStream func(framer *http2.Framer, streamID uint32)) (M.Socksaddr, <-chan observedH2Request) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	reqCh := make(chan observedH2Request, 4)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			rawConn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			wg.Go(func() {
				defer rawConn.Close()
				// Intentionally omit NextProtos so TLS completes with empty NegotiatedProtocol (like Cloudflare WARP H2).
				tlsConn := stdTLS.Server(rawConn, &stdTLS.Config{
					Certificates: []stdTLS.Certificate{serverCert},
					ClientAuth:   stdTLS.RequireAnyClientCert,
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				state := tlsConn.ConnectionState()

				preface := make([]byte, len(http2.ClientPreface))
				if _, err := io.ReadFull(tlsConn, preface); err != nil || string(preface) != http2.ClientPreface {
					return
				}
				framer := http2.NewFramer(tlsConn, tlsConn)
				if err := framer.WriteSettings(); err != nil {
					return
				}
				decoder := hpack.NewDecoder(4096, nil)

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
						fields, decErr := decoder.DecodeFull(f.HeaderBlockFragment())
						if decErr != nil {
							return
						}
						select {
						case reqCh <- observedH2Request{
							headers: fields,
							alpn:    state.NegotiatedProtocol,
							sni:     state.ServerName,
							hasCert: len(state.PeerCertificates) > 0,
						}:
						default:
						}
						var hdrBuf bytes.Buffer
						enc := hpack.NewEncoder(&hdrBuf)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: statusCode})
						endStream := statusCode != "200"
						if err := framer.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      f.StreamID,
							BlockFragment: hdrBuf.Bytes(),
							EndHeaders:    true,
							EndStream:     endStream,
						}); err != nil {
							return
						}
						if !endStream && onStream != nil {
							onStream(framer, f.StreamID)
						}
						return
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return M.SocksaddrFromNet(ln.Addr()), reqCh
}

func TestWARPHTTP2NormalConnectNoALPNAndHeaders(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	addr, reqCh := startMockWARPH2Server(t, serverCert, "200", func(framer *http2.Framer, streamID uint32) {
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.DataFrame:
				if len(f.Data()) > 0 {
					_ = framer.WriteData(streamID, false, f.Data())
				}
				if f.StreamEnded() {
					_ = framer.WriteData(streamID, true, nil)
					return
				}
			case *http2.RSTStreamFrame:
				return
			}
		}
	})

	client, err := NewClientWithTLS(
		t.Context(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port},
		option.OutboundTLSOptions{
			Enabled:                    true,
			ServerName:                 "consumer-masque.cloudflareclient.com",
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
		},
		nil,
		ClientOptions{
			ClientCertificate: func() (*stdTLS.Certificate, error) {
				return &clientCert, nil
			},
			Authority:              "cloudflareaccess.com",
			Version:                2,
			DisableVersionFallback: true,
			TunnelMode:             TunnelModeCloudflareWARP,
			Headers: stdHTTP.Header{
				":protocol":        []string{"should-be-stripped"},
				"Capsule-Protocol": []string{"?1"},
			},
		},
	)
	require.NoError(t, err)
	defer client.Close()

	warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	dialCtx, cancelDial := context.WithTimeout(t.Context(), 5*time.Second)
	stream, err := client.OpenTunnel(dialCtx, warpReq)
	cancelDial()
	require.NoError(t, err)

	req := <-reqCh
	require.Empty(t, req.alpn, "server returned empty ALPN; client must still force HTTP/2")
	require.Equal(t, "consumer-masque.cloudflareclient.com", req.sni)
	require.True(t, req.hasCert, "mTLS client certificate must be presented")

	headerMap := make(map[string][]string)
	for _, hf := range req.headers {
		headerMap[hf.Name] = append(headerMap[hf.Name], hf.Value)
	}
	require.Equal(t, []string{"CONNECT"}, headerMap[":method"])
	require.Equal(t, []string{"cloudflareaccess.com:443"}, headerMap[":authority"])
	require.Equal(t, []string{"cf-connect-ip"}, headerMap["cf-connect-proto"])
	require.Equal(t, []string{"false"}, headerMap["pq-enabled"])
	require.NotContains(t, headerMap, ":protocol")
	require.NotContains(t, headerMap, ":scheme")
	require.NotContains(t, headerMap, ":path")
	require.NotContains(t, headerMap, "capsule-protocol")
	require.NotContains(t, headerMap, "user-agent")

	// Stream must survive dial context cancellation and echo raw bytes cleanly.
	payload := []byte("warp-h2-echo-check")
	_, err = stream.Write(payload)
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(stream, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)

	// Half-close write, read EOF, and ensure Close is idempotent.
	require.NoError(t, stream.(N.WriteCloser).CloseWrite())
	_, err = stream.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, stream.Close())
	require.NoError(t, stream.Close())
}

func TestWARPHTTP2Non200AndAuthAlertDiagnosis(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	addr, _ := startMockWARPH2Server(t, serverCert, "403", nil)
	client, err := NewClientWithTLS(
		t.Context(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port},
		option.OutboundTLSOptions{
			Enabled:                    true,
			ServerName:                 "consumer-masque.cloudflareclient.com",
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
		},
		nil,
		ClientOptions{
			ClientCertificate: func() (*stdTLS.Certificate, error) {
				return &clientCert, nil
			},
			Authority:              "cloudflareaccess.com",
			Version:                2,
			DisableVersionFallback: true,
			TunnelMode:             TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)
	defer client.Close()

	warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	_, err = client.OpenTunnel(t.Context(), warpReq)
	require.ErrorContains(t, err, "403")
	require.NotContains(t, err.Error(), "WARP authentication rejected")

	// Verify narrow alert-49 matching: matches AlertError(49) and net.OpError remote error,
	// does not misclassify unrelated errors.
	alertErr := stdTLS.AlertError(49)
	wrappedAlert := wrapWARPAuthError(alertErr)
	require.ErrorContains(t, wrappedAlert, "WARP authentication rejected")
	require.ErrorIs(t, wrappedAlert, alertErr)

	opErr := &net.OpError{Op: "remote error", Err: errors.New("tls: access denied")}
	wrappedOp := wrapWARPAuthError(opErr)
	require.ErrorContains(t, wrappedOp, "WARP authentication rejected")
	require.ErrorIs(t, wrappedOp, opErr)

	otherErr := errors.New("unexpected status: 403 Forbidden")
	require.Equal(t, otherErr, wrapWARPAuthError(otherErr))
}

func TestWARPHTTP2RejectsHTTP11ALPNWithoutPreface(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	ln, err := stdTLS.Listen("tcp", "127.0.0.1:0", &stdTLS.Config{
		Certificates:           []stdTLS.Certificate{serverCert},
		ClientAuth:             stdTLS.RequireAnyClientCert,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	require.NoError(t, err)

	bytesReadCh := make(chan int, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		tlsConn := conn.(*stdTLS.Conn)
		if handshakeErr := tlsConn.Handshake(); handshakeErr != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		data, _ := io.ReadAll(conn)
		bytesReadCh <- len(data)
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	addr := M.SocksaddrFromNet(ln.Addr())
	client, err := NewClientWithTLS(
		t.Context(),
		log.NewNOPFactory().Logger(),
		N.SystemDialer,
		option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port},
		option.OutboundTLSOptions{
			Enabled:                    true,
			ServerName:                 "consumer-masque.cloudflareclient.com",
			ALPN:                       []string{"h2", "http/1.1"},
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
		},
		nil,
		ClientOptions{
			ClientCertificate: func() (*stdTLS.Certificate, error) {
				return &clientCert, nil
			},
			Authority:              "cloudflareaccess.com",
			Version:                2,
			DisableVersionFallback: true,
			TunnelMode:             TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)
	defer client.Close()

	warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = client.OpenTunnel(ctx, warpReq)
	require.ErrorContains(t, err, "http/1.1")

	select {
	case n := <-bytesReadCh:
		require.Zero(t, n, "client must close connection without writing HTTP/2 preface when server negotiates http/1.1")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to observe closed TLS connection")
	}
}

func TestParseAuthorityWithDefaultPort(t *testing.T) {
	require.Equal(t, "cloudflareaccess.com:443", parseAuthority("cloudflareaccess.com", 443).String())
	require.Equal(t, "cloudflareaccess.com:8443", parseAuthority("cloudflareaccess.com:8443", 443).String())
	require.Equal(t, "[2606:4700::1]:443", parseAuthority("2606:4700::1", 443).String())
	require.Equal(t, "[2606:4700::1]:443", parseAuthority("[2606:4700::1]", 443).String())
	require.Equal(t, "[2606:4700::1]:8443", parseAuthority("[2606:4700::1]:8443", 443).String())
}
