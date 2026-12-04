//go:build with_quic

package http

import (
	std_bufio "bufio"
	"context"
	stdTLS "crypto/tls"
	"errors"
	"io"
	"net"
	stdHTTP "net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2/hpack"
)

// RFC 9204 Appendix A static table entries used by HTTP/3 CONNECT-IP requests.
var qpackStaticTable = map[int][2]string{
	0:  {":authority", ""},
	1:  {":path", "/"},
	15: {":method", "CONNECT"},
	23: {":scheme", "https"},
	95: {"user-agent", ""},
}

func decodeQPACKPrefixedInt(b []byte, prefixBits uint) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	mask := byte((1 << prefixBits) - 1)
	val := int(b[0] & mask)
	if val < int(mask) {
		return val, 1, nil
	}
	pos := 1
	shift := uint(0)
	for {
		if pos >= len(b) {
			return 0, 0, io.ErrUnexpectedEOF
		}
		octet := b[pos]
		pos++
		val += int(octet&0x7f) << shift
		if octet&0x80 == 0 {
			return val, pos, nil
		}
		shift += 7
	}
}

func decodeQPACKString(b []byte, prefixBits uint) (string, int, error) {
	if len(b) == 0 {
		return "", 0, io.ErrUnexpectedEOF
	}
	huffman := (b[0] & (1 << prefixBits)) != 0
	n, consumed, err := decodeQPACKPrefixedInt(b, prefixBits)
	if err != nil {
		return "", 0, err
	}
	if len(b) < consumed+n {
		return "", 0, io.ErrUnexpectedEOF
	}
	raw := b[consumed : consumed+n]
	if huffman {
		s, err := hpack.HuffmanDecodeToString(raw)
		return s, consumed + n, err
	}
	return string(raw), consumed + n, nil
}

func decodeQPACKStaticHeaders(block []byte) (map[string][]string, error) {
	// Field section prefix: Required Insert Count (8-bit int) + Delta Base (7-bit int).
	_, n1, err := decodeQPACKPrefixedInt(block, 8)
	if err != nil {
		return nil, err
	}
	block = block[n1:]
	_, n2, err := decodeQPACKPrefixedInt(block, 7)
	if err != nil {
		return nil, err
	}
	block = block[n2:]

	headers := make(map[string][]string)
	for len(block) > 0 {
		first := block[0]
		switch {
		case first&0x80 != 0:
			// Indexed Field Line (1 T Index(6+))
			idx, n, err := decodeQPACKPrefixedInt(block, 6)
			if err != nil {
				return nil, err
			}
			block = block[n:]
			entry, ok := qpackStaticTable[idx]
			if !ok {
				return nil, errors.New("unexpected static index in QPACK block")
			}
			headers[entry[0]] = append(headers[entry[0]], entry[1])
		case first&0xc0 == 0x40:
			// Literal Field Line With Name Reference (0 1 N T NameIdx(4+))
			idx, n, err := decodeQPACKPrefixedInt(block, 4)
			if err != nil {
				return nil, err
			}
			block = block[n:]
			val, vn, err := decodeQPACKString(block, 7)
			if err != nil {
				return nil, err
			}
			block = block[vn:]
			entry, ok := qpackStaticTable[idx]
			if !ok {
				return nil, errors.New("unexpected static name index in QPACK block")
			}
			headers[entry[0]] = append(headers[entry[0]], val)
		case first&0xe0 == 0x20:
			// Literal Field Line With Literal Name (0 0 1 N H NameLen(3+))
			name, nn, err := decodeQPACKString(block, 3)
			if err != nil {
				return nil, err
			}
			block = block[nn:]
			val, vn, err := decodeQPACKString(block, 7)
			if err != nil {
				return nil, err
			}
			block = block[vn:]
			headers[name] = append(headers[name], val)
		default:
			return nil, errors.New("unsupported QPACK field line")
		}
	}
	return headers, nil
}

func appendQUICVarint(dst []byte, value uint64) []byte {
	var tmp [8]byte
	n := PutVarint(tmp[:], value)
	return append(dst, tmp[:n]...)
}

func encodeH3SettingsFrame(settings map[uint64]uint64) []byte {
	var payload []byte
	for k, v := range settings {
		payload = appendQUICVarint(payload, k)
		payload = appendQUICVarint(payload, v)
	}
	var frame []byte
	frame = appendQUICVarint(frame, 0x04) // SETTINGS frame type
	frame = appendQUICVarint(frame, uint64(len(payload)))
	return append(frame, payload...)
}

func encodeH3StatusResponse(statusIndex byte) []byte {
	// Field section prefix: RIC=0, Base=0; indexed static :status 200 = index 25 (0xc0 | 25 = 0xd9).
	block := []byte{0x00, 0x00, 0xc0 | statusIndex}
	var frame []byte
	frame = appendQUICVarint(frame, 0x01) // HEADERS frame type
	frame = appendQUICVarint(frame, uint64(len(block)))
	return append(frame, block...)
}

type scidObserverUDPConn struct {
	net.PacketConn
	scidCh chan int
	mu     sync.Mutex
	seen   map[string]struct{}
}

func (c *scidObserverUDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n >= 7 && (p[0]&0x80) != 0 {
		dcidLen := int(p[5])
		if 6+dcidLen < n {
			scidLen := int(p[6+dcidLen])
			key := addr.String()
			c.mu.Lock()
			if _, exists := c.seen[key]; !exists {
				c.seen[key] = struct{}{}
				select {
				case c.scidCh <- scidLen:
				default:
				}
			}
			c.mu.Unlock()
		}
	}
	return n, addr, err
}

type observedWARPH3 struct {
	scidLen        int
	clientSettings map[uint64]uint64
	headers        map[string][]string
	sni            string
	hasClientCert  bool
}

type mockWARPH3Behavior struct {
	serverSettings    map[uint64]uint64
	serverSettingsFor func(attempt int32) map[uint64]uint64
	failWithPVOn      int32 // 1-based attempt count threshold to close with PROTOCOL_VIOLATION after reading request headers
	echoDatagram      bool
}

func startMockWARPH3Server(t *testing.T, serverCert stdTLS.Certificate, behavior mockWARPH3Behavior) (M.Socksaddr, <-chan observedWARPH3, *atomic.Int32) {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	observer := &scidObserverUDPConn{
		PacketConn: udpConn,
		scidCh:     make(chan int, 8),
		seen:       make(map[string]struct{}),
	}
	tr := &quic.Transport{Conn: observer}
	tr.SetSingleUse(true)
	ln, err := tr.ListenEarly(&stdTLS.Config{
		Certificates: []stdTLS.Certificate{serverCert},
		ClientAuth:   stdTLS.RequireAnyClientCert,
		NextProtos:   []string{"h3"},
	}, &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 5 * time.Second,
	})
	require.NoError(t, err)

	obsCh := make(chan observedWARPH3, 8)
	var connCount atomic.Int32
	var wg sync.WaitGroup

	wg.Go(func() {
		for {
			conn, acceptErr := ln.Accept(context.Background())
			if acceptErr != nil {
				return
			}
			attempt := connCount.Add(1)
			wg.Go(func() {
				defer conn.CloseWithError(0, "")
				// Send minimal HTTP/3 server control stream with configured SETTINGS (intentionally omitting SETTINGS_ENABLE_CONNECT_PROTOCOL).
				ctrlStream, err := conn.OpenUniStream()
				if err != nil {
					return
				}
				var ctrlBuf []byte
				ctrlBuf = appendQUICVarint(ctrlBuf, 0x00) // Control stream type
				serverSettings := behavior.serverSettings
				if behavior.serverSettingsFor != nil {
					serverSettings = behavior.serverSettingsFor(attempt)
				}
				ctrlBuf = append(ctrlBuf, encodeH3SettingsFrame(serverSettings)...)
				_, _ = ctrlStream.Write(ctrlBuf)

				// Read client's HTTP/3 control stream to observe SETTINGS (including 0x276=1).
				clientSettingsCh := make(chan map[uint64]uint64, 1)
				go func() {
					for {
						uni, uniErr := conn.AcceptUniStream(conn.Context())
						if uniErr != nil {
							return
						}
						go func(s *quic.ReceiveStream) {
							r := std_bufio.NewReader(s)
							streamType, _, err := ReadVarint(r)
							if err != nil || streamType != 0x00 {
								return
							}
							frameType, _, err := ReadVarint(r)
							if err != nil || frameType != 0x04 {
								return
							}
							frameLen, _, err := ReadVarint(r)
							if err != nil {
								return
							}
							payload := make([]byte, int(frameLen))
							if _, err := io.ReadFull(r, payload); err != nil {
								return
							}
							parsed := make(map[uint64]uint64)
							for len(payload) > 0 {
								id, n1, ok1 := DecodeVarint(payload)
								if !ok1 {
									return
								}
								payload = payload[n1:]
								val, n2, ok2 := DecodeVarint(payload)
								if !ok2 {
									return
								}
								payload = payload[n2:]
								parsed[id] = val
							}
							select {
							case clientSettingsCh <- parsed:
							default:
							}
						}(uni)
					}
				}()

				reqStream, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				r := std_bufio.NewReader(reqStream)
				frameType, _, err := ReadVarint(r)
				if err != nil || frameType != 0x01 {
					return
				}
				frameLen, _, err := ReadVarint(r)
				if err != nil {
					return
				}
				hdrBlock := make([]byte, int(frameLen))
				if _, err := io.ReadFull(r, hdrBlock); err != nil {
					return
				}
				headers, err := decodeQPACKStaticHeaders(hdrBlock)
				if err != nil {
					return
				}

				if behavior.failWithPVOn > 0 && attempt <= behavior.failWithPVOn {
					// Note: quic.Conn.CloseWithError sends an APPLICATION_CLOSE frame, not a TRANSPORT_CLOSE frame;
					// transport-level PROTOCOL_VIOLATION retry is verified separately with typed transport errors.
					_ = conn.CloseWithError(0x0a, "simulated protocol violation")
					return
				}

				var clientSettings map[uint64]uint64
				select {
				case clientSettings = <-clientSettingsCh:
				case <-time.After(time.Second):
				}
				var scid int
				select {
				case scid = <-observer.scidCh:
				default:
				}
				tlsState := conn.ConnectionState().TLS
				select {
				case obsCh <- observedWARPH3{
					scidLen:        scid,
					clientSettings: clientSettings,
					headers:        headers,
					sni:            tlsState.ServerName,
					hasClientCert:  len(tlsState.PeerCertificates) > 0,
				}:
				default:
				}

				// Respond 200 OK (static table index 25).
				_, _ = reqStream.Write(encodeH3StatusResponse(25))

				if behavior.echoDatagram {
					go func() {
						for {
							dgram, recvErr := conn.ReceiveDatagram(conn.Context())
							if recvErr != nil {
								return
							}
							_ = conn.SendDatagram(dgram)
						}
					}()
				}
				_, _ = io.Copy(io.Discard, r)
			})
		}
	})

	t.Cleanup(func() {
		_ = ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		wg.Wait()
	})
	return M.SocksaddrFromNet(udpConn.LocalAddr()), obsCh, &connCount
}

func TestWARPHTTP3WireSettingsHeadersCIDAndCongestionBypass(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	// Server intentionally omits SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) and only advertises SETTINGS_H3_DATAGRAM (0x33=1).
	addr, obsCh, _ := startMockWARPH3Server(t, serverCert, mockWARPH3Behavior{
		serverSettings: map[uint64]uint64{0x33: 1},
		echoDatagram:   true,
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
			Version:                3,
			DisableVersionFallback: true,
			TunnelMode:             TunnelModeCloudflareWARP,
			H3CongestionControl:    option.H3CongestionNone,
			Headers: stdHTTP.Header{
				":protocol": []string{"should-be-stripped"},
			},
		},
	)
	require.NoError(t, err)
	defer client.Close()

	warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tunnel, err := client.OpenTunnel(ctx, warpReq)
	require.NoError(t, err)
	defer tunnel.Close()

	h3Stream, ok := tunnel.(*datagramStream)
	require.True(t, ok)
	require.True(t, h3Stream.datagramsEnabled)
	require.True(t, h3Stream.bypassIPCongestion, "h3_congestion_control=none must cover cf-connect-ip")

	obs := <-obsCh
	require.Equal(t, 20, obs.scidLen, "WARP HTTP/3 must use 20-byte QUIC SCID")
	require.Equal(t, uint64(1), obs.clientSettings[0x276], "client must advertise SETTINGS_H3_DATAGRAM_00 (0x276=1)")
	require.Equal(t, "consumer-masque.cloudflareclient.com", obs.sni)
	require.True(t, obs.hasClientCert)
	require.Equal(t, []string{"CONNECT"}, obs.headers[":method"])
	require.Equal(t, []string{"cf-connect-ip"}, obs.headers[":protocol"])
	require.Equal(t, []string{"https"}, obs.headers[":scheme"])
	require.Equal(t, []string{"cloudflareaccess.com"}, obs.headers[":authority"])
	require.Equal(t, []string{"/"}, obs.headers[":path"])
	require.Equal(t, []string{"?1"}, obs.headers["capsule-protocol"])
	require.NotContains(t, obs.headers, "user-agent")

	// Verify HTTP/3 DATAGRAM round-trip with Context ID 0.
	payload := append([]byte{0x00}, []byte("warp-h3-dgram-payload")...)
	require.NoError(t, h3Stream.SendIPDatagram(payload))
	got, err := h3Stream.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

func TestWARPHTTP3RejectsMissingDatagramSetting(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	// Server sends empty SETTINGS (no EnableDatagrams).
	addr, _, _ := startMockWARPH3Server(t, serverCert, mockWARPH3Behavior{
		serverSettings: map[uint64]uint64{},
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
			Version:                3,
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
	require.ErrorContains(t, err, "datagrams")
}

func TestWARPHTTP3ErrorClassificationAndRetryPredicate(t *testing.T) {
	pvErr := &quic.TransportError{ErrorCode: quic.ProtocolViolation, Remote: true}
	require.True(t, isQUICProtocolViolation(pvErr))
	require.False(t, isQUICProtocolViolation(&quic.ApplicationError{ErrorCode: 0x0a, Remote: true}))
	require.False(t, isQUICProtocolViolation(&quic.TransportError{ErrorCode: quic.InternalError, Remote: true}))

	accessDeniedErr := &quic.TransportError{ErrorCode: quicAlertAccessDeniedCode, Remote: true}
	wrapped := wrapWARPQUICAuthError(accessDeniedErr)
	require.ErrorContains(t, wrapped, "WARP authentication rejected")
	require.ErrorIs(t, wrapped, accessDeniedErr)
	// Must remain a non-fallback TLS error after wrapHTTP3Error.
	require.NotErrorIs(t, wrapHTTP3Error(wrapped), ErrHTTP3Unavailable)
}

func TestWARPHTTP3ProtocolViolationRetriesOnceOnFreshConnection(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	for _, tc := range []struct {
		name           string
		failFirstN     int32
		wantErr        bool
		wantConnCount  int32
	}{
		{"retry_once_and_succeed", 1, false, 2},
		{"two_consecutive_failures_abort", 2, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, _, connCount := startMockWARPH3Server(t, serverCert, mockWARPH3Behavior{
				serverSettings: map[uint64]uint64{0x33: 1},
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
					Version:                3,
					DisableVersionFallback: true,
					TunnelMode:             TunnelModeCloudflareWARP,
				},
			)
			require.NoError(t, err)
			defer client.Close()

			var readCalls atomic.Int32
			h3Impl := client.http3.(*http3ClientImpl)
			h3Impl.readResponse = func(stream *http3.RequestStream) (*stdHTTP.Response, error) {
				if readCalls.Add(1) <= tc.failFirstN {
					return nil, &quic.TransportError{ErrorCode: quic.ProtocolViolation, Remote: true}
				}
				return stream.ReadResponse()
			}

			warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			tunnel, err := client.OpenTunnel(ctx, warpReq)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NoError(t, tunnel.Close())
			}
			require.Equal(t, tc.wantConnCount, connCount.Load())
		})
	}
}

func TestWARPHTTP3DiscardsConnWithoutDatagramsAndRecoversOnNextDial(t *testing.T) {
	serverCert, serverPubHash := generateTestWARPCert(t)
	clientCert, _ := generateTestWARPCert(t)

	addr, _, connCount := startMockWARPH3Server(t, serverCert, mockWARPH3Behavior{
		serverSettingsFor: func(attempt int32) map[uint64]uint64 {
			if attempt == 1 {
				return map[uint64]uint64{}
			}
			return map[uint64]uint64{0x33: 1}
		},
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
			Version:                3,
			DisableVersionFallback: true,
			TunnelMode:             TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)
	defer client.Close()

	warpReq, err := NewClientTunnelRequest("cf-connect-ip", "/", "plain")
	require.NoError(t, err)
	ctx1, cancel1 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel1()
	_, err = client.OpenTunnel(ctx1, warpReq)
	require.ErrorContains(t, err, "does not support HTTP/3 datagrams")
	require.Equal(t, int32(1), connCount.Load())

	ctx2, cancel2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel2()
	tunnel, err := client.OpenTunnel(ctx2, warpReq)
	require.NoError(t, err)
	require.NoError(t, tunnel.Close())
	require.Equal(t, int32(2), connCount.Load())
}
