//go:build with_quic

package masque

import (
	std_bufio "bufio"
	"bytes"
	"context"
	stdTLS "crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type recordingLogger struct {
	mu    sync.Mutex
	warns []string
}

func (l *recordingLogger) Trace(args ...any)                              {}
func (l *recordingLogger) Debug(args ...any)                              {}
func (l *recordingLogger) Info(args ...any)                               {}
func (l *recordingLogger) Warn(args ...any)                               { l.addWarn(fmt.Sprint(args...)) }
func (l *recordingLogger) Error(args ...any)                              {}
func (l *recordingLogger) Fatal(args ...any)                              {}
func (l *recordingLogger) Panic(args ...any)                              {}
func (l *recordingLogger) TraceContext(ctx context.Context, args ...any)  {}
func (l *recordingLogger) DebugContext(ctx context.Context, args ...any)  {}
func (l *recordingLogger) InfoContext(ctx context.Context, args ...any)   {}
func (l *recordingLogger) WarnContext(ctx context.Context, args ...any)   { l.addWarn(fmt.Sprint(args...)) }
func (l *recordingLogger) ErrorContext(ctx context.Context, args ...any)  {}
func (l *recordingLogger) FatalContext(ctx context.Context, args ...any)  {}
func (l *recordingLogger) PanicContext(ctx context.Context, args ...any)  {}

func (l *recordingLogger) addWarn(msg string) {
	l.mu.Lock()
	l.warns = append(l.warns, msg)
	l.mu.Unlock()
}

func (l *recordingLogger) warnCount(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := 0
	for _, w := range l.warns {
		if strings.Contains(w, substr) {
			count++
		}
	}
	return count
}

func TestWARPFallbackSessionLifecycleH3ToH2AndRecovery(t *testing.T) {
	serverCert, serverPubHash := generateTestCert(t)
	clientCert, _ := generateTestCert(t)

	staticV4 := netip.MustParsePrefix("172.16.0.2/32")
	staticV6 := netip.MustParsePrefix("2606:4700:110::2/128")
	advPrefix := netip.MustParsePrefix("10.20.0.0/16")
	advHost := netip.MustParseAddr("10.20.1.5")

	inH3V4 := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4.Addr())
	inH3Adv := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), advHost)
	outH3V4 := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.8.8"))

	inH2Adv := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), advHost)
	inH2V4 := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.2"), staticV4.Addr())
	inH2V6 := buildMinimalIPv6Packet(netip.MustParseAddr("2606:4700::1"), staticV6.Addr())
	outH2V4 := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.4.4"))
	outH2V6 := buildMinimalIPv6Packet(staticV6.Addr(), netip.MustParseAddr("2606:4700::2"))

	// Bind TCP and UDP on the exact same loopback IP + numeric port.
	var (
		tcpLn   net.Listener
		udpConn *net.UDPConn
		err     error
	)
	for range 10 {
		tcpLn, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			break
		}
		_ = tcpLn.Close()
	}
	require.NoError(t, err)

	tr := &quic.Transport{Conn: udpConn}
	tr.SetSingleUse(true)
	h3Ln, err := tr.ListenEarly(&stdTLS.Config{
		Certificates: []stdTLS.Certificate{serverCert},
		ClientAuth:   stdTLS.RequireAnyClientCert,
		NextProtos:   []string{"h3"},
	}, &quic.Config{
		EnableDatagrams:      true,
		HandshakeIdleTimeout: 5 * time.Second,
	})
	require.NoError(t, err)

	var (
		h3DropTrigger  = make(chan struct{})
		h3Sessions     atomic.Int32
		h2Sessions     atomic.Int32
		h3RouteCaps    = make(chan uint64, 8)
		h3OutDatagrams = make(chan []byte, 8)
		h2OutCapsules  = make(chan struct {
			cType   uint64
			payload []byte
		}, 16)
		h2SessionLive = make(chan struct{}, 2)
	)

	var wg sync.WaitGroup
	// WARP H3 server loop
	wg.Go(func() {
		for {
			conn, aErr := h3Ln.Accept(context.Background())
			if aErr != nil {
				return
			}
			sessionNum := h3Sessions.Add(1)
			wg.Go(func() {
				defer conn.CloseWithError(0, "")
				ctrl, oErr := conn.OpenUniStream()
				if oErr != nil {
					return
				}
				var settingsPayload []byte
				settingsPayload = appendVarintBytes(settingsPayload, 0x33)
				settingsPayload = appendVarintBytes(settingsPayload, 1)
				var ctrlWire []byte
				ctrlWire = appendVarintBytes(ctrlWire, 0x00)
				ctrlWire = appendVarintBytes(ctrlWire, 0x04)
				ctrlWire = appendVarintBytes(ctrlWire, uint64(len(settingsPayload)))
				ctrlWire = append(ctrlWire, settingsPayload...)
				_, _ = ctrl.Write(ctrlWire)

				reqStream, sErr := conn.AcceptStream(conn.Context())
				if sErr != nil {
					return
				}
				r := std_bufio.NewReader(reqStream)
				_, _, rErr := transportHTTP.ReadVarint(r)
				if rErr != nil {
					return
				}
				hdrLen, _, rErr := transportHTTP.ReadVarint(r)
				if rErr != nil {
					return
				}
				_, _ = r.Discard(int(hdrLen))

				respBlock := []byte{0x00, 0x00, 0xc0 | 25}
				var respFrame []byte
				respFrame = appendVarintBytes(respFrame, 0x01)
				respFrame = appendVarintBytes(respFrame, uint64(len(respBlock)))
				respFrame = append(respFrame, respBlock...)
				_, _ = reqStream.Write(respFrame)

				// Send inbound H3 datagram for staticV4 and for advHost.
				sendH3Pkt := func(pkt []byte) {
					var dg []byte
					dg = appendVarintBytes(dg, uint64(reqStream.StreamID()/4))
					dg = append(dg, 0x00)
					dg = append(dg, pkt...)
					_ = conn.SendDatagram(dg)
				}
				sendH3Pkt(inH3V4)
				if sessionNum == 1 {
					sendH3Pkt(inH3Adv)
				}

				go func() {
					for {
						pkt, dErr := conn.ReceiveDatagram(conn.Context())
						if dErr != nil {
							return
						}
						_, qLen, ok := transportHTTP.DecodeVarint(pkt)
						if !ok || len(pkt) <= qLen {
							continue
						}
						h3OutDatagrams <- pkt[qLen:]
					}
				}()

				if sessionNum == 1 {
					go func() {
						<-h3DropTrigger
						// Kill QUIC connection with a remote application error -> wraps ErrHTTP3Unavailable -> triggers H2 fallback!
						_ = conn.CloseWithError(quic.ApplicationErrorCode(0x100), "simulated udp drop")
					}()
				}

				for {
					fType, _, err := transportHTTP.ReadVarint(r)
					if err != nil {
						return
					}
					fLen, _, err := transportHTTP.ReadVarint(r)
					if err != nil {
						return
					}
					body := make([]byte, int(fLen))
					if _, err := io.ReadFull(r, body); err != nil {
						return
					}
					if fType == 0x00 {
						cType, _, ok := transportHTTP.DecodeVarint(body)
						if ok {
							h3RouteCaps <- cType
						}
					}
				}
			})
		}
	})

	// WARP H2 server loop on exact same IP + port
	wg.Go(func() {
		for {
			raw, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			h2Sessions.Add(1)
			wg.Go(func() {
				defer raw.Close()
				tlsConn := stdTLS.Server(raw, &stdTLS.Config{
					Certificates: []stdTLS.Certificate{serverCert},
					ClientAuth:   stdTLS.RequireAnyClientCert,
				})
				if tlsConn.Handshake() != nil {
					return
				}
				preface := make([]byte, len(http2.ClientPreface))
				if _, rErr := io.ReadFull(tlsConn, preface); rErr != nil {
					return
				}
				framer := http2.NewFramer(tlsConn, tlsConn)
				if framer.WriteSettings() != nil {
					return
				}
				decoder := hpack.NewDecoder(4096, nil)
				var rawStreamBuf bytes.Buffer
				for {
					frame, fErr := framer.ReadFrame()
					if fErr != nil {
						return
					}
					switch f := frame.(type) {
					case *http2.SettingsFrame:
						if !f.IsAck() {
							_ = framer.WriteSettingsAck()
						}
					case *http2.HeadersFrame:
						_, _ = decoder.DecodeFull(f.HeaderBlockFragment())
						var hdrBuf bytes.Buffer
						enc := hpack.NewEncoder(&hdrBuf)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
						if framer.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      f.StreamID,
							BlockFragment: hdrBuf.Bytes(),
							EndHeaders:    true,
						}) != nil {
							return
						}
						// Send inbound raw datagram capsules (NO 0x00 context ID!):
						// first one destined for advHost (must be rejected on H2!), then staticV4 and staticV6.
						var wire bytes.Buffer
						for _, pkt := range [][]byte{inH2Adv, inH2V4, inH2V6} {
							var hdr []byte
							hdr = appendVarintBytes(hdr, transportHTTP.CapsuleTypeDatagram)
							hdr = appendVarintBytes(hdr, uint64(len(pkt)))
							wire.Write(hdr)
							wire.Write(pkt)
						}
						_ = framer.WriteData(f.StreamID, false, wire.Bytes())
						select {
						case h2SessionLive <- struct{}{}:
						default:
						}
					case *http2.DataFrame:
						rawStreamBuf.Write(f.Data())
						for {
							data := rawStreamBuf.Bytes()
							cType, n1, ok := transportHTTP.DecodeVarint(data)
							if !ok {
								break
							}
							cLen, n2, ok := transportHTTP.DecodeVarint(data[n1:])
							if !ok || len(data) < n1+n2+int(cLen) {
								break
							}
							payload := append([]byte(nil), data[n1+n2:n1+n2+int(cLen)]...)
							rawStreamBuf.Next(n1 + n2 + int(cLen))
							h2OutCapsules <- struct {
								cType   uint64
								payload []byte
							}{cType: cType, payload: payload}
						}
					}
				}
			})
		}
	})

	t.Cleanup(func() {
		_ = h3Ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		_ = tcpLn.Close()
		wg.Wait()
	})

	addr := M.SocksaddrFromNet(tcpLn.Addr())
	httpClient, err := transportHTTP.NewClientWithTLS(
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
		transportHTTP.ClientOptions{
			ClientCertificate: func() (*stdTLS.Certificate, error) {
				return &clientCert, nil
			},
			Authority:              "cloudflareaccess.com",
			Version:                3,
			DisableVersionFallback: false,
			TunnelMode:             transportHTTP.TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)

	recLog := &recordingLogger{}
	inboundCh := make(chan []byte, 16)
	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          recLog,
		HTTPClient:      httpClient,
		Mode:            ModeWARPHTTP3,
		StaticAddresses: []netip.Prefix{staticV4, staticV6},
		AdvertiseRoutes: []netip.Prefix{advPrefix},
		Handler:         &testClientHandler{inboundCh: inboundCh},
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	// Phase 1: Establish on WARP H3, verify ROUTE_ADVERTISEMENT, inbound static + advertised packet, outbound 0x00-prefixed datagram.
	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))
	require.Equal(t, int32(1), h3Sessions.Load())
	require.Zero(t, h2Sessions.Load())

	select {
	case cType := <-h3RouteCaps:
		require.Equal(t, uint64(capsuleTypeRouteAdvertisement), cType)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial H3 ROUTE_ADVERTISEMENT")
	}

	readPacket := func(phase string) []byte {
		t.Helper()
		select {
		case pkt := <-inboundCh:
			return pkt
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for inbound packet during %s", phase)
			return nil
		}
	}

	got1 := readPacket("initial H3 session (1/2)")
	got2 := readPacket("initial H3 session (2/2)")
	require.ElementsMatch(t, [][]byte{inH3V4, inH3Adv}, [][]byte{got1, got2})

	outBuf := buf.NewSize(PacketHeadroom + len(outH3V4))
	outBuf.Resize(PacketHeadroom, 0)
	_, _ = outBuf.Write(outH3V4)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf}, false))
	select {
	case dg := <-h3OutDatagrams:
		require.Equal(t, byte(0x00), dg[0], "WARP H3 datagram must prepend Context ID 0")
		require.Equal(t, outH3V4, dg[1:])
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for H3 outbound datagram")
	}

	// Phase 2: Trigger runtime H3 failure -> automatic fallback to same-endpoint WARP H2!
	close(h3DropTrigger)
	select {
	case <-h2SessionLive:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for WARP H2 fallback session")
	}
	require.Equal(t, int32(1), h2Sessions.Load())

	// Inbound H2 packets: advHost MUST be rejected (since advertise_routes was skipped on H2); only staticV4 & staticV6 delivered!
	h2Got1 := readPacket("WARP H2 fallback session (1/2)")
	h2Got2 := readPacket("WARP H2 fallback session (2/2)")
	require.ElementsMatch(t, [][]byte{inH2V4, inH2V6}, [][]byte{h2Got1, h2Got2})
	require.Equal(t, 1, recLog.warnCount("WARP HTTP/2 does not support advertise_routes"), "expected single warning when skipping advertise_routes on WARP H2")

	// Outbound H2 packets: MUST use raw datagram capsules (NO 0x00 context ID) and NO control capsules!
	writePkt := func(pkt []byte) {
		b := buf.NewSize(PacketHeadroom + len(pkt))
		b.Resize(PacketHeadroom, 0)
		_, _ = b.Write(pkt)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{b}, false))
	}
	writePkt(outH2V4)
	writePkt(outH2V6)

	var gotH2V4, gotH2V6 bool
	deadline := time.After(3 * time.Second)
	for !(gotH2V4 && gotH2V6) {
		select {
		case capMsg := <-h2OutCapsules:
			require.Equal(t, uint64(transportHTTP.CapsuleTypeDatagram), capMsg.cType, "WARP H2 must never write control capsules")
			require.NotEqual(t, byte(0x00), capMsg.payload[0], "WARP H2 raw datagram capsule must not prepend 0x00 context ID")
			switch {
			case bytes.Equal(capMsg.payload, outH2V4):
				gotH2V4 = true
			case bytes.Equal(capMsg.payload, outH2V6):
				gotH2V6 = true
			default:
				// ICMP NoRoute reply generated for the rejected inH2Adv packet is also raw IPv4 (0x45).
				require.Equal(t, byte(0x45), capMsg.payload[0])
			}
		case <-deadline:
			t.Fatal("timed out waiting for WARP H2 raw datagram capsules")
		}
	}

	// Phase 3: Network change (RestartSession) clears http3Broken before reconnecting -> recovers H3 & restores ROUTE_ADVERTISEMENT!
	client.RestartSession()
	select {
	case cType := <-h3RouteCaps:
		require.Equal(t, uint64(capsuleTypeRouteAdvertisement), cType, "recovered H3 session must restore ROUTE_ADVERTISEMENT")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for H3 recovery after RestartSession")
	}
	require.Equal(t, int32(2), h3Sessions.Load(), "expected immediate H3 recovery after RestartSession")

	// Verify restored H3 datagram framing after recovery.
	outBuf2 := buf.NewSize(PacketHeadroom + len(outH3V4))
	outBuf2.Resize(PacketHeadroom, 0)
	_, _ = outBuf2.Write(outH3V4)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf2}, false))
	select {
	case dg := <-h3OutDatagrams:
		require.Equal(t, byte(0x00), dg[0])
		require.Equal(t, outH3V4, dg[1:])
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for restored H3 outbound datagram")
	}
}
