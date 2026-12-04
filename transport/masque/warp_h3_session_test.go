//go:build with_quic

package masque

import (
	std_bufio "bufio"
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func appendVarintBytes(dst []byte, v uint64) []byte {
	var tmp [8]byte
	n := transportHTTP.PutVarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func TestWARPHTTP3SessionDatagramsAndOptionalAdvertiseRoutes(t *testing.T) {
	serverCert, serverPubHash := generateTestCert(t)
	clientCert, _ := generateTestCert(t)

	staticV4 := netip.MustParsePrefix("172.16.0.2/32")
	staticV6 := netip.MustParsePrefix("2606:4700:110::2/128")
	inV4 := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4.Addr())
	outV4 := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.8.8"))

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	tr := &quic.Transport{Conn: udpConn}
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

	observedStreamCapsules := make(chan uint64, 4)
	observedDatagrams := make(chan []byte, 4)
	var wg sync.WaitGroup
	wg.Go(func() {
		conn, acceptErr := ln.Accept(context.Background())
		if acceptErr != nil {
			return
		}
		defer conn.CloseWithError(0, "")
		// Send HTTP/3 SETTINGS with EnableDatagrams=1 and NO EnableExtendedConnect.
		ctrl, err := conn.OpenUniStream()
		if err != nil {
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

		reqStream, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		r := std_bufio.NewReader(reqStream)
		// Read HEADERS frame.
		_, _, err = transportHTTP.ReadVarint(r)
		if err != nil {
			return
		}
		hdrLen, _, err := transportHTTP.ReadVarint(r)
		if err != nil {
			return
		}
		_, _ = r.Discard(int(hdrLen))

		// Reply 200 OK (HEADERS frame, QPACK static index 25).
		respBlock := []byte{0x00, 0x00, 0xc0 | 25}
		var respFrame []byte
		respFrame = appendVarintBytes(respFrame, 0x01)
		respFrame = appendVarintBytes(respFrame, uint64(len(respBlock)))
		respFrame = append(respFrame, respBlock...)
		_, _ = reqStream.Write(respFrame)

		// Send malformed ADDRESS_ASSIGN and ADDRESS_REQUEST capsules inside an HTTP/3 DATA frame;
		// WARP H3 must discard them without tearing down the session.
		var ignoredCaps []byte
		assignCap := newCapsule(capsuleTypeAddressAssign, []byte{0xff, 0xee, 0xdd})
		ignoredCaps = append(ignoredCaps, assignCap.Bytes()...)
		assignCap.Release()
		reqCap := newCapsule(capsuleTypeAddressRequest, []byte{0xaa, 0xbb})
		ignoredCaps = append(ignoredCaps, reqCap.Bytes()...)
		reqCap.Release()
		var dataFrame []byte
		dataFrame = appendVarintBytes(dataFrame, 0x00) // HTTP/3 DATA frame
		dataFrame = appendVarintBytes(dataFrame, uint64(len(ignoredCaps)))
		dataFrame = append(dataFrame, ignoredCaps...)
		_, _ = reqStream.Write(dataFrame)

		// Send inbound IPv4 HTTP/3 DATAGRAM (quarter stream ID + context ID 0 + IP packet).
		var dgram []byte
		dgram = appendVarintBytes(dgram, uint64(reqStream.StreamID()/4))
		dgram = append(dgram, 0x00)
		dgram = append(dgram, inV4...)
		_ = conn.SendDatagram(dgram)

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
				observedDatagrams <- pkt[qLen:]
			}
		}()

		// Read any DATA frames (capsules) sent by client on request stream.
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
			if fType == 0x00 { // HTTP/3 DATA frame
				cType, _, ok := transportHTTP.DecodeVarint(body)
				if ok {
					observedStreamCapsules <- cType
				}
			}
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
		wg.Wait()
	})

	addr := M.SocksaddrFromNet(udpConn.LocalAddr())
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
			DisableVersionFallback: true,
			TunnelMode:             transportHTTP.TunnelModeCloudflareWARP,
		},
	)
	require.NoError(t, err)

	inboundCh := make(chan []byte, 4)
	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          logger.NOP(),
		HTTPClient:      httpClient,
		Mode:            ModeWARPHTTP3,
		Address:         []netip.Prefix{staticV4, staticV6},
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Handler:         &testClientHandler{inboundCh: inboundCh},
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))

	// First control capsule sent must be ROUTE_ADVERTISEMENT (never ADDRESS_REQUEST).
	select {
	case cType := <-observedStreamCapsules:
		require.Equal(t, uint64(capsuleTypeRouteAdvertisement), cType)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for ROUTE_ADVERTISEMENT capsule")
	}

	// Inbound datagram delivered to handler.
	select {
	case got := <-inboundCh:
		require.Equal(t, inV4, got)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for inbound WARP H3 IPv4 packet")
	}

	// Outbound datagram sent with Context ID 0 + IPv4 packet.
	outBuf := buf.NewSize(PacketHeadroom + len(outV4))
	outBuf.Resize(PacketHeadroom, 0)
	outBuf.Write(outV4)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{outBuf}, false))

	select {
	case got := <-observedDatagrams:
		require.Equal(t, byte(0x00), got[0])
		require.Equal(t, outV4, got[1:])
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for outbound WARP H3 datagram")
	}
}
