package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func generateTestCert(t *testing.T) (stdTLS.Certificate, []byte) {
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

func buildMinimalIPv6Packet(src, dst netip.Addr) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x60
	pkt[6] = 17
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	return pkt
}

func encodeRawDatagramCapsule(payload []byte) []byte {
	var out []byte
	out = append(out, 0x00) // CapsuleTypeDatagram
	var lenBuf [8]byte
	n := transportHTTP.PutVarint(lenBuf[:], uint64(len(payload)))
	out = append(out, lenBuf[:n]...)
	return append(out, payload...)
}

func TestWARPHTTP2RawDatagramCapsulesBidirectionalAndSkipUnknown(t *testing.T) {
	serverCert, serverPubHash := generateTestCert(t)
	clientCert, _ := generateTestCert(t)

	staticV4 := netip.MustParsePrefix("172.16.0.2/32")
	staticV6 := netip.MustParsePrefix("2606:4700:110::2/128")
	inV4 := buildMinimalIPv4Packet(netip.MustParseAddr("1.1.1.1"), staticV4.Addr())
	inV6 := buildMinimalIPv6Packet(netip.MustParseAddr("2606:4700:4700::1111"), staticV6.Addr())
	outV4 := buildMinimalIPv4Packet(staticV4.Addr(), netip.MustParseAddr("8.8.8.8"))
	outV6 := buildMinimalIPv6Packet(staticV6.Addr(), netip.MustParseAddr("2001:4860:4860::8888"))

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	serverObservedRaw := make(chan []byte, 4)

	var wg sync.WaitGroup
	wg.Go(func() {
		rawConn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer rawConn.Close()
		tlsConn := stdTLS.Server(rawConn, &stdTLS.Config{
			Certificates: []stdTLS.Certificate{serverCert},
			ClientAuth:   stdTLS.RequireAnyClientCert,
		})
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(tlsConn, preface); err != nil {
			return
		}
		framer := http2.NewFramer(tlsConn, tlsConn)
		_ = framer.WriteSettings()
		decoder := hpack.NewDecoder(4096, nil)

		var streamID uint32
		var streamBuf []byte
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
				_, _ = decoder.DecodeFull(f.HeaderBlockFragment())
				streamID = f.StreamID
				var hdrBuf bytes.Buffer
				enc := hpack.NewEncoder(&hdrBuf)
				_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
				_ = framer.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      streamID,
					BlockFragment: hdrBuf.Bytes(),
					EndHeaders:    true,
				})
				// Send control/unknown capsules followed by fragmented raw IPv4 and IPv6 DATAGRAM capsules (NO 0x00 context ID!).
				var wire []byte
				unknownCap := newCapsule(0x99, []byte("ignored-unknown-capsule"))
				wire = append(wire, unknownCap.Bytes()...)
				unknownCap.Release()
				ctrlCap := newCapsule(capsuleTypeRouteAdvertisement, []byte{0xff, 0x01, 0x02})
				wire = append(wire, ctrlCap.Bytes()...)
				ctrlCap.Release()
				addrAssignCap := newCapsule(capsuleTypeAddressAssign, []byte{0xff, 0xee, 0xdd})
				wire = append(wire, addrAssignCap.Bytes()...)
				addrAssignCap.Release()
				addrReqCap := newCapsule(capsuleTypeAddressRequest, []byte{0xaa, 0xbb})
				wire = append(wire, addrReqCap.Bytes()...)
				addrReqCap.Release()
				wire = append(wire, encodeRawDatagramCapsule(inV4)...)
				wire = append(wire, encodeRawDatagramCapsule(inV6)...)
				// Fragment across multiple DATA frames to test streaming reassembly.
				for off := 0; off < len(wire); off += 7 {
					end := min(off+7, len(wire))
					_ = framer.WriteData(streamID, false, wire[off:end])
				}
			case *http2.DataFrame:
				streamBuf = append(streamBuf, f.Data()...)
				for len(streamBuf) > 0 {
					cType, n1, ok1 := transportHTTP.DecodeVarint(streamBuf)
					if !ok1 {
						break
					}
					cLen, n2, ok2 := transportHTTP.DecodeVarint(streamBuf[n1:])
					if !ok2 || len(streamBuf) < n1+n2+int(cLen) {
						break
					}
					payload := bytes.Clone(streamBuf[n1+n2 : n1+n2+int(cLen)])
					streamBuf = streamBuf[n1+n2+int(cLen):]
					if cType == transportHTTP.CapsuleTypeDatagram {
						serverObservedRaw <- payload
					}
				}
			}
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	addr := M.SocksaddrFromNet(ln.Addr())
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
			Version:                2,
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
		Mode:            ModeWARPHTTP2,
		Address:         []netip.Prefix{staticV4, staticV6},
		Handler: &testClientHandler{
			inboundCh: inboundCh,
		},
	})
	require.NoError(t, err)
	client.Start()
	defer client.Close()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.WaitReady(waitCtx))

	// Receive inbound IPv4 and IPv6 raw packets (without 0x00 prefix) after skipped capsules.
	gotInV4 := <-inboundCh
	require.Equal(t, inV4, gotInV4)
	gotInV6 := <-inboundCh
	require.Equal(t, inV6, gotInV6)

	// Send batched IPv4 + IPv6 packets; verify wire payload begins directly with 0x45 / 0x60 (NO 0x00 context ID!).
	b1 := buf.NewSize(PacketHeadroom + len(outV4))
	b1.Resize(PacketHeadroom, 0)
	b1.Write(outV4)
	b2 := buf.NewSize(PacketHeadroom + len(outV6))
	b2.Resize(PacketHeadroom, 0)
	b2.Write(outV6)
	require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{b1, b2}, false))

	gotOutV4 := <-serverObservedRaw
	require.Equal(t, byte(0x45), gotOutV4[0], "WARP H2 raw datagram capsule must not prepend 0x00 context ID")
	require.Equal(t, outV4, gotOutV4)

	gotOutV6 := <-serverObservedRaw
	require.Equal(t, byte(0x60), gotOutV6[0], "WARP H2 raw datagram capsule must not prepend 0x00 context ID")
	require.Equal(t, outV6, gotOutV6)
}

func TestWARPHTTP2RawCapsuleOversizedAndTruncatedErrors(t *testing.T) {
	// Oversized capsule length (> MaxCapsuleLength) must fail cleanly.
	var oversized []byte
	oversized = append(oversized, 0x00)
	var lenBuf [8]byte
	n := transportHTTP.PutVarint(lenBuf[:], transportHTTP.MaxCapsuleLength+1)
	oversized = append(oversized, lenBuf[:n]...)

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(oversized)
		_ = pw.Close()
	}()
	s := newSession(t.Context(), struct {
		io.Reader
		io.Writer
		io.Closer
	}{pr, io.Discard, pr}, &clientSession{}, func() int { return 0 }, sessionOptions{
		omitCapsuleContextID:   true,
		disableControlCapsules: true,
	})
	require.ErrorContains(t, s.loopCapsule(), "capsule too large")

	// Truncated raw DATAGRAM capsule must return unexpected EOF.
	pr2, pw2 := io.Pipe()
	go func() {
		_, _ = pw2.Write([]byte{0x00, 0x10, 0x45, 0x00})
		_ = pw2.Close()
	}()
	s2 := newSession(t.Context(), struct {
		io.Reader
		io.Writer
		io.Closer
	}{pr2, io.Discard, pr2}, &clientSession{}, func() int { return 0 }, sessionOptions{
		omitCapsuleContextID:   true,
		disableControlCapsules: true,
	})
	require.ErrorIs(t, s2.loopCapsule(), io.ErrUnexpectedEOF)
}
