//go:build with_quic

package tls

import (
	"context"
	stdTLS "crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type scidObserverPacketConn struct {
	net.PacketConn
	scidCh chan int
	once   sync.Once
}

func (c *scidObserverPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n >= 7 && (p[0]&0x80) != 0 {
		dcidLen := int(p[5])
		if 6+dcidLen < n {
			scidLen := int(p[6+dcidLen])
			c.once.Do(func() {
				c.scidCh <- scidLen
			})
		}
	}
	return n, addr, err
}

func TestECHClientConfigDialWithOptionsForwardsCIDLength(t *testing.T) {
	serverCert, serverPubHash := generateTestECDSACert(t, "ech.example")
	clientCert, _ := generateTestECDSACert(t, "")

	baseCfg, err := NewClientWithOptions(ClientOptions{
		Context:       t.Context(),
		Logger:        logger.NOP(),
		ServerAddress: "127.0.0.1",
		Options: option.OutboundTLSOptions{
			Enabled:                    true,
			ServerName:                 "ech.example",
			ALPN:                       []string{"h3"},
			CertificatePublicKeySHA256: [][]byte{serverPubHash},
		},
		ClientCertificate: func() (*stdTLS.Certificate, error) {
			return &clientCert, nil
		},
	})
	require.NoError(t, err)

	echCfg := &ECHClientConfig{
		ECHCapableConfig: baseCfg.(ECHCapableConfig),
		ctx:              t.Context(),
		state: &echClientState{
			entries: map[string]echClientEntry{
				"ech.example": {
					configList: nil,
					expireAt:   time.Now().Add(time.Hour),
				},
			},
		},
	}

	udpServer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	observer := &scidObserverPacketConn{PacketConn: udpServer, scidCh: make(chan int, 1)}
	tr := &quic.Transport{Conn: observer}
	tr.SetSingleUse(true)
	ln, err := tr.ListenEarly(&stdTLS.Config{
		Certificates: []stdTLS.Certificate{serverCert},
		ClientAuth:   stdTLS.RequireAnyClientCert,
		NextProtos:   []string{"h3"},
	}, &quic.Config{HandshakeIdleTimeout: 5 * time.Second})
	require.NoError(t, err)

	var (
		wg        sync.WaitGroup
		connsMu   sync.Mutex
		conns     []*quic.Conn
	)
	wg.Go(func() {
		for {
			conn, acceptErr := ln.Accept(context.Background())
			if acceptErr != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, conn)
			connsMu.Unlock()
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		connsMu.Lock()
		for _, c := range conns {
			_ = c.CloseWithError(0, "")
		}
		connsMu.Unlock()
		_ = tr.Close()
		_ = udpServer.Close()
		wg.Wait()
	})

	udpClient, err := net.DialUDP("udp4", nil, udpServer.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer udpClient.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	quicConn, err := qtls.DialWithOptions(ctx, udpClient, echCfg, &quic.Config{}, nil, qtls.DialOptions{
		Early:              true,
		ConnectionIDLength: 20,
	})
	require.NoError(t, err)
	defer quicConn.CloseWithError(0, "")

	select {
	case got := <-observer.scidCh:
		require.Equal(t, 20, got)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for QUIC Initial packet")
	}
}
