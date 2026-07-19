//go:build with_utls

package tls

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

func TestUTLSClientCertificateServerNameDoesNotChangeSNI(t *testing.T) {
	config, err := NewUTLSClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            "sni.example",
		CertificateServerName: "certificate.example",
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
		},
	})
	require.NoError(t, err)
	uConfig := config.(*UTLSClientConfig).config
	require.Equal(t, "sni.example", uConfig.ServerName)
	require.Equal(t, "certificate.example", uConfig.InsecureServerNameToVerify)
}

func TestUTLSClientCertificateServerNameWithEmptySNI(t *testing.T) {
	config, err := NewUTLSClient(context.Background(), logger.NOP(), "server.example", option.OutboundTLSOptions{
		Enabled:               true,
		DisableSNI:            true,
		CertificateServerName: "certificate.example",
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
		},
	})
	require.NoError(t, err)
	uConfig := config.(*UTLSClientConfig).config
	require.Empty(t, uConfig.ServerName)
	require.Equal(t, "certificate.example", uConfig.InsecureServerNameToVerify)
}

func TestUTLSClientCertificateServerNameWithIPServerName(t *testing.T) {
	config, err := NewUTLSClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{
		Enabled:               true,
		ServerName:            "192.0.2.1",
		CertificateServerName: "certificate.example",
		UTLS: &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: "chrome",
		},
	})
	require.NoError(t, err)
	uConfig := config.(*UTLSClientConfig).config
	require.Equal(t, "192.0.2.1", uConfig.ServerName)
	require.Equal(t, "certificate.example", uConfig.InsecureServerNameToVerify)
	require.Zero(t, (&utls.SNIExtension{ServerName: uConfig.ServerName}).Len())
}

func TestUTLSClientRejectsWildcardCertificateServerName(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts option.OutboundTLSOptions
	}{
		{
			name: "certificate_server_name_star",
			opts: option.OutboundTLSOptions{
				Enabled:               true,
				ServerName:            "sni.example",
				CertificateServerName: "*",
				UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			},
		},
		{
			name: "certificate_server_name_star_disable_sni",
			opts: option.OutboundTLSOptions{
				Enabled:               true,
				DisableSNI:            true,
				CertificateServerName: " * ",
				UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			},
		},
		{
			name: "server_name_star_disable_sni",
			opts: option.OutboundTLSOptions{
				Enabled:    true,
				DisableSNI: true,
				ServerName: "*",
				UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewUTLSClient(context.Background(), logger.NOP(), "", tc.opts)
			require.ErrorIs(t, err, errInvalidCertificateServerName)
		})
	}
}

func TestUTLSClientCertificateServerNameHandshakeVerification(t *testing.T) {
	privateKeyPEM, certificatePEM, err := GenerateCertificate(nil, nil, time.Now, "certificate.example", time.Now().Add(time.Hour))
	require.NoError(t, err)
	serverCertificate, err := stdtls.X509KeyPair(certificatePEM, privateKeyPEM)
	require.NoError(t, err)

	runHandshake := func(t *testing.T, config Config) error {
		t.Helper()
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		deadline := time.Now().Add(5 * time.Second)
		require.NoError(t, clientConn.SetDeadline(deadline))
		require.NoError(t, serverConn.SetDeadline(deadline))
		serverTLS := stdtls.Server(serverConn, &stdtls.Config{Certificates: []stdtls.Certificate{serverCertificate}})
		serverDone := make(chan error, 1)
		go func() {
			serverDone <- serverTLS.Handshake()
		}()
		tlsConn, err := config.Client(clientConn)
		require.NoError(t, err)
		handshakeErr := tlsConn.HandshakeContext(context.Background())
		_ = clientConn.Close()
		<-serverDone
		return handshakeErr
	}

	t.Run("matching_name_succeeds", func(t *testing.T) {
		config, err := NewUTLSClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{
			Enabled:               true,
			ServerName:            "sni.example",
			CertificateServerName: "certificate.example",
			Certificate:           badoption.Listable[string]{string(certificatePEM)},
			UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		require.NoError(t, runHandshake(t, config))
	})

	t.Run("matching_name_disable_sni_succeeds", func(t *testing.T) {
		config, err := NewUTLSClient(context.Background(), logger.NOP(), "server.example", option.OutboundTLSOptions{
			Enabled:               true,
			DisableSNI:            true,
			CertificateServerName: "certificate.example",
			Certificate:           badoption.Listable[string]{string(certificatePEM)},
			UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		require.NoError(t, runHandshake(t, config))
	})

	t.Run("wrong_name_fails", func(t *testing.T) {
		config, err := NewUTLSClient(context.Background(), logger.NOP(), "", option.OutboundTLSOptions{
			Enabled:               true,
			ServerName:            "sni.example",
			CertificateServerName: "wrong.example",
			Certificate:           badoption.Listable[string]{string(certificatePEM)},
			UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		require.Error(t, runHandshake(t, config))
	})

	t.Run("runtime_set_server_name_star_rejected", func(t *testing.T) {
		config, err := NewUTLSClient(context.Background(), logger.NOP(), "server.example", option.OutboundTLSOptions{
			Enabled:     true,
			DisableSNI:  true,
			Certificate: badoption.Listable[string]{string(certificatePEM)},
			UTLS:        &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		config.SetServerName("*")
		require.Empty(t, config.(*UTLSClientConfig).config.InsecureServerNameToVerify)
		require.Error(t, runHandshake(t, config))
	})
}
