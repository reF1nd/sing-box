//go:build with_utls

package tls

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestCertificatePinUTLS(t *testing.T) {
	options := option.OutboundTLSOptions{Enabled: true, UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}}
	testCertificatePinOptions(t, options)
	for _, disableSNI := range []bool{false, true} {
		options.DisableSNI = disableSNI
		testCertificatePinHandshake(t, options)
	}
}

func TestRealityRejectsCertificatePinning(t *testing.T) {
	pubKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	base := func() option.OutboundTLSOptions {
		return option.OutboundTLSOptions{
			Enabled: true,
			UTLS:    &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: pubKey},
		}
	}

	optsPin := base()
	optsPin.CertificatePinSHA256 = strings.Repeat("ab", 32)
	_, err := NewClient(context.Background(), logger.NOP(), "example.com", optsPin)
	require.ErrorContains(t, err, "conflict")

	optsSPKI := base()
	optsSPKI.CertificatePublicKeySHA256 = [][]byte{make([]byte, 32)}
	_, err = NewClient(context.Background(), logger.NOP(), "example.com", optsSPKI)
	require.ErrorContains(t, err, "conflict with reality")

	optsCertHash := base()
	optsCertHash.CertificateSHA256 = [][]byte{make([]byte, 32)}
	_, err = NewClient(context.Background(), logger.NOP(), "example.com", optsCertHash)
	require.ErrorContains(t, err, "conflict with reality")
}
