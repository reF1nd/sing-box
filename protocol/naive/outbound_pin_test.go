//go:build with_naive_outbound

package naive

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestOutboundRejectsCertificatePinSHA256(t *testing.T) {
	_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "", option.NaiveOutboundOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:              true,
				CertificatePinSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
			},
		},
	})
	require.ErrorContains(t, err, "certificate_pin_sha256 is not supported on naive outbound")

	_, err = NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "", option.NaiveOutboundOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:           true,
				CertificateSHA256: [][]byte{make([]byte, 32)},
			},
		},
	})
	require.ErrorContains(t, err, "certificate_sha256 and certificate_public_key_sha256 are not supported on naive outbound")

	_, err = NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "", option.NaiveOutboundOptions{
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:                    true,
				CertificatePublicKeySHA256: [][]byte{make([]byte, 32)},
			},
		},
	})
	require.ErrorContains(t, err, "certificate_sha256 and certificate_public_key_sha256 are not supported on naive outbound")
}
