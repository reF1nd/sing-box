//go:build with_utls

package parser

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestOverrideTLSOptionRealityWithSPKIPinningRejected(t *testing.T) {
	t.Parallel()
	pubKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	spki := badoption.Listable[[]byte]{make([]byte, 32)}
	nodes := overrideOutbounds([]option.Outbound{{
		Type: C.TypeVLESS,
		Options: &option.VLESSOutboundOptions{
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:    true,
					ServerName: "reality.example",
					UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
					Reality:    &option.OutboundRealityOptions{Enabled: true, PublicKey: pubKey},
				},
			},
		},
	}}, nil, &option.OverrideTLSOptions{
		CertificatePublicKeySHA256: &spki,
	}, nil, nil, "")

	_, err := tls.NewClient(context.Background(), logger.NOP(), "reality.example", *nodes[0].Options.(*option.VLESSOutboundOptions).TLS)
	require.ErrorContains(t, err, "conflict with reality")
}
