//go:build with_naive_outbound

package parser

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestOverrideTLSOptionNaiveWithSPKIPinningRejected(t *testing.T) {
	t.Parallel()
	spki := badoption.Listable[[]byte]{make([]byte, 32)}
	nodes := overrideOutbounds([]option.Outbound{{
		Type: C.TypeNaive,
		Options: &option.NaiveOutboundOptions{
			ServerOptions: option.ServerOptions{
				Server:     "naive.example",
				ServerPort: 443,
			},
		},
	}}, nil, &option.OverrideTLSOptions{
		Enabled:                    common.Ptr(true),
		CertificatePublicKeySHA256: &spki,
	}, nil, nil, "")

	opts := nodes[0].Options.(*option.NaiveOutboundOptions)
	require.NotNil(t, opts.TLS)
	require.True(t, opts.TLS.Enabled)
	_, err := naive.NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "naive-test", *opts)
	require.ErrorContains(t, err, "certificate_sha256 and certificate_public_key_sha256 are not supported on naive outbound")
}
