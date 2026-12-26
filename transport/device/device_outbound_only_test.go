package device

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

func TestDeviceOutboundOnlyConstraints(t *testing.T) {
	t.Parallel()

	// System + OutboundOnly must be rejected at device construction.
	_, err := New(Options{
		Context:      t.Context(),
		Logger:       log.NewNOPFactory().Logger(),
		System:       true,
		OutboundOnly: true,
		MTU:          1408,
		Configuration: Configuration{
			MTU:     1408,
			Address: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
		},
	})
	require.Error(t, err)

	// Userspace OutboundOnly device rejects AttachReturn.
	dev, err := New(Options{
		Context:      t.Context(),
		Logger:       log.NewNOPFactory().Logger(),
		System:       false,
		OutboundOnly: true,
		MTU:          1408,
		Configuration: Configuration{
			MTU:     1408,
			Address: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/24")},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	require.Error(t, dev.AttachReturn(nil))
}
