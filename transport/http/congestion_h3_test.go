//go:build with_quic

package http

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func TestBuildH3CongestionControlSelection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const initialPacketSize congestion.ByteCount = 1200

	// Both client and server new_reno rely on native quic-go NewReno (nil override).
	for _, server := range []bool{false, true} {
		require.Nil(t, buildH3CongestionControl(ctx, initialPacketSize, option.H3CongestionNewReno, server), "new_reno server=%v", server)
	}

	// Omitted, bbr, and none install sing-quic BBR Standard sender on both client
	// and server (matching upstream default BBR while none bypasses MASQUE IP
	// DATAGRAM traffic separately).
	for _, alg := range []option.H3CongestionControl{"", option.H3CongestionBBR, option.H3CongestionNone} {
		for _, server := range []bool{false, true} {
			sender := buildH3CongestionControl(ctx, initialPacketSize, alg, server)
			require.NotNil(t, sender, "alg=%q server=%v", alg, server)
			rt := reflect.TypeOf(sender).Elem()
			require.Contains(t, rt.PkgPath(), "sing-quic/congestion_meta2")
			require.Equal(t, "bbrSender", rt.Name())
		}
	}

	// Both client and server cubic install sing-quic/congestion_meta1 cubicSender.
	for _, server := range []bool{false, true} {
		sender := buildH3CongestionControl(ctx, initialPacketSize, option.H3CongestionCubic, server)
		require.NotNil(t, sender, "cubic server=%v", server)
		rt := reflect.TypeOf(sender).Elem()
		require.Contains(t, rt.PkgPath(), "sing-quic/congestion_meta1")
		require.Equal(t, "cubicSender", rt.Name())

		// Simulate quic-go's installation step (SetMaxDatagramSize(initialPacketSize))
		// before PMTU growth 1200 -> 1452 so an accidental 1280 default would panic.
		sender.SetMaxDatagramSize(initialPacketSize)
		now := monotime.Now()
		sender.OnPacketSent(now, 0, 1, 1200, true)
		sender.SetMaxDatagramSize(1452)
		sender.OnPacketSent(now.Add(10*time.Millisecond), 1200, 2, 1452, true)
	}
}
