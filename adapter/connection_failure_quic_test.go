//go:build with_quic

package adapter

import (
	"context"
	"testing"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

func TestShouldNotifyConnectionFailureQUIC(t *testing.T) {
	ctx := t.Context()

	// Remote TLS access_denied (alert 49 -> QUIC CRYPTO_ERROR 0x131) unwraps to
	// net.ErrClosed in quic-go, but must still be treated as a dial failure.
	tlsAccessDenied := &quic.TransportError{
		Remote:    true,
		ErrorCode: 0x100 + 49,
	}
	require.True(t, E.IsClosedOrCanceled(tlsAccessDenied))
	require.True(t, ShouldNotifyConnectionFailure(ctx, tlsAccessDenied))
	require.True(t, ShouldNotifyConnectionFailure(ctx, E.Cause(tlsAccessDenied, "dial http3")))

	// Graceful QUIC transport / application / HTTP/3 closure must not trigger checks.
	require.False(t, ShouldNotifyConnectionFailure(ctx, &quic.TransportError{Remote: true, ErrorCode: quic.NoError}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &quic.TransportError{Remote: false, ErrorCode: quic.NoError}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &quic.ApplicationError{Remote: true, ErrorCode: 0}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &quic.ApplicationError{Remote: false, ErrorCode: 0}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &http3.Error{Remote: false, ErrorCode: 0}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &http3.Error{Remote: true, ErrorCode: 0}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &http3.Error{Remote: true, ErrorCode: http3.ErrCodeNoError}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &http3.Error{Remote: false, ErrorCode: http3.ErrCodeRequestCanceled}))
	require.False(t, ShouldNotifyConnectionFailure(ctx, &quic.StreamError{Remote: false, ErrorCode: 0}))

	// Non-zero QUIC application / HTTP/3 / negotiation / reset errors must trigger checks.
	require.True(t, ShouldNotifyConnectionFailure(ctx, &quic.ApplicationError{Remote: true, ErrorCode: 1}))
	require.True(t, ShouldNotifyConnectionFailure(ctx, &http3.Error{Remote: true, ErrorCode: http3.ErrCodeGeneralProtocolError}))
	require.True(t, ShouldNotifyConnectionFailure(ctx, &quic.VersionNegotiationError{}))
	require.True(t, ShouldNotifyConnectionFailure(ctx, &quic.StatelessResetError{}))

	// Canceled caller context must suppress notifications even for QUIC failures.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	require.False(t, ShouldNotifyConnectionFailure(canceledCtx, tlsAccessDenied))
	require.False(t, ShouldNotifyConnectionFailure(ctx, E.Cause(context.Canceled, tlsAccessDenied)))
}
