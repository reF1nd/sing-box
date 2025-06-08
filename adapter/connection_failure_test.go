package adapter

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShouldNotifyConnectionFailure(t *testing.T) {
	ctx := t.Context()
	require.False(t, ShouldNotifyConnectionFailure(ctx, nil))
	require.True(t, ShouldNotifyConnectionFailure(ctx, errors.New("dial failed")))
	require.False(t, ShouldNotifyConnectionFailure(ctx, net.ErrClosed))
	require.False(t, ShouldNotifyConnectionFailure(ctx, io.EOF))
	require.False(t, ShouldNotifyConnectionFailure(ctx, context.Canceled))
	require.False(t, ShouldNotifyConnectionFailure(ctx, context.DeadlineExceeded))

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	require.False(t, ShouldNotifyConnectionFailure(canceledCtx, errors.New("dial failed")))
}
