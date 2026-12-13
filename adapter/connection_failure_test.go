package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/exceptions"
	"github.com/stretchr/testify/require"
)

type nonComparableSliceError []string

func (e nonComparableSliceError) Error() string {
	return strings.Join(e, ": ")
}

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

func TestLocalServiceError(t *testing.T) {
	ctx := t.Context()
	baseErr := errors.New("connection refused")
	localErr := WrapLocalServiceError(baseErr)

	require.Nil(t, WrapLocalServiceError(nil))
	require.Equal(t, localErr, WrapLocalServiceError(localErr))
	require.False(t, IsLocalServiceError(nil))
	require.False(t, IsLocalServiceError(baseErr))
	require.True(t, IsLocalServiceError(localErr))
	require.True(t, errors.Is(localErr, baseErr))
	require.True(t, IsLocalServiceError(exceptions.Cause(localErr, "open connection")))
	require.False(t, ShouldNotifyConnectionFailure(ctx, localErr))
	require.False(t, ShouldNotifyConnectionFailure(ctx, exceptions.Cause(localErr, "open connection")))

	allLocal := exceptions.Errors(
		WrapLocalServiceError(errors.New("refused v6")),
		WrapLocalServiceError(errors.New("refused v4")),
	)
	require.True(t, IsLocalServiceError(allLocal))
	require.False(t, ShouldNotifyConnectionFailure(ctx, allLocal))

	mixed := exceptions.Errors(
		WrapLocalServiceError(errors.New("refused local")),
		errors.New("remote tunnel failed"),
	)
	require.False(t, IsLocalServiceError(mixed))
	require.True(t, ShouldNotifyConnectionFailure(ctx, mixed))
	require.True(t, ShouldDeleteURLTestHistory(mixed))

	// Same-text local and remote errors must not be deduplicated into a purely local error.
	sameText := exceptions.Errors(
		WrapLocalServiceError(errors.New("connection refused")),
		errors.New("connection refused"),
	)
	require.False(t, IsLocalServiceError(sameText))
	require.True(t, ShouldNotifyConnectionFailure(ctx, sameText))
	require.True(t, ShouldDeleteURLTestHistory(sameText))

	// Mixed errors containing a local canceled/closed/timeout error alongside a real remote
	// failure must still classify based on the remaining remote failure.
	localCanceledWithRemote := exceptions.Cause(
		exceptions.Errors(
			WrapLocalServiceError(context.Canceled),
			errors.New("remote handshake failed"),
		),
		"open connection",
	)
	require.True(t, ShouldNotifyConnectionFailure(ctx, localCanceledWithRemote))
	require.True(t, ShouldDeleteURLTestHistory(localCanceledWithRemote))

	localClosedWithRemote := errors.Join(
		WrapLocalServiceError(net.ErrClosed),
		errors.New("remote dial failed"),
	)
	require.True(t, ShouldNotifyConnectionFailure(ctx, localClosedWithRemote))
	require.True(t, ShouldDeleteURLTestHistory(localClosedWithRemote))

	localTimeoutWithRemote := errors.Join(
		WrapLocalServiceError(context.DeadlineExceeded),
		errors.New("remote unreachable"),
	)
	require.True(t, ShouldNotifyConnectionFailure(ctx, localTimeoutWithRemote))
	require.True(t, ShouldDeleteURLTestHistory(localTimeoutWithRemote))

	// Purely local errors and local + canceled remote errors must preserve URLTest history.
	require.False(t, ShouldDeleteURLTestHistory(localErr))
	require.False(t, ShouldDeleteURLTestHistory(allLocal))
	require.False(t, ShouldDeleteURLTestHistory(errors.Join(WrapLocalServiceError(errors.New("local refused")), net.ErrClosed)))

	// Non-comparable value-type errors must not panic inside stripLocalServiceErrors.
	nonComp := nonComparableSliceError{"remote", "dial", "failed"}
	require.True(t, ShouldNotifyConnectionFailure(ctx, fmt.Errorf("wrap: %w", nonComp)))
	require.True(t, ShouldDeleteURLTestHistory(fmt.Errorf("wrap: %w", nonComp)))
	joinedNonComp := errors.Join(WrapLocalServiceError(context.Canceled), nonComp)
	require.True(t, ShouldNotifyConnectionFailure(ctx, joinedNonComp))
	require.True(t, ShouldDeleteURLTestHistory(joinedNonComp))
}
