package adapter

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
)

func ShouldNotifyConnectionFailure(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if E.IsCanceled(err) {
		return false
	}
	if notify, matched := classifyQUICConnectionFailure(err); matched {
		return notify
	}
	return !E.IsClosedOrCanceled(err)
}
