package adapter

import (
	"context"
	"errors"

	E "github.com/sagernet/sing/common/exceptions"
)

type localServiceError struct {
	cause error
}

func (e *localServiceError) Error() string {
	return "local endpoint service: " + e.cause.Error()
}

func (e *localServiceError) Unwrap() error {
	return e.cause
}

// WrapLocalServiceError marks an error as originating from a local endpoint
// self-access attempt so callers do not treat it as a remote tunnel failure.
func WrapLocalServiceError(err error) error {
	if err == nil || IsLocalServiceError(err) {
		return err
	}
	return &localServiceError{cause: err}
}

// IsLocalServiceError reports whether err represents exclusively local
// endpoint self-access failure(s). For joined multi-errors, every underlying
// error must be a local service error so genuine remote failures are preserved.
func IsLocalServiceError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(*localServiceError); ok {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		errs := multi.Unwrap()
		if len(errs) == 0 {
			return false
		}
		for _, sub := range errs {
			if !IsLocalServiceError(sub) {
				return false
			}
		}
		return true
	}
	return IsLocalServiceError(errors.Unwrap(err))
}

// stripLocalServiceErrors removes local endpoint self-access errors from err
// (including joined multi-error trees and single-chain wrappers) so mixed
// errors are classified strictly on their remaining remote failures. It tracks
// modification via a boolean flag rather than comparing error interface values,
// which would panic on non-comparable dynamic error types.
func stripLocalServiceErrors(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	if IsLocalServiceError(err) {
		return nil, true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		errs := multi.Unwrap()
		var remaining []error
		changed := false
		for _, sub := range errs {
			stripped, subChanged := stripLocalServiceErrors(sub)
			if subChanged {
				changed = true
			}
			if stripped != nil {
				remaining = append(remaining, stripped)
			}
		}
		if !changed {
			return err, false
		}
		switch len(remaining) {
		case 0:
			return nil, true
		case 1:
			return remaining[0], true
		default:
			return errors.Join(remaining...), true
		}
	}
	if inner := errors.Unwrap(err); inner != nil {
		stripped, changed := stripLocalServiceErrors(inner)
		if changed {
			return stripped, true
		}
	}
	return err, false
}

// ShouldDeleteURLTestHistory reports whether err represents a non-canceled
// remote failure that should invalidate cached URLTest history.
func ShouldDeleteURLTestHistory(err error) bool {
	remoteErr, _ := stripLocalServiceErrors(err)
	if remoteErr == nil {
		return false
	}
	return !E.IsClosedOrCanceled(remoteErr)
}

func ShouldNotifyConnectionFailure(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	remoteErr, _ := stripLocalServiceErrors(err)
	if remoteErr == nil {
		return false
	}
	if E.IsCanceled(remoteErr) {
		return false
	}
	if notify, matched := classifyQUICConnectionFailure(remoteErr); matched {
		return notify
	}
	return !E.IsClosedOrCanceled(remoteErr)
}
