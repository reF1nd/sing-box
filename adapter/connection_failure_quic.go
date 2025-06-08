//go:build with_quic

package adapter

import (
	"errors"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

func classifyQUICConnectionFailure(err error) (notify bool, matched bool) {
	if h3Err, ok := errors.AsType[*http3.Error](err); ok {
		if h3Err.ErrorCode == 0 || h3Err.ErrorCode == http3.ErrCodeNoError || h3Err.ErrorCode == http3.ErrCodeRequestCanceled {
			return false, true
		}
		return true, true
	}
	if transportErr, ok := errors.AsType[*quic.TransportError](err); ok {
		return transportErr.ErrorCode != quic.NoError, true
	}
	if appErr, ok := errors.AsType[*quic.ApplicationError](err); ok {
		return appErr.ErrorCode != 0, true
	}
	if streamErr, ok := errors.AsType[*quic.StreamError](err); ok && streamErr.ErrorCode == 0 {
		return false, true
	}
	if _, ok := errors.AsType[*quic.VersionNegotiationError](err); ok {
		return true, true
	}
	if _, ok := errors.AsType[*quic.StatelessResetError](err); ok {
		return true, true
	}
	return false, false
}
