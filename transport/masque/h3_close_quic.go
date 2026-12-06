//go:build with_quic

package masque

import (
	"errors"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

func isHTTP3NormalStreamClose(err error) bool {
	// http3.Error wraps *quic.StreamError for stream cancellations and
	// *quic.ApplicationError for connection closures; only match stream-level
	// normal closes here so connection-level closes are not masked.
	if streamErr, ok := errors.AsType[*quic.StreamError](err); ok {
		return streamErr.ErrorCode == 0 || streamErr.ErrorCode == quic.StreamErrorCode(http3.ErrCodeNoError)
	}
	return false
}
