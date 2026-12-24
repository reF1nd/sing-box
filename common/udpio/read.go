package udpio

import (
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// ContextPacketReader returns an owned datagram on success. Cancellation must
// wake a blocked read without closing the connection. A zero deadline adds no
// time limit beyond the context and the connection's own deadlines.
type ContextPacketReader interface {
	ReadPacketContext(ctx context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error)
}
