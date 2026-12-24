package udpio

import (
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// ContextPacketReader returns an owned datagram on success. Cancellation must
// wake a blocked read without closing the connection. A zero deadline adds no
// time limit beyond the context and the connection's own deadlines.
type ContextPacketReader interface {
	ReadPacketContext(ctx context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error)
}

// ReadPacketContext reads one datagram before forwarding starts. On cancellation
// the caller must close conn to interrupt readers without native context support.
func ReadPacketContext(ctx context.Context, conn N.PacketConn, deadline time.Time) (*buf.Buffer, M.Socksaddr, error) {
	if reader, ok := conn.(ContextPacketReader); ok {
		return reader.ReadPacketContext(ctx, deadline)
	}
	type result struct {
		buffer      *buf.Buffer
		destination M.Socksaddr
		err         error
	}
	done := make(chan result)
	go func() {
		buffer := buf.NewPacket()
		conn.SetReadDeadline(deadline)
		destination, err := conn.ReadPacket(buffer)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			buffer.Release()
			buffer = nil
		}
		select {
		case done <- result{buffer, destination, err}:
		case <-ctx.Done():
			if buffer != nil {
				buffer.Release()
			}
		}
	}()
	select {
	case packet := <-done:
		return packet.buffer, packet.destination, packet.err
	case <-ctx.Done():
		return nil, M.Socksaddr{}, ctx.Err()
	}
}
