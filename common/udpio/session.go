package udpio

import (
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/task"
)

// PacketSession owns one reader. Asynchronous writers may call Update and
// Cancel concurrently with WaitReadPacket.
type PacketSession struct {
	ctx     context.Context
	cancel  context.CancelCauseFunc
	reader  ContextPacketReader
	waiter  N.PacketReadWaiter
	timeout *canceler.Instance
}

// RunPacketSession closes conn when the loop ends. Only use a connection's
// own idle timer when the same connection can also interrupt a blocked read.
// Never unwrap a connection to discover these capabilities: a wrapper can
// impose its own read, accounting or cancellation semantics.
func RunPacketSession(ctx context.Context, conn N.PacketConn, waiter N.PacketReadWaiter, idle time.Duration, run func(*PacketSession) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	session := &PacketSession{ctx: ctx, cancel: cancel, waiter: waiter}
	if reader, ok := conn.(interface {
		ContextPacketReader
		canceler.PacketConn
	}); ok {
		if current := reader.Timeout(); (current > 0 && current <= idle) || reader.SetTimeout(idle) {
			session.reader = reader
			defer conn.Close()
			return run(session)
		}
	}
	session.timeout = canceler.New(ctx, cancel, idle)
	var group task.Group
	group.Append0(func(context.Context) error { return run(session) })
	group.Cleanup(func() { conn.Close() })
	return group.Run(ctx)
}

func (s *PacketSession) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if s.reader != nil {
		return s.reader.ReadPacketContext(s.ctx, time.Time{})
	}
	return s.waiter.WaitReadPacket()
}

// Update marks activity for connections without a native idle timer.
func (s *PacketSession) Update() {
	if s.timeout != nil {
		s.timeout.Update()
	}
}

func (s *PacketSession) Cancel(err error) {
	s.cancel(err)
}
