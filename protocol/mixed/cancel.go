package mixed

import (
	"context"
	"net"
	"sync"
)

const (
	peekGuardActive uint8 = iota
	peekGuardCanceling
	peekGuardHandedOff
	peekGuardClosed
)

type peekGuard struct {
	ctx         context.Context
	shutdownCtx context.Context
	closeOnce   func()
	access      sync.Mutex
	state       uint8
	cancelDone  chan struct{}
	canceled    bool
	stopCtx     func() bool
	stopScope   func() bool
}

func newPeekGuard(ctx context.Context, shutdownCtx context.Context, conn net.Conn) *peekGuard {
	g := &peekGuard{
		ctx:         ctx,
		shutdownCtx: shutdownCtx,
		closeOnce: sync.OnceFunc(func() {
			_ = conn.Close()
		}),
	}
	stopCtx := context.AfterFunc(ctx, g.onCancel)
	var stopScope func() bool
	if shutdownCtx != nil && shutdownCtx != ctx {
		stopScope = context.AfterFunc(shutdownCtx, g.onCancel)
	}
	g.access.Lock()
	if g.state == peekGuardActive {
		g.stopCtx = stopCtx
		g.stopScope = stopScope
		g.access.Unlock()
		return g
	}
	g.access.Unlock()
	stopCtx()
	if stopScope != nil {
		stopScope()
	}
	return g
}

func (g *peekGuard) ctxErr() error {
	if err := g.ctx.Err(); err != nil {
		return err
	}
	if g.shutdownCtx != nil {
		return g.shutdownCtx.Err()
	}
	return nil
}

func (g *peekGuard) cancelErr() error {
	if err := g.ctxErr(); err != nil {
		return err
	}
	return context.Canceled
}

func (g *peekGuard) wasCanceled() bool {
	g.access.Lock()
	canceled := g.canceled
	g.access.Unlock()
	return canceled
}

func (g *peekGuard) onCancel() {
	g.access.Lock()
	if g.state != peekGuardActive {
		g.access.Unlock()
		return
	}
	stopCtx, stopScope, done := g.beginCloseLocked(true)
	g.access.Unlock()
	g.finishClose(stopCtx, stopScope, done)
}

func (g *peekGuard) beginCloseLocked(canceled bool) (func() bool, func() bool, chan struct{}) {
	g.state = peekGuardCanceling
	if canceled {
		g.canceled = true
	}
	done := make(chan struct{})
	g.cancelDone = done
	stopCtx, stopScope := g.stopCtx, g.stopScope
	g.stopCtx = nil
	g.stopScope = nil
	return stopCtx, stopScope, done
}

func (g *peekGuard) finishClose(stopCtx func() bool, stopScope func() bool, done chan struct{}) {
	if stopCtx != nil {
		stopCtx()
	}
	if stopScope != nil {
		stopScope()
	}
	g.closeOnce()
	g.access.Lock()
	g.state = peekGuardClosed
	close(done)
	g.access.Unlock()
}

func (g *peekGuard) checkCanceled() error {
	g.access.Lock()
	switch g.state {
	case peekGuardActive:
		if err := g.ctxErr(); err != nil {
			stopCtx, stopScope, done := g.beginCloseLocked(true)
			g.access.Unlock()
			g.finishClose(stopCtx, stopScope, done)
			return err
		}
		g.access.Unlock()
		return nil
	case peekGuardCanceling:
		done := g.cancelDone
		g.access.Unlock()
		<-done
		return g.cancelErr()
	case peekGuardClosed:
		g.access.Unlock()
		return g.cancelErr()
	default:
		g.access.Unlock()
		return nil
	}
}

func (g *peekGuard) handoff() error {
	g.access.Lock()
	switch g.state {
	case peekGuardActive:
		if err := g.ctxErr(); err != nil {
			stopCtx, stopScope, done := g.beginCloseLocked(true)
			g.access.Unlock()
			g.finishClose(stopCtx, stopScope, done)
			return err
		}
		g.state = peekGuardHandedOff
		stopCtx, stopScope := g.stopCtx, g.stopScope
		g.stopCtx = nil
		g.stopScope = nil
		g.access.Unlock()
		if stopCtx != nil {
			stopCtx()
		}
		if stopScope != nil {
			stopScope()
		}
		return nil
	case peekGuardCanceling:
		done := g.cancelDone
		g.access.Unlock()
		<-done
		return g.cancelErr()
	case peekGuardClosed:
		g.access.Unlock()
		return g.cancelErr()
	default:
		g.access.Unlock()
		return nil
	}
}

func (g *peekGuard) close() {
	g.access.Lock()
	switch g.state {
	case peekGuardActive:
		stopCtx, stopScope, done := g.beginCloseLocked(false)
		g.access.Unlock()
		g.finishClose(stopCtx, stopScope, done)
	case peekGuardCanceling:
		done := g.cancelDone
		g.access.Unlock()
		<-done
	default:
		g.access.Unlock()
	}
}

func (g *peekGuard) release() {
	g.access.Lock()
	switch g.state {
	case peekGuardActive:
		g.state = peekGuardHandedOff
		stopCtx, stopScope := g.stopCtx, g.stopScope
		g.stopCtx = nil
		g.stopScope = nil
		g.access.Unlock()
		if stopCtx != nil {
			stopCtx()
		}
		if stopScope != nil {
			stopScope()
		}
	case peekGuardCanceling:
		done := g.cancelDone
		g.access.Unlock()
		<-done
	default:
		g.access.Unlock()
	}
}

func withShutdownContext(ctx context.Context, shutdownCtx context.Context) (context.Context, context.CancelFunc) {
	if shutdownCtx == nil || shutdownCtx == ctx {
		return ctx, func() {}
	}
	merged, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(shutdownCtx, func() {
		cancel(context.Cause(shutdownCtx))
	})
	return merged, func() {
		stop()
		cancel(nil)
	}
}
