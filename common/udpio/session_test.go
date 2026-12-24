package udpio

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type sessionTestConn struct {
	N.PacketConn
	N.PacketReadWaiter
	closed        chan struct{}
	readStarted   chan struct{}
	timeout       time.Duration
	refuseTimeout bool
	requested     time.Duration
}

func (c *sessionTestConn) Close() error {
	close(c.closed)
	return nil
}

func (c *sessionTestConn) Timeout() time.Duration { return c.timeout }

func (c *sessionTestConn) SetTimeout(idle time.Duration) bool {
	c.requested = idle
	return !c.refuseTimeout
}

func (c *sessionTestConn) ReadPacketContext(ctx context.Context, _ time.Time) (*buf.Buffer, M.Socksaddr, error) {
	close(c.readStarted)
	<-ctx.Done()
	return nil, M.Socksaddr{}, context.Cause(ctx)
}

func (c *sessionTestConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	<-c.closed
	return nil, M.Socksaddr{}, io.ErrClosedPipe
}

func TestPacketSessionNativeCancellation(t *testing.T) {
	for _, idle := range []time.Duration{0, time.Second, time.Minute} {
		t.Run(idle.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn := &sessionTestConn{timeout: idle, closed: make(chan struct{}), readStarted: make(chan struct{})}
			writeErr := errors.New("write error")
			err := RunPacketSession(ctx, conn, conn, 10*time.Second, func(s *PacketSession) error {
				go func() {
					select {
					case <-conn.readStarted:
						s.Update()
						s.Cancel(writeErr)
					case <-ctx.Done():
					}
				}()
				_, _, err := s.WaitReadPacket()
				return err
			})
			require.ErrorIs(t, err, writeErr)
			if idle == time.Second {
				require.Zero(t, conn.requested)
			} else {
				require.Equal(t, 10*time.Second, conn.requested)
			}
			select {
			case <-conn.closed:
			default:
				t.Fatal("session did not close connection")
			}
		})
	}
}

func TestPacketSessionFallbackInterruptsWaiter(t *testing.T) {
	for _, mode := range []string{"wrapped", "timeout refused"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn := &sessionTestConn{closed: make(chan struct{}), readStarted: make(chan struct{}), refuseTimeout: true}
			var input N.PacketConn = conn
			if mode == "wrapped" {
				input = struct{ N.PacketConn }{conn}
			}
			const idle = 10 * time.Millisecond
			err := RunPacketSession(ctx, input, conn, idle, func(s *PacketSession) error {
				s.Update()
				_, _, err := s.WaitReadPacket()
				return err
			})
			require.Error(t, err)
			require.NoError(t, ctx.Err())
			if mode == "wrapped" {
				require.Zero(t, conn.requested)
			} else {
				require.Equal(t, idle, conn.requested)
			}
			select {
			case <-conn.readStarted:
				t.Fatal("used context reader without idle timeout")
			default:
			}
		})
	}
}
