package masque

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

type coldStartTestHandler struct{}

func (coldStartTestHandler) UpdateConfiguration(Configuration) error         { return nil }
func (coldStartTestHandler) WriteInboundBuffers([]*buf.Buffer) error         { return nil }
func (coldStartTestHandler) WaitWriteInboundBuffers([]*buf.Buffer) error     { return nil }
func (coldStartTestHandler) FrontHeadroom() int                              { return 0 }

func TestClientWaitReadyBeforeStartAndOnSuspend(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Context:         t.Context(),
		Logger:          log.NewNOPFactory().Logger(),
		Mode:            ModeDefault,
		StaticAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		Handler:         coldStartTestHandler{},
	})
	require.NoError(t, err)

	// Calling WaitReady before Start must fail immediately instead of hanging
	// until context deadline exceeded.
	waitCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	start := time.Now()
	err = client.WaitReady(waitCtx)
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 200*time.Millisecond)

	// Marking started and suspended must wake WaitReady promptly instead of
	// hanging until timeout.
	client.access.Lock()
	client.started = true
	client.suspended = true
	client.access.Unlock()
	err = client.WaitReady(waitCtx)
	require.Error(t, err)
	require.Contains(t, err.Error(), "suspended")

	// EverReady starts false and Close makes WaitReady return net.ErrClosed.
	require.False(t, client.EverReady())
	client.access.Lock()
	client.closed = true
	client.notifyStateLocked()
	client.access.Unlock()
	require.ErrorIs(t, client.WaitReady(waitCtx), net.ErrClosed)
}
