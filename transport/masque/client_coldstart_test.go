package masque

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
		Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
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

func TestClientReadyStateAtomicAcrossFirstPublish(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.2/32")
	for range 200 {
		client, err := NewClient(ClientOptions{
			Context: t.Context(),
			Logger:  log.NewNOPFactory().Logger(),
			Mode:    ModeDefault,
			Address: []netip.Prefix{prefix},
			Handler: coldStartTestHandler{},
		})
		require.NoError(t, err)

		serverPipe, clientPipe := net.Pipe()
		sess := &clientSession{client: client}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return 0 })
		client.access.Lock()
		client.started = true
		client.current = sess
		client.access.Unlock()

		ready, everReady := client.ReadyState()
		require.False(t, ready)
		require.False(t, everReady)

		// Concurrently publish first ready state while readers call ReadyState():
		// a reader must NEVER observe (ready=false, everReady=true) while the first
		// session is still live.
		var (
			wg        sync.WaitGroup
			sawRace   atomic.Bool
			updateErr error
		)
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				<-start
				for range 50 {
					r, er := client.ReadyState()
					if !r && er {
						sawRace.Store(true)
					}
				}
			})
		}
		wg.Go(func() {
			<-start
			updateErr = sess.updateConfiguration(Configuration{Address: []netip.Prefix{prefix}})
		})
		close(start)
		wg.Wait()
		require.NoError(t, updateErr)
		require.False(t, sawRace.Load(), "must not observe everReady=true with ready=false during live first publish")

		ready, everReady = client.ReadyState()
		require.True(t, ready)
		require.True(t, everReady)

		// After the active session drops, ReadyState reports (false, true) for fast-fail.
		client.access.Lock()
		client.current = nil
		client.access.Unlock()
		ready, everReady = client.ReadyState()
		require.False(t, ready)
		require.True(t, everReady)

		_ = clientPipe.Close()
		_ = serverPipe.Close()
	}
}
