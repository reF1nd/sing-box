package masque

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

type blockingConfigHandler struct {
	coldStartTestHandler
	entered chan Configuration
	release chan struct{}
}

func (h *blockingConfigHandler) UpdateConfiguration(configuration Configuration) error {
	h.entered <- configuration
	<-h.release
	return nil
}

func TestClientActiveAddressesLifecycleAndWithdrawal(t *testing.T) {
	v4 := netip.MustParsePrefix("172.16.3.2/24")
	v6 := netip.MustParsePrefix("fd45:daa::2/64")
	v4New := netip.MustParsePrefix("172.16.3.9/24")

	t.Run("dynamic_assign_reassign_and_full_withdrawal", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			Context: t.Context(),
			Logger:  log.NewNOPFactory().Logger(),
			Mode:    ModeDefault,
			Handler: coldStartTestHandler{},
		})
		require.NoError(t, err)
		require.Empty(t, client.ActiveAddresses())

		serverPipe, clientPipe := net.Pipe()
		defer serverPipe.Close()
		defer clientPipe.Close()
		sess := &clientSession{client: client}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return 0 })
		client.access.Lock()
		client.started = true
		client.current = sess
		client.access.Unlock()

		require.NoError(t, sess.updateConfiguration(Configuration{Address: []netip.Prefix{v4, v6}}))
		require.Equal(t, []netip.Prefix{v4, v6}, client.ActiveAddresses())

		require.NoError(t, sess.updateConfiguration(Configuration{Address: []netip.Prefix{v4New}}))
		require.Equal(t, []netip.Prefix{v4New}, client.ActiveAddresses())

		// Full withdrawal clears ActiveAddresses even though UpdateConfiguration is not invoked.
		addrs1, gen1 := client.ActiveAddressesSnapshot()
		require.Equal(t, []netip.Prefix{v4New}, addrs1)
		require.NotZero(t, gen1)
		require.NoError(t, sess.updateConfiguration(Configuration{}))
		require.Empty(t, client.ActiveAddresses())

		// Re-acquiring the SAME address after withdrawal bumps the ownership generation (ABA guard).
		require.NoError(t, sess.updateConfiguration(Configuration{Address: []netip.Prefix{v4New}}))
		addrs2, gen2 := client.ActiveAddressesSnapshot()
		require.Equal(t, []netip.Prefix{v4New}, addrs2)
		require.Greater(t, gen2, gen1)
	})

	t.Run("request_mode_full_withdrawal_and_reassignment", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			Context:     t.Context(),
			Logger:      log.NewNOPFactory().Logger(),
			Mode:        ModeDefault,
			Address:     []netip.Prefix{v4},
			AddressMode: AddressModeRequest,
			Handler:     coldStartTestHandler{},
		})
		require.NoError(t, err)
		require.Empty(t, client.ActiveAddresses())

		serverPipe, clientPipe := net.Pipe()
		defer serverPipe.Close()
		defer clientPipe.Close()
		sess := &clientSession{
			client:      client,
			requestMode: true,
			allowIPv4:   true,
			phase:       negotiationLive,
		}
		sess.session = newSession(t.Context(), clientPipe, sess, func() int { return 0 })
		client.access.Lock()
		client.started = true
		client.current = sess
		client.access.Unlock()

		sess.controlAccess.Lock()
		err = sess.applyRequestedSnapshotLocked([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/32")}, false)
		sess.controlAccess.Unlock()
		require.NoError(t, err)
		require.Equal(t, []netip.Prefix{v4}, client.ActiveAddresses())

		// Server withdraws all addresses -> ActiveAddresses must clear immediately.
		sess.controlAccess.Lock()
		err = sess.applyRequestedSnapshotLocked(nil, false)
		sess.controlAccess.Unlock()
		require.NoError(t, err)
		require.Empty(t, client.ActiveAddresses())

		// Reassignment restores ActiveAddresses.
		sess.controlAccess.Lock()
		err = sess.applyRequestedSnapshotLocked([]netip.Prefix{netip.MustParsePrefix("172.16.3.9/32")}, false)
		sess.controlAccess.Unlock()
		require.NoError(t, err)
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("172.16.3.9/32")}, client.ActiveAddresses())
	})

	t.Run("stale_session_cannot_clear_newer_session_addresses", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			Context: t.Context(),
			Logger:  log.NewNOPFactory().Logger(),
			Mode:    ModeDefault,
			Handler: coldStartTestHandler{},
		})
		require.NoError(t, err)

		s1, c1 := net.Pipe()
		defer s1.Close()
		defer c1.Close()
		oldSess := &clientSession{client: client}
		oldSess.session = newSession(t.Context(), c1, oldSess, func() int { return 0 })

		s2, c2 := net.Pipe()
		defer s2.Close()
		defer c2.Close()
		newSess := &clientSession{client: client}
		newSess.session = newSession(t.Context(), c2, newSess, func() int { return 0 })

		client.access.Lock()
		client.started = true
		client.current = newSess
		client.access.Unlock()

		require.NoError(t, newSess.updateConfiguration(Configuration{Address: []netip.Prefix{v4New}}))
		require.Equal(t, []netip.Prefix{v4New}, client.ActiveAddresses())

		require.NoError(t, oldSess.updateConfiguration(Configuration{}))
		require.Equal(t, []netip.Prefix{v4New}, client.ActiveAddresses(), "stale session withdrawal must not clear live session addresses")
	})

	t.Run("reassignment_clears_old_address_before_update_and_close_prevents_republish", func(t *testing.T) {
		var invalidations atomic.Int32
		handler := &blockingConfigHandler{
			entered: make(chan Configuration, 2),
			release: make(chan struct{}),
		}
		client, err := NewClient(ClientOptions{
			Context:                t.Context(),
			Logger:                 log.NewNOPFactory().Logger(),
			Mode:                   ModeDefault,
			Handler:                handler,
			OnAddressesInvalidated: func() { invalidations.Add(1) },
		})
		require.NoError(t, err)

		sPipe, cPipe := net.Pipe()
		defer sPipe.Close()
		defer cPipe.Close()
		sess := &clientSession{client: client}
		sess.session = newSession(t.Context(), cPipe, sess, func() int { return 0 })
		client.access.Lock()
		client.started = true
		client.current = sess
		client.access.Unlock()

		// Initial assignment of v4 completes normally.
		done1 := make(chan error, 1)
		go func() {
			done1 <- sess.updateConfiguration(Configuration{Address: []netip.Prefix{v4}})
		}()
		select {
		case <-handler.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for first UpdateConfiguration")
		}
		handler.release <- struct{}{}
		require.NoError(t, <-done1)
		require.True(t, client.Ready())
		require.Equal(t, []netip.Prefix{v4}, client.ActiveAddresses())
		require.Zero(t, invalidations.Load(), "initial assignment must not fire invalidation")

		// Reassignment v4 -> v4New blocks inside UpdateConfiguration: BOTH ActiveAddresses
		// AND Ready() must already be revoked before UpdateConfiguration finishes so concurrent
		// WaitReady/dials cannot slip into the device mid-reconfiguration.
		done2 := make(chan error, 1)
		go func() {
			done2 <- sess.updateConfiguration(Configuration{Address: []netip.Prefix{v4New}})
		}()
		select {
		case <-handler.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for second UpdateConfiguration")
		}
		require.Empty(t, client.ActiveAddresses(), "stale address must be revoked before UpdateConfiguration finishes")
		require.False(t, client.Ready(), "client must not report Ready() while address reassignment is in flight")
		require.Equal(t, int32(1), invalidations.Load(), "reassignment must invalidate existing flows before UpdateConfiguration")

		waitCtx, cancelWait := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancelWait()
		require.ErrorIs(t, client.WaitReady(waitCtx), context.DeadlineExceeded, "WaitReady must block while reassignment is in flight")

		// Mark client closed (simulating Client.Close before cancel propagates) while
		// UpdateConfiguration is in flight, then release UpdateConfiguration: new
		// addresses must NOT be republished onto a closed client.
		client.access.Lock()
		client.closed = true
		client.setActiveAddressesLocked(nil)
		client.access.Unlock()

		handler.release <- struct{}{}
		require.NoError(t, <-done2)
		require.Empty(t, client.ActiveAddresses(), "closed client must never republish active addresses")
		require.False(t, client.Ready())
	})
}
