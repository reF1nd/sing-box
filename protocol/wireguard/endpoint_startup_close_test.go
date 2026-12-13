package wireguard

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestEndpointCloseDuringColdStartDoesNotLeaveStartedTrue(t *testing.T) {
	startEntered := make(chan struct{})
	startResume := make(chan struct{})

	ep := &Endpoint{
		ctx:                  t.Context(),
		logger:               logger.NOP(),
		localAddressSnapshot: endpoint.BuildLocalAddresses([]netip.Prefix{netip.MustParsePrefix("172.16.3.2/24")}, false),
		startup:              endpoint.NewStartupCoordinator("wg-close-race"),
		startupGraph:         endpoint.NewStartupGraph(),
		testStartDevice: func(*adapter.Scope) error {
			close(startEntered)
			<-startResume
			return nil
		},
	}

	parentScope := adapter.NewScope(t.Context(), logger.NOP())
	ep.startup.Initialize(parentScope, logger.NOP(), true, func() {
		ep.bindAccess.Lock()
		ep.started.Store(false)
		ep.bindAccess.Unlock()
	})

	startDone := make(chan error, 1)
	go func() {
		startDone <- ep.ensureStarted(t.Context())
	}()

	select {
	case <-startEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for StartDevice to enter")
	}

	// Close parentScope while StartDevice is still running; onClose runs before StartDevice returns.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- parentScope.Close()
	}()
	// Wait until Close has transitioned the coordinator to closed and is awaiting starter exit.
	require.Eventually(t, func() bool {
		return ep.startup.Closed()
	}, 2*time.Second, time.Millisecond)

	// Allow StartDevice to succeed after onClose already ran.
	close(startResume)

	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for parentScope.Close")
	}
	select {
	case err := <-startDone:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ensureStarted")
	}

	require.False(t, ep.started.Load(), "started flag must stay false after close during cold start")
	require.False(t, ep.isStarted(), "isStarted must be false after close during cold start")
	require.Empty(t, ep.LocalAddresses().Addresses, "LocalAddresses must be empty after close during cold start")
	require.ErrorContains(t, ep.WritePackets(nil), "not ready")
}

func TestWireGuardPeerCycleErrorIsolationAndExpiry(t *testing.T) {
	ep := &Endpoint{
		ctx:           t.Context(),
		logger:        logger.NOP(),
		udpDialer:     &dialer.DefaultDialer{},
		hasDomainPeer: true,
		cycleUpdated:  make(chan struct{}),
		peers: []peerConfig{
			{tag: "ip-peer", address: M.ParseSocksaddrHostPort("198.51.100.1", 51820)},
			{tag: "domain-peer-a", address: M.ParseSocksaddrHostPort("peer-a.example", 51820)},
			{tag: "domain-peer-b", address: M.ParseSocksaddrHostPort("peer-b.example", 51820)},
		},
	}

	// Peer A records a startup cycle error.
	ep.setPeerCycleError("peer-a.example", endpoint.ErrCircularStartupDependency)

	// Primary IP peer and Peer B must NOT be poisoned by Peer A's cycle error.
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), ep.targetPeerDomain(M.ParseSocksaddr("1.1.1.1:443"))))
	watchCtx, cleanup, err := ep.withCycleWatchForDomain(t.Context(), "")
	require.NoError(t, err)
	require.NoError(t, watchCtx.Err())
	cleanup()
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), "peer-b.example"))

	// Peer A sees its own cycle error immediately.
	require.ErrorIs(t, ep.currentCycleErrorForDomain(t.Context(), "peer-a.example"), endpoint.ErrCircularStartupDependency)
	_, _, err = ep.withCycleWatchForDomain(t.Context(), "peer-a.example")
	require.ErrorIs(t, err, endpoint.ErrCircularStartupDependency)

	// Peer B succeeding must NOT clear Peer A's error.
	ep.clearPeerCycleError("peer-b.example")
	require.ErrorIs(t, ep.currentCycleErrorForDomain(t.Context(), "peer-a.example"), endpoint.ErrCircularStartupDependency)

	// Peer A's own successful lookup clears its error.
	ep.clearPeerCycleError("peer-a.example")
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), "peer-a.example"))

	// TTL expiry clears stale peer errors even without a successful lookup.
	ep.cycleAccess.Lock()
	ep.peerCycleErrors["peer-a.example"] = wireGuardCycleError{
		err: endpoint.ErrCircularStartupDependency,
		at:  time.Now().Add(-wireGuardCycleErrorTTL - time.Second),
	}
	ep.cycleAccess.Unlock()
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), "peer-a.example"))

	// Shared underlay error (detour mode) affects all peers until cleared or expired.
	ep.udpDialer = nil
	ep.setUnderlayCycleError(endpoint.ErrCircularStartupDependency)
	require.ErrorIs(t, ep.currentCycleErrorForDomain(t.Context(), ""), endpoint.ErrCircularStartupDependency)
	require.ErrorIs(t, ep.currentCycleErrorForDomain(t.Context(), "peer-b.example"), endpoint.ErrCircularStartupDependency)
	ep.setUnderlayCycleError(nil)
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), ""))
	require.NoError(t, ep.currentCycleErrorForDomain(t.Context(), "peer-b.example"))
}
