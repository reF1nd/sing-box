package wireguard

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing/common/logger"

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
		testStartDevice: func() error {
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
