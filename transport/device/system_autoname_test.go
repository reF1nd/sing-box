package device

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutoInterfaceNameReservationAcrossReconfigureAndClose(t *testing.T) {
	// Simulate dynamic client A owning an auto-allocated name whose OS TUN is
	// temporarily closed during UpdateConfiguration reconfiguration: a second
	// auto-named endpoint B must not steal A's name until A releases it on Close.
	autoInterfaceNameAccess.Lock()
	nameA := reserveAutoInterfaceNameLocked("masquetest")
	nameB := reserveAutoInterfaceNameLocked("masquetest")
	autoInterfaceNameAccess.Unlock()
	t.Cleanup(func() {
		releaseAutoInterfaceName(nameA)
		releaseAutoInterfaceName(nameB)
	})

	require.NotEmpty(t, nameA)
	require.NotEmpty(t, nameB)
	require.NotEqual(t, nameA, nameB, "second auto-named device must not steal a reserved name during reconfiguration")

	// Releasing A's reservation on Close makes nameA eligible again while B remains reserved.
	releaseAutoInterfaceName(nameA)
	autoInterfaceNameAccess.Lock()
	nameC := reserveAutoInterfaceNameLocked("masquetest")
	autoInterfaceNameAccess.Unlock()
	t.Cleanup(func() {
		releaseAutoInterfaceName(nameC)
	})

	require.Equal(t, nameA, nameC, "released auto name should become reusable after Close")
	require.NotEqual(t, nameB, nameC)
}
