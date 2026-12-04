package device

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAutoInterfaceNameReservationAcrossReconfigureAndClose(t *testing.T) {
	// Simulate dynamic client A owning an auto-allocated name whose OS TUN is
	// temporarily closed during UpdateConfiguration reconfiguration: a second
	// auto-named endpoint B must not steal A's name until A releases it on Close.
	autoNameAccess.Lock()
	var nameA, nameB string
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		require.Empty(t, reserveAutoInterfaceNameLocked("masquetest"))
		nameA = reserveAutoInterfaceNameFromCandidateLocked("masquetest", "masquetest0")
		nameB = reserveAutoInterfaceNameFromCandidateLocked("masquetest", "masquetest0")
	} else {
		nameA = reserveAutoInterfaceNameLocked("masquetest")
		nameB = reserveAutoInterfaceNameLocked("masquetest")
	}
	autoNameAccess.Unlock()
	t.Cleanup(func() {
		ReleaseAutoInterfaceName(nameA)
		ReleaseAutoInterfaceName(nameB)
	})

	require.NotEmpty(t, nameA)
	require.NotEmpty(t, nameB)
	require.NotEqual(t, nameA, nameB, "second auto-named device must not steal a reserved name during reconfiguration")

	// Releasing A's reservation on Close makes nameA eligible again while B remains reserved.
	ReleaseAutoInterfaceName(nameA)
	autoNameAccess.Lock()
	var nameC string
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		nameC = reserveAutoInterfaceNameFromCandidateLocked("masquetest", "masquetest0")
	} else {
		nameC = reserveAutoInterfaceNameLocked("masquetest")
	}
	autoNameAccess.Unlock()
	t.Cleanup(func() {
		ReleaseAutoInterfaceName(nameC)
	})

	require.Equal(t, nameA, nameC, "released auto name should become reusable after Close")
	require.NotEqual(t, nameB, nameC)
}
