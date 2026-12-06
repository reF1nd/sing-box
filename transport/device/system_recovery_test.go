package device

import (
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

func TestSystemDeviceUpdateConfigurationRetriesStartAfterFailedReconfigure(t *testing.T) {
	// Before Start() has succeeded (started == false), UpdateConfiguration with device == nil
	// stores the configuration and returns nil so Endpoint.UpdateConfiguration can call Start().
	unstarted, err := newSystemDevice(Options{
		Context: t.Context(),
		Logger:  log.NewNOPFactory().Logger(),
		MTU:     1280,
	})
	require.NoError(t, err)
	addr1 := netip.MustParsePrefix("10.80.1.2/32")
	require.NoError(t, unstarted.UpdateConfiguration(Configuration{
		MTU:     1280,
		Address: []netip.Prefix{addr1},
	}))
	v4, _ := unstarted.PortAddresses()
	require.Equal(t, addr1.Addr(), v4)

	// Once started == true, if a previous reconfiguration closed the TUN and failed to recreate it
	// (leaving device == nil), a subsequent UpdateConfiguration must attempt startLocked() instead
	// of silently returning nil and publishing a fake ready state.
	failedReconfig, err := newSystemDevice(Options{
		Context: t.Context(),
		Logger:  log.NewNOPFactory().Logger(),
		MTU:     1280,
	})
	require.NoError(t, err)
	failedReconfig.started = true
	failedReconfig.closed = true // forces startLocked() to fail deterministically without touching host TUN
	err = failedReconfig.UpdateConfiguration(Configuration{
		MTU:     1280,
		Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.3/32")},
	})
	require.ErrorIs(t, err, net.ErrClosed, "started systemDevice with nil device must invoke startLocked on UpdateConfiguration")
}

func TestSystemStackDeviceStartDoesNotRestartStackOnRepeatedSystemFailure(t *testing.T) {
	dev, err := newSystemStackDevice(Options{
		Context: t.Context(),
		Logger:  log.NewNOPFactory().Logger(),
		MTU:     1280,
		Configuration: Configuration{
			MTU:     1280,
			Address: []netip.Prefix{netip.MustParsePrefix("10.80.1.5/32")},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = dev.Close() })
	dev.SetPacketWriter(func(buffers []*buf.Buffer) error {
		buf.ReleaseMulti(buffers)
		return nil
	})
	// Force systemDevice.Start() to fail deterministically without touching host TUN.
	dev.systemDevice.closed = true

	err = dev.Start()
	require.ErrorIs(t, err, net.ErrClosed)
	require.True(t, dev.stackStarted)
	firstStack := dev.stackDevice.stack
	require.NotNil(t, firstStack)

	// Second Start() attempt must NOT recreate stackDevice.stack (which would leak the first stack/poller).
	err = dev.Start()
	require.ErrorIs(t, err, net.ErrClosed)
	require.Same(t, firstStack, dev.stackDevice.stack, "stackDevice must not be restarted when systemDevice.Start fails repeatedly")
}
