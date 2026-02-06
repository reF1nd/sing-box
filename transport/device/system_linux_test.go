//go:build linux

package device

import (
	"bytes"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type gsoTestNetworkManager struct {
	adapter.NetworkManager
}

func (gsoTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return nil
}

func (gsoTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return nil
}

func TestSystemDeviceBuildTunOptionsGSO(t *testing.T) {
	ctx := service.ContextWith[adapter.NetworkManager](t.Context(), gsoTestNetworkManager{})
	for _, gso := range []bool{false, true} {
		dev := newSystemDevice(Options{
			Context: ctx,
			Logger:  logger.NOP(),
			System:  true,
			GSO:     gso,
			MTU:     1500,
		})
		require.Equal(t, gso, dev.buildTunOptions().GSO)
	}
}

func TestSystemDeviceReadLoopWithoutGSO(t *testing.T) {
	packet := []byte{
		0x45, 0, 0, 28, 0, 1, 0, 0, 64, 17, 0x8e, 0x99,
		192, 0, 2, 1, 198, 51, 100, 2,
		0x12, 0x34, 0x56, 0x78, 0, 8, 0, 0,
	}
	tunDevice := &singleReadTestTUN{t: t, packet: packet}
	dev := newSystemDevice(Options{
		Logger:              logger.NOP(),
		System:              true,
		GSO:                 false,
		MTU:                 1500,
		PacketFrontHeadroom: 16,
		PacketRearHeadroom:  8,
	})
	var received [][]byte
	dev.SetPacketWriter(func(packetBuffers []*buf.Buffer) error {
		for _, packetBuffer := range packetBuffers {
			require.GreaterOrEqual(t, packetBuffer.Start(), 16)
			received = append(received, bytes.Clone(packetBuffer.Bytes()))
		}
		buf.ReleaseMulti(packetBuffers)
		return nil
	})
	dev.readLoop(tunDevice, 1500)
	require.True(t, tunDevice.readCalled)
	require.Equal(t, [][]byte{packet}, received)
}

func TestSystemDeviceReadLoopBatch(t *testing.T) {
	packets := [][]byte{
		{0x45, 1, 2, 3},
		{0x60, 4, 5, 6, 7},
	}
	tunDevice := &batchReadTestTUN{t: t, packets: packets}
	dev := newSystemDevice(Options{
		Logger:              logger.NOP(),
		System:              true,
		GSO:                 true,
		MTU:                 1500,
		PacketFrontHeadroom: 16,
		PacketRearHeadroom:  8,
	})
	var received [][]byte
	dev.SetPacketWriter(func(packetBuffers []*buf.Buffer) error {
		for _, packetBuffer := range packetBuffers {
			require.GreaterOrEqual(t, packetBuffer.Start(), 16)
			received = append(received, bytes.Clone(packetBuffer.Bytes()))
		}
		buf.ReleaseMulti(packetBuffers)
		return nil
	})
	dev.readLoop(tunDevice, 1500)
	require.True(t, tunDevice.batchCalled)
	require.Equal(t, packets, received)
}

type singleReadTestTUN struct {
	tun.LinuxTUN
	t          *testing.T
	packet     []byte
	readCalled bool
}

func (t *singleReadTestTUN) BatchSize() int { return 1 }

func (t *singleReadTestTUN) Read(p []byte) (int, error) {
	if t.readCalled {
		return 0, net.ErrClosed
	}
	t.readCalled = true
	return copy(p[tun.PacketOffset:], t.packet) + tun.PacketOffset, nil
}

func (t *singleReadTestTUN) BatchRead([][]byte, int, []int) (int, error) {
	t.t.Fatal("BatchRead must not be called when BatchSize is 1")
	return 0, nil
}

type batchReadTestTUN struct {
	tun.LinuxTUN
	t           *testing.T
	packets     [][]byte
	batchCalled bool
}

func (t *batchReadTestTUN) BatchSize() int { return len(t.packets) }

func (t *batchReadTestTUN) Read([]byte) (int, error) {
	t.t.Fatal("Read must not be called when BatchSize > 1")
	return 0, nil
}

func (t *batchReadTestTUN) BatchRead(buffers [][]byte, offset int, sizes []int) (int, error) {
	if t.batchCalled {
		return 0, net.ErrClosed
	}
	t.batchCalled = true
	for i, packet := range t.packets {
		sizes[i] = copy(buffers[i][offset:], packet)
	}
	return len(t.packets), nil
}
