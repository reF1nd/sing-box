package dialer

import (
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"

	"github.com/stretchr/testify/require"
)

type stubNilMonitorNetworkManager struct {
	adapter.NetworkManager
	protectFunc control.Func
}

func (*stubNilMonitorNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (*stubNilMonitorNetworkManager) InterfaceFinder() control.InterfaceFinder      { return nil }
func (*stubNilMonitorNetworkManager) AutoRedirectOutputMark() uint32                { return 0 }
func (m *stubNilMonitorNetworkManager) ProtectFunc() control.Func                   { return m.protectFunc }

func TestDefaultDialerUDPListenerSkipsEgressWithoutMonitor(t *testing.T) {
	d := &DefaultDialer{
		networkManager:     &stubNilMonitorNetworkManager{},
		autoDetectBindFunc: func(string, string, syscall.RawConn) error { return nil },
	}
	ctrl, egressEnabled := d.UDPListenerBaseControl()
	require.NotNil(t, ctrl)
	require.False(t, egressEnabled)
}

func TestDefaultDialerUDPEgressControlExcludesAutoDetectBind(t *testing.T) {
	var baseCalled, protectCalled, autoDetectCalled atomic.Int32
	d := &DefaultDialer{
		udpListener: net.ListenConfig{
			Control: func(string, string, syscall.RawConn) error {
				baseCalled.Add(1)
				return nil
			},
		},
		networkManager: &stubNilMonitorNetworkManager{
			protectFunc: func(string, string, syscall.RawConn) error {
				protectCalled.Add(1)
				return nil
			},
		},
		autoDetectBindFunc: func(string, string, syscall.RawConn) error {
			autoDetectCalled.Add(1)
			return nil
		},
	}

	egressCtrl := d.UDPEgressControl()
	require.NotNil(t, egressCtrl)
	require.NoError(t, egressCtrl("udp4", "127.0.0.1:0", nil))
	require.Equal(t, int32(1), baseCalled.Load())
	require.Equal(t, int32(1), protectCalled.Load())
	require.Zero(t, autoDetectCalled.Load(), "UDPEgressControl must not re-run autoDetectBindFunc after sing-tun binds the member interface")

	baseCtrl, _ := d.UDPListenerBaseControl()
	require.NotNil(t, baseCtrl)
	require.NoError(t, baseCtrl("udp4", "127.0.0.1:0", nil))
	require.Equal(t, int32(1), autoDetectCalled.Load(), "primary UDPListenerBaseControl must still invoke autoDetectBindFunc")

	nilManagerDialer := &DefaultDialer{
		autoDetectBindFunc: func(string, string, syscall.RawConn) error {
			autoDetectCalled.Add(1)
			return nil
		},
	}
	require.Nil(t, nilManagerDialer.UDPEgressControl())
}

type trackingCustomPacketConn struct {
	net.PacketConn
	readFromCalled atomic.Int32
	writeToCalled  atomic.Int32
	closed         atomic.Bool
	closeOrder     *[]string
}

func (c *trackingCustomPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readFromCalled.Add(1)
	return c.PacketConn.ReadFrom(p)
}

func (c *trackingCustomPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeToCalled.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func (c *trackingCustomPacketConn) Close() error {
	c.closed.Store(true)
	if c.closeOrder != nil {
		*c.closeOrder = append(*c.closeOrder, "close")
	}
	return c.PacketConn.Close()
}

func TestWrapUDPPacketConnCleanupPreservesUDPBatchIO(t *testing.T) {
	t.Run("raw_udp_conn_keeps_batch_reader_and_writer", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)

		rawPacketConn := bufio.NewPacketConn(udpConn)
		rawReader, rawReaderOK := bufio.CreatePacketBatchReadWaiter(rawPacketConn)
		rawWriter, rawWriterOK := bufio.CreatePacketBatchWriter(rawPacketConn)

		var cleanupCalls atomic.Int32
		var fdAliveAtCleanup atomic.Bool
		wrapped := WrapUDPPacketConnCleanup(udpConn, func() {
			cleanupCalls.Add(1)
			rawConn, rawErr := udpConn.SyscallConn()
			if rawErr == nil {
				_ = rawConn.Control(func(uintptr) {
					fdAliveAtCleanup.Store(true)
				})
			}
		})

		wrappedPacketConn := bufio.NewPacketConn(wrapped)
		wrappedReader, wrappedReaderOK := bufio.CreatePacketBatchReadWaiter(wrappedPacketConn)
		wrappedWriter, wrappedWriterOK := bufio.CreatePacketBatchWriter(wrappedPacketConn)

		require.Equal(t, rawReaderOK, wrappedReaderOK)
		require.Equal(t, rawWriterOK, wrappedWriterOK)
		if runtime.GOOS == "linux" {
			require.True(t, wrappedReaderOK, "Linux UDP batch read waiter must be preserved")
			require.NotNil(t, wrappedReader)
			require.True(t, wrappedWriterOK, "Linux UDP batch writer must be preserved")
			require.NotNil(t, wrappedWriter)
		}
		_ = rawReader
		_ = rawWriter

		require.NoError(t, wrapped.Close())
		require.NoError(t, wrapped.Close())
		require.Equal(t, int32(1), cleanupCalls.Load())
		require.True(t, fdAliveAtCleanup.Load(), "cleanup must execute before underlying UDP FD closes")
	})

	t.Run("custom_packet_conn_keeps_read_write_and_cleanup_order", func(t *testing.T) {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer peer.Close()

		base, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)

		var order []string
		custom := &trackingCustomPacketConn{
			PacketConn: base,
			closeOrder: &order,
		}
		wrapped := WrapUDPPacketConnCleanup(custom, func() {
			order = append(order, "cleanup")
		})

		n, err := wrapped.WriteTo([]byte("ping"), peer.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, 4, n)
		require.Equal(t, int32(1), custom.writeToCalled.Load())

		buf := make([]byte, 16)
		rn, _, err := peer.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "ping", string(buf[:rn]))

		_, err = peer.WriteTo([]byte("pong"), custom.LocalAddr())
		require.NoError(t, err)
		rn, _, err = wrapped.ReadFrom(buf)
		require.NoError(t, err)
		require.Equal(t, "pong", string(buf[:rn]))
		require.Equal(t, int32(1), custom.readFromCalled.Load())

		require.NoError(t, wrapped.Close())
		require.NoError(t, wrapped.Close())
		require.Equal(t, []string{"cleanup", "close"}, order)
	})
}
