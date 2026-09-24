package dialer

import (
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type stubNilMonitorNetworkManager struct {
	adapter.NetworkManager
}

func (*stubNilMonitorNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (*stubNilMonitorNetworkManager) InterfaceFinder() control.InterfaceFinder      { return nil }
func (*stubNilMonitorNetworkManager) AutoRedirectOutputMark() uint32                { return 0 }

func TestDefaultDialerListenUDPSkipsEgressWithoutMonitor(t *testing.T) {
	d := &DefaultDialer{
		networkManager:     &stubNilMonitorNetworkManager{},
		autoDetectBindFunc: func(string, string, syscall.RawConn) error { return nil },
	}
	pc, err := d.ListenUDP(t.Context(), logger.NOP(), "udp4", netip.MustParseAddrPort("127.0.0.1:0"))
	require.NoError(t, err)
	require.NoError(t, pc.Close())

	stop := d.WatchUDPEgress("udp4", logger.NOP(), func(netip.Prefix, control.Func) (func(), error) {
		t.Fatal("unexpected egress watch callback when InterfaceMonitor is nil")
		return nil, nil
	})
	require.Nil(t, stop)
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

	t.Run("udp_egress_conn_keeps_batch_reader_and_writer", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)

		egressConn := tun.NewUDPEgressConn(udpConn, tun.UDPEgressOptions{
			Logger:  logger.NOP(),
			Network: "udp4",
		})
		rawPacketConn := bufio.NewPacketConn(egressConn)
		_, rawReaderOK := bufio.CreatePacketBatchReadWaiter(rawPacketConn)
		_, rawWriterOK := bufio.CreatePacketBatchWriter(rawPacketConn)

		var cleanupCalls atomic.Int32
		var fdAliveAtCleanup atomic.Bool
		wrapped := WrapUDPPacketConnCleanup(egressConn, func() {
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

		require.True(t, rawReaderOK)
		require.True(t, rawWriterOK)
		require.True(t, wrappedReaderOK, "UDPEgressConn batch read waiter must be preserved")
		require.NotNil(t, wrappedReader)
		require.True(t, wrappedWriterOK, "UDPEgressConn batch writer must be preserved")
		require.NotNil(t, wrappedWriter)

		require.NoError(t, wrapped.Close())
		require.NoError(t, wrapped.Close())
		require.Equal(t, int32(1), cleanupCalls.Load())
		require.True(t, fdAliveAtCleanup.Load(), "cleanup must execute before underlying UDP FD closes")
	})

	t.Run("udp_conn_without_gso_keeps_batch_io_and_disable_gso", func(t *testing.T) {
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)

		noGSOConn := bufio.NewUDPConnWithoutGSO(udpConn)
		rawPacketConn := bufio.NewPacketConn(noGSOConn)
		_, rawReaderOK := bufio.CreatePacketBatchReadWaiter(rawPacketConn)
		_, rawWriterOK := bufio.CreatePacketBatchWriter(rawPacketConn)

		var cleanupCalls atomic.Int32
		var fdAliveAtCleanup atomic.Bool
		wrapped := WrapUDPPacketConnCleanup(noGSOConn, func() {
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

		require.True(t, N.IsGSODisabled(wrapped), "DisableGSO policy must remain visible through cleanup wrapper")
		require.True(t, N.IsGSODisabled(wrappedPacketConn), "DisableGSO policy must remain visible after bufio.NewPacketConn")
		require.Equal(t, rawReaderOK, wrappedReaderOK)
		require.Equal(t, rawWriterOK, wrappedWriterOK)
		if runtime.GOOS == "linux" {
			require.True(t, wrappedReaderOK, "Linux UDP batch read waiter must be preserved when udp_gso is disabled")
			require.NotNil(t, wrappedReader)
			require.True(t, wrappedWriterOK, "Linux UDP batch writer must be preserved when udp_gso is disabled")
			require.NotNil(t, wrappedWriter)
		}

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
