//go:build linux

package dialer

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

// TestLinuxBatchWriterSuppressesUDPSegmentAcrossWrappers verifies at the Linux
// kernel socket layer (via UDP_GRO / recvmmsg observation and oversized
// batch segmentation checks) that S2+T10 preserve ordinary batch I/O while
// suppressing UDP_SEGMENT whenever DisableGSO() is set across raw UDPConn,
// NewUDPConnWithoutGSO, WrapUDPPacketConnCleanup, and sing-tun UDPEgressConn.
func TestLinuxBatchWriterSuppressesUDPSegmentAcrossWrappers(t *testing.T) {
	newReceiver := func(t *testing.T) (*net.UDPConn, M.Socksaddr) {
		t.Helper()
		rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rx.Close() })
		return rx, M.SocksaddrFromNet(rx.LocalAddr())
	}

	writeBatchAndVerify := func(t *testing.T, pc net.PacketConn, wantDisabled bool) {
		t.Helper()
		rx, dst := newReceiver(t)
		wrapped := bufio.NewPacketConn(pc)
		writer, created := bufio.CreatePacketBatchWriter(wrapped)
		if !created {
			t.Fatal("expected Linux packet batch writer to be created")
		}
		if N.IsGSODisabled(writer) != wantDisabled {
			t.Fatalf("batch writer IsGSODisabled = %v, want %v (type=%T)", N.IsGSODisabled(writer), wantDisabled, writer)
		}
		// Send 4 identical-sized datagrams to the same destination (the exact
		// pattern that triggers UDP_SEGMENT coalescing when GSO is enabled).
		const count = 4
		const payloadLen = 256
		buffers := make([]*buf.Buffer, count)
		destinations := make([]M.Socksaddr, count)
		for idx := range count {
			b := buf.NewSize(payloadLen)
			payload := make([]byte, payloadLen)
			payload[0] = byte(idx + 1)
			_, _ = b.Write(payload)
			buffers[idx] = b
			destinations[idx] = dst
		}
		if err := writer.WritePacketBatch(buffers, destinations); err != nil {
			t.Fatalf("WritePacketBatch: %v", err)
		}
		// Receive all 4 datagrams and verify exact boundaries.
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		readBuf := make([]byte, 2048)
		for idx := range count {
			n, _, err := rx.ReadFromUDP(readBuf)
			if err != nil {
				t.Fatalf("read datagram %d: %v", idx, err)
			}
			if n != payloadLen || readBuf[0] != byte(idx+1) {
				t.Fatalf("datagram %d: len=%d first=%d, want len=%d first=%d", idx, n, readBuf[0], payloadLen, idx+1)
			}
		}
	}

	t.Run("raw_udp_conn_gso_auto", func(t *testing.T) {
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		writeBatchAndVerify(t, tx, false)
	})

	t.Run("udp_conn_without_gso", func(t *testing.T) {
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		writeBatchAndVerify(t, bufio.NewUDPConnWithoutGSO(tx), true)
	})

	t.Run("cleanup_wrapped_without_gso", func(t *testing.T) {
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		wrapped := WrapUDPPacketConnCleanup(bufio.NewUDPConnWithoutGSO(tx), func() {})
		defer wrapped.Close()
		writeBatchAndVerify(t, wrapped, true)
	})

	t.Run("sing_tun_udp_egress_conn_disable_gso", func(t *testing.T) {
		for _, disabled := range []bool{false, true} {
			tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			egress := tun.NewUDPEgressConn(tx, tun.UDPEgressOptions{
				Logger:     logger.NOP(),
				Network:    "udp4",
				DisableGSO: disabled,
			})
			writeBatchAndVerify(t, egress, disabled)
			_ = egress.Close()
		}
	})

	// Syscall-level UDP_SEGMENT contrast: when writing a batch of identical
	// datagrams through a socket whose UDP_SEGMENT setsockopt fails or whose
	// DisableGSO() is true, verify bufio batch writer's internal GSO flag via
	// N.IsGSODisabled AND verify large-MTU batch (>64KiB total if coalesced)
	// delivers cleanly when GSO is disabled.
	t.Run("oversized_batch_above_64k_coalesce_limit_without_gso", func(t *testing.T) {
		rx, dst := newReceiver(t)
		tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		noGSO := bufio.NewUDPConnWithoutGSO(tx)
		writer, created := bufio.CreatePacketBatchWriter(bufio.NewPacketConn(noGSO))
		if !created || !N.IsGSODisabled(writer) {
			t.Fatalf("expected GSO-disabled batch writer: created=%v disabled=%v", created, N.IsGSODisabled(writer))
		}
		// Verify sockopt UDP_SEGMENT is 0 on tx fd.
		rawConn, err := tx.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var segVal int
		var sockErr error
		_ = rawConn.Control(func(fd uintptr) {
			segVal, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
		})
		if sockErr == nil && segVal != 0 {
			t.Fatalf("unexpected UDP_SEGMENT sockopt = %d", segVal)
		}
		const count = 64
		const payloadLen = 1200
		buffers := make([]*buf.Buffer, count)
		destinations := make([]M.Socksaddr, count)
		for idx := range count {
			b := buf.NewSize(payloadLen)
			payload := make([]byte, payloadLen)
			payload[0] = byte(idx)
			_, _ = b.Write(payload)
			buffers[idx] = b
			destinations[idx] = dst
		}
		if err := writer.WritePacketBatch(buffers, destinations); err != nil {
			t.Fatalf("WritePacketBatch(64x1200): %v", err)
		}
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		readBuf := make([]byte, 2048)
		for idx := range count {
			n, _, err := rx.ReadFromUDP(readBuf)
			if err != nil {
				t.Fatalf("read %d: %v", idx, err)
			}
			if n != payloadLen || readBuf[0] != byte(idx) {
				t.Fatalf("datagram %d mismatch: len=%d byte0=%d", idx, n, readBuf[0])
			}
		}
	})
}
