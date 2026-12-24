//go:build linux

package udpio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

func TestWriteMMsgBatchErrorBoundaries(t *testing.T) {
	messages := make([]mmsghdr, 5)
	for index := range messages {
		messages[index].msgLen = uint32(index)
	}
	pending := messages
	var drops DatagramWriteDrops
	step := 0
	send := func(_ int, current []mmsghdr, _ int) (int, syscall.Errno) {
		t.Helper()
		want := []uint32{0, 1, 2, 2, 3, 4}
		if current[0].msgLen != want[step] {
			t.Fatalf("step %d replayed or skipped a packet: got %d want %d", step, current[0].msgLen, want[step])
		}
		step++
		switch step {
		case 1:
			return 1, 0 // successful prefix
		case 2:
			return 0, syscall.ENOBUFS
		case 3:
			return 0, syscall.EAGAIN
		case 4:
			return 0, syscall.EMSGSIZE
		case 5:
			return 0, syscall.ENOMEM
		default:
			return 1, 0
		}
	}
	if errno, done := writeMMsgBatch(-1, &pending, &drops, send); errno != 0 || done || len(pending) != 3 {
		t.Fatalf("EAGAIN did not retain the unsent suffix: errno=%v done=%t pending=%d", errno, done, len(pending))
	}
	if errno, done := writeMMsgBatch(-1, &pending, &drops, send); errno != 0 || !done || len(pending) != 0 {
		t.Fatalf("batch continuation failed: errno=%v done=%t pending=%d", errno, done, len(pending))
	}
	if drops.Busy != 2 || drops.TooLarge != 1 {
		t.Fatalf("incorrect per-packet accounting: %+v", drops)
	}
	pending = messages
	step = 0
	if errno, done := writeMMsgBatch(-1, &pending, &drops, func(_ int, current []mmsghdr, _ int) (int, syscall.Errno) {
		if len(current) == len(messages) {
			return 2, syscall.ENOBUFS
		}
		if len(current) != len(messages)-3 {
			t.Fatal("successful prefix was not removed before classifying the error")
		}
		return len(current), 0
	}); errno != 0 || !done || len(pending) != 0 {
		t.Fatalf("partial send progress was lost: errno=%v done=%t pending=%d", errno, done, len(pending))
	}

	pending = messages
	if errno, done := writeMMsgBatch(-1, &pending, &drops, func(int, []mmsghdr, int) (int, syscall.Errno) {
		return 0, syscall.EBADF
	}); errno != syscall.EBADF || !done || len(pending) != len(messages) {
		t.Fatal("fatal error was treated as packet loss")
	}
}

func TestUDPBatchOversizedDatagramIsolation(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			local := M.ParseSocksaddr(address)
			network := "udp4"
			if local.Addr.Is6() {
				network = "udp6"
			}
			receiver, err := net.ListenUDP(network, local.UDPAddr())
			if err != nil {
				if local.Addr.Is6() {
					t.Skipf("IPv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer receiver.Close()
			sender, err := net.ListenUDP(network, local.UDPAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			writer, ok := NewOOBPacketBatchWriter(sender, local.Addr.Is6())
			if !ok {
				t.Fatal("batch writer unavailable")
			}
			destination := M.SocksaddrFromNet(receiver.LocalAddr())
			buffers := []*buf.Buffer{
				buf.As([]byte("first")).ToOwned(),
				buf.NewSize(70000),
				buf.As([]byte("last")).ToOwned(),
			}
			buffers[1].Extend(70000)
			err = writer.WritePacketBatch(buffers, []M.Socksaddr{destination, destination, destination})
			var drops *DatagramWriteDrops
			if !errors.As(err, &drops) || drops.TooLarge != 1 || drops.Busy != 0 {
				t.Fatalf("oversized packet result = %v", err)
			}
			for _, buffer := range buffers {
				if buffer.Cap() != 0 {
					t.Fatal("batch did not release an owned buffer")
				}
			}
			_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
			var payload [32]byte
			for _, expected := range []string{"first", "last"} {
				n, _, readErr := receiver.ReadFromUDPAddrPort(payload[:])
				if readErr != nil || string(payload[:n]) != expected {
					t.Fatalf("valid sibling lost or duplicated: got %q err=%v want=%q", payload[:n], readErr, expected)
				}
			}
			if err = writer.WritePacketBatch([]*buf.Buffer{buf.As([]byte("next")).ToOwned()}, []M.Socksaddr{destination}); err != nil {
				t.Fatal(err)
			}
			n, _, err := receiver.ReadFromUDPAddrPort(payload[:])
			if err != nil || string(payload[:n]) != "next" {
				t.Fatalf("socket did not survive oversized packet: %q %v", payload[:n], err)
			}
		})
	}
}

func TestDatagramDropReportDoesNotHideFatalSibling(t *testing.T) {
	err := errors.Join(DatagramWriteResult(syscall.EMSGSIZE), net.ErrClosed)
	if N.IsPacketTooBig(err) || !errors.Is(err, net.ErrClosed) {
		t.Fatal("sing could ignore a fatal sibling as an oversized datagram")
	}
	if DatagramWriteResult(syscall.EAGAIN) != syscall.EAGAIN {
		t.Fatal("EAGAIN must remain owned by netpoll")
	}
}

func TestUDPGSOGroupingKeepsDatagramProgress(t *testing.T) {
	messages, iovecs := testGSOMessages()
	var offload datagramBatchOffload
	sent, errno := offload.sendWith(-1, messages, 0, func(_ int, groups []mmsghdr, _ int) (int, syscall.Errno) {
		if len(groups) != 2 || groups[0].msgHdr.Iovlen != 3 || groups[0].msgHdr.Controllen == 0 || groups[1].msgHdr.Iovlen != 1 {
			t.Fatalf("incorrect GSO grouping: %+v", groups)
		}
		return 1, 0
	})
	if errno != 0 || sent != 3 {
		t.Fatalf("partial GSO success was not translated to original datagrams: sent=%d errno=%v", sent, errno)
	}
	if messages[0].msgHdr.Controllen != 0 || messages[0].msgHdr.Iovlen != 1 || &iovecs[0] != messages[0].msgHdr.Iov {
		t.Fatal("offload mutated the original unsent batch")
	}
	offload.reset()
	for _, message := range offload.messages {
		if message.msgHdr.Iov != nil || message.msgHdr.Control != nil {
			t.Fatal("offload retained packet pointers after reset")
		}
	}
}

func TestUDPGSOGroupingPreservesIdenticalAncillaryData(t *testing.T) {
	messages, iovecs := testGSOMessages()
	for index := range iovecs {
		iovecs[index].SetLen(512)
	}
	controls := [][]byte{
		testPacketInfoControl(1),
		testPacketInfoControl(1),
		testPacketInfoControl(2),
		testPacketInfoControl(2),
	}
	for index := range messages {
		messages[index].msgHdr.Control = &controls[index][0]
		messages[index].msgHdr.SetControllen(len(controls[index]))
	}
	var offload datagramBatchOffload
	sent, errno := offload.sendWith(-1, messages, 0, func(_ int, groups []mmsghdr, _ int) (int, syscall.Errno) {
		if len(groups) != 2 {
			t.Fatalf("got %d groups, want two source-address groups", len(groups))
		}
		for index, start := range []int{0, 2} {
			group := groups[index].msgHdr
			if group.Iovlen != 2 {
				t.Fatalf("group %d has %d iovecs, want 2", index, group.Iovlen)
			}
			wantControl := controls[start]
			gotControl := unsafe.Slice(group.Control, int(group.Controllen))
			if len(gotControl) != len(wantControl)+unix.CmsgSpace(2) || !bytes.Equal(gotControl[:len(wantControl)], wantControl) {
				t.Fatalf("group %d did not preserve packet-info control data", index)
			}
			segment := gotControl[len(wantControl):]
			segmentHeader := (*unix.Cmsghdr)(unsafe.Pointer(&segment[0]))
			if segmentHeader.Level != unix.IPPROTO_UDP || segmentHeader.Type != unix.UDP_SEGMENT ||
				binary.NativeEndian.Uint16(segment[unix.CmsgLen(0):]) != 512 {
				t.Fatalf("group %d has invalid UDP_SEGMENT control", index)
			}
		}
		return len(groups), 0
	})
	if errno != 0 || sent != len(messages) {
		t.Fatalf("send progress = %d, errno=%v; want %d datagrams", sent, errno, len(messages))
	}
	for index := range messages {
		if messages[index].msgHdr.Control != &controls[index][0] || messages[index].msgHdr.Controllen != uint64(len(controls[index])) ||
			messages[index].msgHdr.Iov != &iovecs[index] || messages[index].msgHdr.Iovlen != 1 {
			t.Fatalf("offload mutated original message %d", index)
		}
	}
}

func TestUDPGSOLeavesOversizedAncillaryDataUngrouped(t *testing.T) {
	messages, _ := testGSOMessages()
	control := make([]byte, offloadControlSpace)
	for index := range messages {
		messages[index].msgHdr.Control = &control[0]
		messages[index].msgHdr.SetControllen(len(control))
	}
	var offload datagramBatchOffload
	_, errno := offload.sendWith(-1, messages, 0, func(_ int, pending []mmsghdr, _ int) (int, syscall.Errno) {
		if len(pending) != len(messages) {
			t.Fatal("oversized control data was grouped")
		}
		for _, message := range pending {
			if message.msgHdr.Iovlen != 1 || message.msgHdr.Controllen != uint64(len(control)) {
				t.Fatal("oversized control data was changed")
			}
		}
		return len(pending), 0
	})
	if errno != 0 {
		t.Fatalf("send error = %v", errno)
	}
}

func TestUDPGSOAcceptsAlignedIPv6AncillaryData(t *testing.T) {
	control := make([]byte, unix.CmsgSpace(20))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.Level = unix.IPPROTO_IPV6
	header.Type = unix.IPV6_PKTINFO
	header.SetLen(unix.CmsgLen(20))
	if len(control)%unix.CmsgSpace(0) == 0 {
		t.Fatal("test control data must exercise a non-header-sized cmsg alignment")
	}
	if !validMessageControl(control) {
		t.Fatal("valid IPv6 packet-info control was rejected")
	}
	messages, iovecs := testGSOMessages()
	for index := range iovecs {
		iovecs[index].SetLen(512)
		messages[index].msgHdr.Control = &control[0]
		messages[index].msgHdr.SetControllen(len(control))
	}
	var offload datagramBatchOffload
	_, errno := offload.sendWith(-1, messages, 0, func(_ int, groups []mmsghdr, _ int) (int, syscall.Errno) {
		if len(groups) != 1 || groups[0].msgHdr.Iovlen != uint64(len(messages)) {
			t.Fatalf("IPv6 packet-info messages were not grouped: %d groups", len(groups))
		}
		return len(groups), 0
	})
	if errno != 0 {
		t.Fatalf("send error = %v", errno)
	}
}

// The kernel must accept IP_PKTINFO and UDP_SEGMENT together and deliver
// each original datagram with the selected source address.
func TestOOBBatchWriterSegmentsRepliesWithSourceControl(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	writer, created := NewOOBPacketBatchWriter(sender, false)
	if !created {
		t.Skip("OOB batch writer unavailable")
	}
	source := unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: [4]byte{127, 0, 0, 2}})
	destination := M.SocksaddrFromNet(receiver.LocalAddr())
	sizes := []int{100, 100, 100, 40}
	buffers := make([]*buf.Buffer, len(sizes))
	oobs := make([][]byte, len(sizes))
	destinations := make([]M.Socksaddr, len(sizes))
	for index, size := range sizes {
		buffers[index] = buf.As(bytes.Repeat([]byte{byte('a' + index)}, size)).ToOwned()
		oobs[index] = source
		destinations[index] = destination
	}
	if err = writer.WriteOOBPacketBatch(buffers, oobs, destinations); err != nil {
		t.Fatal(err)
	}
	if writer.(*oobPacketBatchWriter).offload.disabled {
		t.Fatal("kernel refused UDP_SEGMENT with IP_PKTINFO; fallback hid a missing fast path")
	}
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 2048)
	for index, size := range sizes {
		n, from, readErr := receiver.ReadFromUDPAddrPort(packet)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if n != size || packet[0] != byte('a'+index) || from.Addr() != netip.MustParseAddr("127.0.0.2") {
			t.Fatalf("datagram %d: %d bytes %q from %v", index, n, packet[0], from)
		}
	}
}

func testPacketInfoControl(addressByte byte) []byte {
	control := make([]byte, unix.CmsgSpace(12))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.Level = unix.IPPROTO_IP
	header.Type = unix.IP_PKTINFO
	header.SetLen(unix.CmsgLen(12))
	control[unix.CmsgLen(0)] = addressByte
	return control
}

func TestUDPGSOFallbackKeepsUnsentDatagrams(t *testing.T) {
	for _, failure := range []syscall.Errno{syscall.ENOBUFS, syscall.ENOMEM, syscall.EMSGSIZE, syscall.EOPNOTSUPP} {
		t.Run(failure.Error(), func(t *testing.T) {
			messages, _ := testGSOMessages()
			var offload datagramBatchOffload
			calls := 0
			sent, errno := offload.sendWith(-1, messages, 0, func(_ int, pending []mmsghdr, _ int) (int, syscall.Errno) {
				calls++
				if calls == 1 {
					if pending[0].msgHdr.Controllen == 0 {
						t.Fatal("first send did not use GSO")
					}
					return 0, failure
				}
				if len(pending) != len(messages) || pending[0].msgHdr.Controllen != 0 || pending[0].msgHdr.Iovlen != 1 {
					t.Fatal("fallback did not preserve the original unsent datagrams")
				}
				return 1, 0
			})
			if errno != 0 || sent != 1 || calls != 2 {
				t.Fatalf("bad fallback progress: sent=%d errno=%v calls=%d", sent, errno, calls)
			}
			if offload.disabled != (failure == syscall.EOPNOTSUPP) {
				t.Fatal("transient congestion or one oversized datagram disabled GSO")
			}
		})
	}
}

func testGSOMessages() ([]mmsghdr, []unix.Iovec) {
	messages := make([]mmsghdr, 4)
	iovecs := make([]unix.Iovec, 4)
	for index, size := range []int{512, 512, 256, 512} {
		iovecs[index].SetLen(size)
		messages[index].msgHdr.Iov = &iovecs[index]
		messages[index].msgHdr.SetIovlen(1)
	}
	return messages, iovecs
}
