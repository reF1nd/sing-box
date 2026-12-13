//go:build linux

package udpio

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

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
