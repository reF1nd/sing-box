//go:build linux

package udpio

import (
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

func TestMMsgHdrABI(t *testing.T) {
	var header mmsghdr
	messageHeaderSize := unsafe.Sizeof(header.msgHdr)
	if offset := unsafe.Offsetof(header.msgLen); offset != messageHeaderSize {
		t.Fatalf("mmsghdr.msgLen offset=%d, want %d", offset, messageHeaderSize)
	}
	alignment := unsafe.Alignof(header.msgHdr)
	expectedSize := messageHeaderSize + unsafe.Sizeof(header.msgLen)
	expectedSize = (expectedSize + alignment - 1) &^ (alignment - 1)
	if size := unsafe.Sizeof(header); size != expectedSize {
		t.Fatalf("mmsghdr size=%d, want %d", size, expectedSize)
	}
}

func TestOOBPacketBatchReadWriteIPv4(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err = enableIPv4PacketInfo(receiver); err != nil {
		t.Fatal(err)
	}
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	reader, created := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !created {
		t.Fatal("OOB packet batch reader was not created")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 8})

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	writer, created := NewOOBPacketBatchWriter(sender, false)
	if !created {
		t.Fatal("OOB packet batch writer was not created")
	}
	sourceAddresses := []netip.Addr{
		netip.MustParseAddr("127.0.0.2"),
		netip.MustParseAddr("127.0.0.3"),
		netip.MustParseAddr("127.0.0.4"),
	}
	writeBuffers := make([]*buf.Buffer, len(sourceAddresses))
	oobs := make([][]byte, len(sourceAddresses))
	destinations := make([]M.Socksaddr, len(sourceAddresses))
	for index, source := range sourceAddresses {
		writeBuffers[index] = buf.As([]byte{byte(index + 1)}).ToOwned()
		oobs[index] = marshalIPv4PacketInfo(source)
		destinations[index] = M.SocksaddrFromNet(receiver.LocalAddr())
	}
	if err = writer.WriteOOBPacketBatch(writeBuffers, oobs, destinations); err != nil {
		t.Fatal(err)
	}

	readBuffers, readOOBs, sources, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(readBuffers)
	if len(readBuffers) != len(sourceAddresses) || len(readOOBs) != len(sourceAddresses) || len(sources) != len(sourceAddresses) {
		t.Fatalf("unexpected batch sizes: buffers=%d oobs=%d sources=%d", len(readBuffers), len(readOOBs), len(sources))
	}
	for index, buffer := range readBuffers {
		payloadIndex := int(buffer.Byte(0)) - 1
		if payloadIndex < 0 || payloadIndex >= len(sourceAddresses) {
			t.Fatalf("unexpected payload: %v", buffer.Bytes())
		}
		if sources[index].Addr != sourceAddresses[payloadIndex] {
			t.Fatalf("payload %d has source %v, want %v", payloadIndex, sources[index], sourceAddresses[payloadIndex])
		}
		if !containsPacketInfo(readOOBs[index], unix.IPPROTO_IP, unix.IP_PKTINFO) {
			t.Fatalf("payload %d is missing IP_PKTINFO: %v", payloadIndex, readOOBs[index])
		}
	}
}

func TestOOBPacketBatchReadWriteIPv6(t *testing.T) {
	receiver, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	defer receiver.Close()
	if err = enableIPv6PacketInfo(receiver); err != nil {
		t.Fatal(err)
	}
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	reader, created := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !created {
		t.Fatal("IPv6 OOB packet batch reader was not created")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 8})

	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	writer, created := NewOOBPacketBatchWriter(sender, true)
	if !created {
		t.Fatal("IPv6 OOB packet batch writer was not created")
	}
	source := netip.IPv6Loopback()
	writeBuffers := []*buf.Buffer{
		buf.As([]byte("first")).ToOwned(),
		buf.As([]byte("second")).ToOwned(),
	}
	packetInfo := marshalIPv6PacketInfo(source)
	destination := M.SocksaddrFromNet(receiver.LocalAddr())
	if err = writer.WriteOOBPacketBatch(
		writeBuffers,
		[][]byte{packetInfo, packetInfo},
		[]M.Socksaddr{destination, destination},
	); err != nil {
		t.Fatal(err)
	}
	readBuffers, readOOBs, sources, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(readBuffers)
	if len(readBuffers) != 2 || len(readOOBs) != 2 || len(sources) != 2 {
		t.Fatalf("unexpected IPv6 batch sizes: %d/%d/%d", len(readBuffers), len(readOOBs), len(sources))
	}
	for index := range readBuffers {
		if sources[index].Addr != source || !containsPacketInfo(readOOBs[index], unix.IPPROTO_IPV6, unix.IPV6_PKTINFO) {
			t.Fatalf("unexpected IPv6 message %d: source=%v oob=%v", index, sources[index], readOOBs[index])
		}
	}
}

func enableIPv4PacketInfo(conn *net.UDPConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	if err = rawConn.Control(func(fd uintptr) {
		socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	}); err != nil {
		return err
	}
	return socketErr
}

func enableIPv6PacketInfo(conn *net.UDPConn) error {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var socketErr error
	if err = rawConn.Control(func(fd uintptr) {
		socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	}); err != nil {
		return err
	}
	return socketErr
}

func marshalIPv4PacketInfo(source netip.Addr) []byte {
	oob := make([]byte, unix.CmsgSpace(unix.SizeofInet4Pktinfo))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	header.Level = unix.IPPROTO_IP
	header.Type = unix.IP_PKTINFO
	header.SetLen(unix.CmsgLen(unix.SizeofInet4Pktinfo))
	info := (*unix.Inet4Pktinfo)(unsafe.Pointer(&oob[unix.CmsgLen(0)]))
	info.Spec_dst = source.As4()
	return oob
}

func marshalIPv6PacketInfo(source netip.Addr) []byte {
	oob := make([]byte, unix.CmsgSpace(unix.SizeofInet6Pktinfo))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	header.Level = unix.IPPROTO_IPV6
	header.Type = unix.IPV6_PKTINFO
	header.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
	info := (*unix.Inet6Pktinfo)(unsafe.Pointer(&oob[unix.CmsgLen(0)]))
	info.Addr = source.As16()
	return oob
}

func containsPacketInfo(oob []byte, level int, messageType int) bool {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return false
	}
	for _, message := range messages {
		if int(message.Header.Level) == level && int(message.Header.Type) == messageType {
			return true
		}
	}
	return false
}
func TestOOBBatchBufferOwnershipAcrossReads(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	reader, ok := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !ok {
		t.Fatal("no batch reader")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 2})
	if err = receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, err = sender.WriteToUDPAddrPort([]byte("first"), target); err != nil {
		t.Fatal(err)
	}
	first, _, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatal(err)
	}
	retained := append([]*buf.Buffer(nil), first...)
	defer buf.ReleaseMulti(retained)

	if _, err = sender.WriteToUDPAddrPort([]byte("second"), target); err != nil {
		t.Fatal(err)
	}
	second, _, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(second)
	if len(retained) != 1 || len(second) != 1 || retained[0] == second[0] {
		t.Fatal("caller-owned buffers were reused")
	}
	if string(retained[0].Bytes()) != "first" || string(second[0].Bytes()) != "second" {
		t.Fatal("next read changed a retained payload")
	}
	// Reinitialization releases only pending internal buffers.
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 1})
	if string(retained[0].Bytes()) != "first" || string(second[0].Bytes()) != "second" {
		t.Fatal("reinitialization released caller-owned buffers")
	}
}

func TestOOBPacketBatchSkipsTruncatedMessagesAndContinues(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err = enableIPv4PacketInfo(receiver); err != nil {
		t.Fatal(err)
	}
	if err = receiver.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	target := receiver.LocalAddr().(*net.UDPAddr).AddrPort()

	reader, ok := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !ok {
		t.Fatal("no batch reader")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{
		BatchSize: 4,
		MTU:       8,
	})

	// 1. Mixed batch: oversized (MSG_TRUNC) followed by a valid packet.
	if _, err = sender.WriteToUDPAddrPort([]byte("0123456789-oversized"), target); err != nil {
		t.Fatal(err)
	}
	if _, err = sender.WriteToUDPAddrPort([]byte("ok-1"), target); err != nil {
		t.Fatal(err)
	}
	readBuffers, readOOBs, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatalf("truncated packet must not fail batch read: %v", err)
	}
	if len(readBuffers) != 1 || string(readBuffers[0].Bytes()) != "ok-1" {
		buf.ReleaseMulti(readBuffers)
		t.Fatalf("expected single valid packet ok-1, got %d packets", len(readBuffers))
	}
	if !containsPacketInfo(readOOBs[0], unix.IPPROTO_IP, unix.IP_PKTINFO) {
		buf.ReleaseMulti(readBuffers)
		t.Fatal("expected IP_PKTINFO on surviving packet")
	}
	buf.ReleaseMulti(readBuffers)

	// 2. Truncated-only batch followed asynchronously by a valid packet on the next batch.
	if _, err = sender.WriteToUDPAddrPort([]byte("0123456789-oversized-2"), target); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = sender.WriteToUDPAddrPort([]byte("ok-2"), target)
	}()
	nextBuffers, _, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatalf("truncated-only batch must keep waiting and deliver next packet: %v", err)
	}
	if len(nextBuffers) != 1 || string(nextBuffers[0].Bytes()) != "ok-2" {
		buf.ReleaseMulti(nextBuffers)
		t.Fatalf("expected ok-2 on next batch, got %d packets", len(nextBuffers))
	}
	buf.ReleaseMulti(nextBuffers)
}

func TestDatagramBatchOffloadRespectsDisabled(t *testing.T) {
	payload1 := []byte("packet-1")
	payload2 := []byte("packet-2")
	var addr unix.RawSockaddrAny
	namelen := M.AddrPortToRawSockaddrAny(&addr, netip.MustParseAddrPort("127.0.0.1:5353"), false)
	makeMessages := func() ([]unix.Iovec, []mmsghdr) {
		iovs := []unix.Iovec{
			{Base: &payload1[0]},
			{Base: &payload2[0]},
		}
		iovs[0].SetLen(len(payload1))
		iovs[1].SetLen(len(payload2))
		msgs := make([]mmsghdr, 2)
		for i := range msgs {
			msgs[i].msgHdr.Name = (*byte)(unsafe.Pointer(&addr))
			msgs[i].msgHdr.Namelen = namelen
			msgs[i].msgHdr.Iov = &iovs[i]
			msgs[i].msgHdr.SetIovlen(1)
		}
		return iovs, msgs
	}

	// Disabled: must pass both messages directly without UDP_SEGMENT cmsg.
	var disabledOffload datagramBatchOffload
	disabledOffload.disabled = true
	_, disabledMsgs := makeMessages()
	var disabledCalls int
	sent, errno := disabledOffload.sendWith(0, disabledMsgs, 0, func(_ int, msgs []mmsghdr, _ int) (int, unix.Errno) {
		disabledCalls++
		if len(msgs) != 2 {
			t.Fatalf("disabled offload grouped messages: got len=%d, want 2", len(msgs))
		}
		for i, msg := range msgs {
			if msg.msgHdr.Controllen != 0 {
				t.Fatalf("disabled offload set control data on msg %d", i)
			}
		}
		return len(msgs), 0
	})
	if errno != 0 || sent != 2 || disabledCalls != 1 {
		t.Fatalf("disabled offload sendWith = (%d, %v), calls=%d", sent, errno, disabledCalls)
	}

	// Enabled: must group into 1 message with UDP_SEGMENT cmsg and preserve partial-write fallback on EMSGSIZE.
	var enabledOffload datagramBatchOffload
	_, enabledMsgs := makeMessages()
	var sawSegment bool
	var fallbackCalls int
	sent, errno = enabledOffload.sendWith(0, enabledMsgs, 0, func(_ int, msgs []mmsghdr, _ int) (int, unix.Errno) {
		if len(msgs) == 1 && msgs[0].msgHdr.Controllen > 0 {
			oob := unsafe.Slice(msgs[0].msgHdr.Control, int(msgs[0].msgHdr.Controllen))
			if containsPacketInfo(oob, unix.IPPROTO_UDP, unix.UDP_SEGMENT) {
				sawSegment = true
			}
			return 0, unix.EMSGSIZE
		}
		fallbackCalls++
		return len(msgs), 0
	})
	if errno != 0 || sent != 2 || !sawSegment || fallbackCalls != 1 {
		t.Fatalf("enabled offload sendWith = (%d, %v), sawSegment=%v fallbackCalls=%d", sent, errno, sawSegment, fallbackCalls)
	}
	if enabledOffload.disabled {
		t.Fatal("EMSGSIZE must not permanently disable offload")
	}

	// Policy method on oobPacketBatchWriter reflects immutable configured policy.
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	wOff, ok := NewOOBPacketBatchWriterWithOptions(sender, false, true)
	if !ok || !N.IsGSODisabled(wOff) {
		t.Fatalf("NewOOBPacketBatchWriterWithOptions(disableGSO=true): ok=%v disabled=%v", ok, N.IsGSODisabled(wOff))
	}
	wOn, ok := NewOOBPacketBatchWriterWithOptions(sender, false, false)
	if !ok || N.IsGSODisabled(wOn) {
		t.Fatalf("NewOOBPacketBatchWriterWithOptions(disableGSO=false): ok=%v disabled=%v", ok, N.IsGSODisabled(wOn))
	}
}
