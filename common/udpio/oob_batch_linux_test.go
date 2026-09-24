//go:build linux

package udpio

import (
	"bytes"
	"encoding/binary"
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

func TestOOBReadWindowAdaptsToTraffic(t *testing.T) {
	window := &oobPacketBatchReadWaiter{oobSize: 128, batchSize: 64, window: initialOOBReadWindow}
	window.sizeWindow()
	if len(window.buffers) != 4 || len(window.messages) != 4 || len(window.control) != 4 {
		t.Fatalf("initial read window = %d/%d/%d, want 4", len(window.buffers), len(window.messages), len(window.control))
	}
	window.adaptWindow(4)
	if window.window != 8 {
		t.Fatalf("full read grew window to %d, want 8", window.window)
	}
	window.adaptWindow(8)
	if window.window != 16 {
		t.Fatalf("second full read grew window to %d, want 16", window.window)
	}
	window.adaptWindow(4)
	if window.window != 8 {
		t.Fatalf("low utilization shrank window to %d, want 8", window.window)
	}
	window.adaptWindow(1)
	if window.window != initialOOBReadWindow {
		t.Fatalf("quiet read shrank window to %d, want %d", window.window, initialOOBReadWindow)
	}
	window.releaseBuffers()

	small := &oobPacketBatchReadWaiter{oobSize: 128, batchSize: 2}
	small.window = min(initialOOBReadWindow, small.batchSize)
	small.sizeWindow()
	if small.window != 2 || len(small.messages) != 2 {
		t.Fatalf("small batch window = %d/%d, want 2/2", small.window, len(small.messages))
	}
	small.releaseBuffers()
}

func TestOOBReadWindowTracksRealSocketTraffic(t *testing.T) {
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
		t.Fatal("no OOB batch reader")
	}
	waiter := reader.(*oobPacketBatchReadWaiter)
	t.Cleanup(waiter.releaseBuffers)
	rawConn, err := receiver.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	controlErr := rawConn.Control(func(fd uintptr) {
		if setErr := unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0); setErr != nil {
			err = setErr
		}
	})
	if controlErr != nil {
		t.Fatal(controlErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	waiter.gro = false
	const batchSize = 64
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: batchSize})
	if err = receiver.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	send := func(count int) {
		t.Helper()
		for range count {
			if _, err := sender.WriteToUDPAddrPort([]byte("x"), target); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func() int {
		t.Helper()
		buffers, _, _, readErr := reader.WaitReadOOBPackets()
		if readErr != nil {
			t.Fatal(readErr)
		}
		count := len(buffers)
		buf.ReleaseMulti(buffers)
		return count
	}
	allocated := func() int {
		var count int
		for _, buffer := range waiter.buffers {
			if buffer != nil {
				count++
			}
		}
		return count
	}

	send(1)
	if n := read(); n != 1 {
		t.Fatalf("read %d datagrams, want 1", n)
	}
	if waiter.window != initialOOBReadWindow || allocated() > initialOOBReadWindow {
		t.Fatalf("one datagram left window=%d with %d buffers, want %d", waiter.window, allocated(), initialOOBReadWindow)
	}

	const backlog = 3 * batchSize
	send(backlog)
	var received, largest int
	for received < backlog {
		n := read()
		received += n
		largest = max(largest, n)
	}
	if largest != batchSize {
		t.Fatalf("largest read = %d, want the batch size %d", largest, batchSize)
	}

	for range 8 {
		send(1)
		if n := read(); n != 1 {
			t.Fatalf("read %d datagrams, want 1", n)
		}
	}
	if waiter.window != initialOOBReadWindow || allocated() > initialOOBReadWindow {
		t.Fatalf("sparse traffic left window=%d with %d buffers, want %d", waiter.window, allocated(), initialOOBReadWindow)
	}
}

func TestUDPGROControlAndSegmentation(t *testing.T) {
	control := make([]byte, unix.CmsgSpace(4))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.Level = unix.IPPROTO_UDP
	header.Type = unix.UDP_GRO
	header.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(control[unix.CmsgLen(0):], 4)
	segmentSize, overflow, valid := udpAncillaryReadInfo(control, true)
	if !valid || segmentSize != 4 {
		t.Fatalf("UDP GRO segment size = %d, overflow=%d, valid=%v", segmentSize, overflow, valid)
	}

	w := &oobPacketBatchReadWaiter{options: N.ReadWaitOptions{}}
	if segments := w.appendDatagrams(buf.As([]byte("aaaabbbbcc")).ToOwned(), control, M.ParseSocksaddr("127.0.0.1:53"), segmentSize); segments != 3 {
		t.Fatalf("segment count = %d, want 3", segments)
	}
	defer buf.ReleaseMulti(w.returned)
	if len(w.returned) != 3 || len(w.returnedOOBs) != 3 || len(w.returnedSources) != 3 {
		t.Fatalf("split batch sizes = %d/%d/%d", len(w.returned), len(w.returnedOOBs), len(w.returnedSources))
	}
	for index, expected := range []string{"aaaa", "bbbb", "cc"} {
		if payload := string(w.returned[index].Bytes()); payload != expected {
			t.Fatalf("segment %d = %q, want %q", index, payload, expected)
		}
		if &w.returnedOOBs[index][0] != &control[0] || w.returnedSources[index].Port != 53 {
			t.Fatalf("segment %d lost ancillary metadata", index)
		}
	}

	bad := control[:unix.CmsgLen(0)]
	(*unix.Cmsghdr)(unsafe.Pointer(&bad[0])).SetLen(unix.CmsgLen(4))
	if _, _, valid = udpAncillaryReadInfo(bad, true); valid {
		t.Fatal("truncated UDP GRO control message was accepted")
	}
}

func TestOOBPacketBatchSplitsKernelUDPGRO(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	reader, created := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !created {
		t.Fatal("OOB packet batch reader was not created")
	}
	if !reader.Diagnostics().GROEnabled {
		t.Skip("UDP GRO is unavailable")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 4})
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	control := make([]byte, unix.CmsgSpace(2))
	header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.Level = unix.IPPROTO_UDP
	header.Type = unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(control[unix.CmsgLen(0):], 4)
	if _, _, err = sender.WriteMsgUDP([]byte("aaaabbbbcc"), control, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Skipf("UDP segmentation offload is unavailable: %v", err)
	}

	buffers, _, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatal(err)
	}
	if len(buffers) != 3 {
		buf.ReleaseMulti(buffers)
		t.Fatalf("received %d datagrams, want 3", len(buffers))
	}
	for index, expected := range []string{"aaaa", "bbbb", "cc"} {
		if payload := string(buffers[index].Bytes()); payload != expected {
			buf.ReleaseMulti(buffers)
			t.Fatalf("datagram %d = %q, want %q", index, payload, expected)
		}
	}
	buf.ReleaseMulti(buffers)
	diagnostics := reader.Diagnostics()
	if diagnostics.GROPackets != 1 || diagnostics.GROSegments != 3 || diagnostics.Datagrams != 3 || diagnostics.Truncated != 0 {
		t.Fatalf("unexpected UDP GRO diagnostics: %+v", diagnostics)
	}

	// Send 16 x 1200-byte segments (19,200 bytes > default 16 KiB / low-memory 8 KiB UDP buffer)
	// and verify all 16 datagrams are delivered without MSG_TRUNC.
	const (
		largeSegments    = 16
		largeSegmentSize = 1200
	)
	largePayload := make([]byte, largeSegments*largeSegmentSize)
	for index := 0; index < largeSegments; index++ {
		for offset := 0; offset < largeSegmentSize; offset++ {
			largePayload[index*largeSegmentSize+offset] = byte((index*31 + offset) & 0xff)
		}
	}
	binary.NativeEndian.PutUint16(control[unix.CmsgLen(0):], largeSegmentSize)
	if _, _, err = sender.WriteMsgUDP(largePayload, control, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteMsgUDP large GRO payload: %v", err)
	}

	var received [][]byte
	for len(received) < largeSegments {
		batch, _, _, readErr := reader.WaitReadOOBPackets()
		if readErr != nil {
			t.Fatalf("WaitReadOOBPackets large GRO payload: %v", readErr)
		}
		for _, packet := range batch {
			received = append(received, append([]byte(nil), packet.Bytes()...))
		}
		buf.ReleaseMulti(batch)
	}
	if len(received) != largeSegments {
		t.Fatalf("received %d large datagrams, want %d", len(received), largeSegments)
	}
	for index := 0; index < largeSegments; index++ {
		want := largePayload[index*largeSegmentSize : (index+1)*largeSegmentSize]
		if !bytes.Equal(received[index], want) {
			t.Fatalf("large datagram %d payload mismatch (len=%d, want %d)", index, len(received[index]), len(want))
		}
	}
	diagnostics = reader.Diagnostics()
	if diagnostics.Truncated != 0 || diagnostics.Datagrams != 3+largeSegments {
		t.Fatalf("unexpected large UDP GRO diagnostics: %+v", diagnostics)
	}

	// Verify genuine truncation is still detected and counted when a smaller MTU is explicitly set.
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 4, MTU: 64})
	oversized := bytes.Repeat([]byte("x"), 200)
	if _, err = sender.WriteToUDP(oversized, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP oversized: %v", err)
	}
	small := []byte("ok")
	if _, err = sender.WriteToUDP(small, receiver.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP follow-up: %v", err)
	}
	batch, _, _, err := reader.WaitReadOOBPackets()
	if err != nil {
		t.Fatalf("WaitReadOOBPackets after truncation: %v", err)
	}
	defer buf.ReleaseMulti(batch)
	if len(batch) != 1 || string(batch[0].Bytes()) != "ok" {
		t.Fatalf("expected follow-up datagram 'ok' after truncation, got %d packets", len(batch))
	}
	if got := reader.Diagnostics().Truncated; got != 1 {
		t.Fatalf("Truncated = %d, want 1", got)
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
