//go:build linux

package udpio

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const udpGROReceiveBufferSize = 65535

// initialOOBReadWindow bounds per-socket receive memory before traffic proves
// that a larger recvmmsg batch is useful. A GRO buffer is 64 KiB, so the
// common low-volume case starts at 256 KiB instead of BatchSize * 64 KiB.
const initialOOBReadWindow = 4

type mmsghdr struct {
	msgHdr unix.Msghdr
	msgLen uint32
}

type oobPacketBatchReadWaiter struct {
	rawConn          syscall.RawConn
	gro              bool
	readErr          error
	readN            int
	lastFullBatch    bool
	oobSize          int
	readFunc         func(fd uintptr) bool
	returned         []*buf.Buffer
	returnedOOBs     [][]byte
	returnedSources  []M.Socksaddr
	buffers          []*buf.Buffer
	control          [][]byte
	names            []unix.RawSockaddrAny
	iovecs           []unix.Iovec
	messages         []mmsghdr
	options          N.ReadWaitOptions
	readBuffer       int
	batchSize        int
	window           int
	kernelDrops      atomic.Uint64
	readBatches      atomic.Uint64
	fullBatches      atomic.Uint64
	maxBatch         atomic.Uint64
	partialBatches   atomic.Uint64
	receivedMessages atomic.Uint64
	datagrams        atomic.Uint64
	groPackets       atomic.Uint64
	groSegments      atomic.Uint64
	truncated        atomic.Uint64
}

func newOOBPacketBatchReadWaiter(conn *net.UDPConn, oobSize int) (OOBPacketBatchReadWaiter, bool) {
	if conn == nil || oobSize <= 0 {
		return nil, false
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, false
	}
	w := &oobPacketBatchReadWaiter{rawConn: rawConn, oobSize: oobSize}
	_ = rawConn.Control(func(fd uintptr) {
		w.gro = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1)
		w.readBuffer, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	})
	return w, true
}

func (w *oobPacketBatchReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	w.releaseBuffers()
	if options.BatchSize <= 0 {
		options.BatchSize = 1
	}
	w.options = options
	w.batchSize = options.BatchSize
	w.window = min(initialOOBReadWindow, options.BatchSize)
	w.buffers, w.control, w.names, w.iovecs, w.messages = nil, nil, nil, nil, nil
	w.sizeWindow()
	w.readFunc = func(fd uintptr) bool {
		for {
			for index := range w.messages {
				buffer := w.buffers[index]
				if buffer == nil {
					buffer = w.newReadBuffer()
					w.buffers[index] = buffer
				}
				w.names[index] = unix.RawSockaddrAny{}
				w.iovecs[index] = buffer.Iovec(buffer.FreeLen())
				w.messages[index] = mmsghdr{}
				w.messages[index].msgHdr.Name = (*byte)(unsafe.Pointer(&w.names[index]))
				w.messages[index].msgHdr.Namelen = unix.SizeofSockaddrAny
				w.messages[index].msgHdr.Iov = &w.iovecs[index]
				w.messages[index].msgHdr.SetIovlen(1)
				w.messages[index].msgHdr.Control = &w.control[index][0]
				w.messages[index].msgHdr.SetControllen(len(w.control[index]))
			}
			var rawN int
			for {
				var errno syscall.Errno
				rawN, errno = recvmmsg(int(fd), w.messages, 0)
				switch errno {
				case 0:
					w.readErr = nil
				case syscall.EINTR:
					continue
				case syscall.EAGAIN:
					return false
				default:
					if errno == syscall.EWOULDBLOCK {
						return false
					}
					w.readErr = os.NewSyscallError("recvmmsg", errno)
				}
				break
			}
			if w.readErr != nil {
				w.readN = 0
				return true
			}
			if rawN == 0 {
				w.readN = 0
				w.readErr = io.EOF
				return true
			}
			var batchDatagrams, batchGROPackets, batchGROSegments, batchTruncated uint64
			for index := 0; index < rawN; index++ {
				message := &w.messages[index]
				if message.msgHdr.Flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
					batchTruncated++
					w.buffers[index].Release()
					w.buffers[index] = nil
					continue
				}
				buffer := w.buffers[index]
				w.buffers[index] = nil
				buffer.Truncate(int(message.msgLen))
				oobLen := min(int(message.msgHdr.Controllen), len(w.control[index]))
				oob := w.control[index][:oobLen]
				segmentSize, overflow, valid := udpAncillaryReadInfo(oob, w.gro)
				if !valid {
					batchTruncated++
					buffer.Release()
					continue
				}
				if overflow != 0 {
					w.kernelDrops.Store(uint64(overflow))
				}
				source := M.SocksaddrFromRawSockaddrAny(&w.names[index])
				segments := w.appendDatagrams(buffer, oob, source, segmentSize)
				batchDatagrams += segments
				if segments > 1 {
					batchGROPackets++
					batchGROSegments += segments
				}
			}
			w.readBatches.Add(1)
			w.receivedMessages.Add(uint64(rawN))
			w.datagrams.Add(batchDatagrams)
			w.groPackets.Add(batchGROPackets)
			w.groSegments.Add(batchGROSegments)
			w.truncated.Add(batchTruncated)
			if rawN == len(w.messages) {
				w.fullBatches.Add(1)
				w.lastFullBatch = true
			} else {
				w.partialBatches.Add(1)
				w.lastFullBatch = false
			}
			w.adaptWindow(rawN)
			for {
				previous := w.maxBatch.Load()
				if uint64(rawN) <= previous || w.maxBatch.CompareAndSwap(previous, uint64(rawN)) {
					break
				}
			}
			if len(w.returned) == 0 {
				w.readN = 0
				return true
			}
			w.readN = len(w.returned)
			return true
		}
	}
	return false
}

func (w *oobPacketBatchReadWaiter) WaitReadOOBPackets() (buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr, err error) {
	if w.readFunc == nil {
		return nil, nil, nil, os.ErrInvalid
	}
	defer w.releaseBuffers()
	clear(w.returned)
	clear(w.returnedOOBs)
	clear(w.returnedSources)
	w.returned = w.returned[:0]
	w.returnedOOBs = w.returnedOOBs[:0]
	w.returnedSources = w.returnedSources[:0]
	for {
		err = w.rawConn.Read(w.readFunc)
		if err != nil {
			return
		}
		if w.readErr != nil {
			if w.readErr == io.EOF {
				return nil, nil, nil, io.EOF
			}
			return nil, nil, nil, E.Cause(w.readErr, "raw read")
		}
		if w.readN == 0 {
			if w.lastFullBatch {
				w.lastFullBatch = false
				runtime.Gosched()
			}
			continue
		}
		break
	}
	buffers = w.returned[:w.readN]
	oobs = w.returnedOOBs[:w.readN]
	sources = w.returnedSources[:w.readN]
	w.readN = 0
	return
}

// adaptWindow expands after a full read and contracts after low utilization.
// Buffers beyond a contracted window are returned immediately; this matters
// most when GRO allocated 64 KiB buffers for a burst that has ended.
func (w *oobPacketBatchReadWaiter) adaptWindow(read int) {
	switch {
	case read == w.window && w.window < w.batchSize:
		w.window = min(w.window*2, w.batchSize)
		w.sizeWindow()
	case read*4 <= w.window && w.window > initialOOBReadWindow:
		shrunk := max(w.window/2, initialOOBReadWindow)
		buf.ReleaseMulti(w.buffers[shrunk:w.window])
		clear(w.buffers[shrunk:w.window])
		w.window = shrunk
		w.sizeWindow()
	}
}

func (w *oobPacketBatchReadWaiter) sizeWindow() {
	w.buffers = resizeKeep(w.buffers, w.window)
	w.names = resizeKeep(w.names, w.window)
	w.iovecs = resizeKeep(w.iovecs, w.window)
	w.messages = resizeKeep(w.messages, w.window)
	w.control = resizeKeep(w.control, w.window)
	for index := range w.control {
		if w.control[index] == nil {
			w.control[index] = make([]byte, w.oobSize)
		}
	}
}

func resizeKeep[T any](slice []T, length int) []T {
	if cap(slice) >= length {
		return slice[:length]
	}
	grown := make([]T, length)
	copy(grown, slice)
	return grown
}

func (w *oobPacketBatchReadWaiter) newReadBuffer() *buf.Buffer {
	if w.gro && w.options.MTU == 0 {
		return w.options.NewBufferSize(udpGROReceiveBufferSize)
	}
	return w.options.NewPacketBuffer()
}

func (w *oobPacketBatchReadWaiter) appendDatagrams(buffer *buf.Buffer, oob []byte, source M.Socksaddr, segmentSize int) uint64 {
	length := buffer.Len()
	releaseGROBuffer := w.gro && w.options.MTU == 0
	if segmentSize <= 0 || segmentSize >= length {
		if releaseGROBuffer {
			compact := w.options.NewBufferSize(length)
			_, _ = compact.Write(buffer.Bytes())
			buffer.Release()
			buffer = compact
		}
		w.options.PostReturn(buffer)
		w.returned = append(w.returned, buffer)
		w.returnedOOBs = append(w.returnedOOBs, oob)
		w.returnedSources = append(w.returnedSources, source)
		return 1
	}
	segmentCount := uint64((length + segmentSize - 1) / segmentSize)
	payload := buffer.Bytes()
	if releaseGROBuffer {
		defer buffer.Release()
		for offset := 0; offset < length; offset += segmentSize {
			end := min(offset+segmentSize, length)
			segment := w.options.NewBufferSize(end - offset)
			_, _ = segment.Write(payload[offset:end])
			w.options.PostReturn(segment)
			w.returned = append(w.returned, segment)
			w.returnedOOBs = append(w.returnedOOBs, oob)
			w.returnedSources = append(w.returnedSources, source)
		}
		return segmentCount
	}
	buffer.Truncate(segmentSize)
	w.options.PostReturn(buffer)
	w.returned = append(w.returned, buffer)
	w.returnedOOBs = append(w.returnedOOBs, oob)
	w.returnedSources = append(w.returnedSources, source)
	for offset := segmentSize; offset < length; offset += segmentSize {
		end := min(offset+segmentSize, length)
		segment := w.options.NewBufferSize(end - offset)
		_, _ = segment.Write(payload[offset:end])
		w.options.PostReturn(segment)
		w.returned = append(w.returned, segment)
		w.returnedOOBs = append(w.returnedOOBs, oob)
		w.returnedSources = append(w.returnedSources, source)
	}
	return segmentCount
}

func udpAncillaryReadInfo(control []byte, groEnabled bool) (segmentSize int, overflow uint32, valid bool) {
	valid = true
	for len(control) >= unix.CmsgLen(0) {
		header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		length := int(header.Len)
		if length < unix.CmsgLen(0) || length > len(control) {
			return 0, 0, false
		}
		if groEnabled && header.Level == unix.IPPROTO_UDP && header.Type == unix.UDP_GRO {
			if length < unix.CmsgLen(4) {
				return 0, 0, false
			}
			segmentSize = int(binary.NativeEndian.Uint32(control[unix.CmsgLen(0):]))
			if segmentSize <= 0 || segmentSize > 65535 {
				return 0, 0, false
			}
		} else if header.Level == unix.SOL_SOCKET && header.Type == unix.SO_RXQ_OVFL {
			if length < unix.CmsgLen(4) {
				return 0, 0, false
			}
			overflow = binary.NativeEndian.Uint32(control[unix.CmsgLen(0):])
		}
		space := unix.CmsgSpace(length - unix.CmsgLen(0))
		if space > len(control) {
			break
		}
		control = control[space:]
	}
	return segmentSize, overflow, true
}

func (w *oobPacketBatchReadWaiter) Diagnostics() OOBPacketBatchReadDiagnostics {
	return OOBPacketBatchReadDiagnostics{
		GROEnabled:       w.gro,
		BatchSize:        w.batchSize,
		ReadBuffer:       w.readBuffer,
		KernelDrops:      w.kernelDrops.Load(),
		ReadBatches:      w.readBatches.Load(),
		FullBatches:      w.fullBatches.Load(),
		MaxBatch:         w.maxBatch.Load(),
		PartialBatches:   w.partialBatches.Load(),
		ReceivedMessages: w.receivedMessages.Load(),
		Datagrams:        w.datagrams.Load(),
		GROPackets:       w.groPackets.Load(),
		GROSegments:      w.groSegments.Load(),
		Truncated:        w.truncated.Load(),
	}
}

func (w *oobPacketBatchReadWaiter) releaseBuffers() {
	clear(w.iovecs)
	clear(w.messages)
	buf.ReleaseMulti(w.buffers)
	clear(w.buffers)
	w.readN = 0
}

type oobPacketBatchWriter struct {
	offload    datagramBatchOffload
	disableGSO bool
	rawConn    syscall.RawConn
	ipv6       bool
	access     sync.Mutex
	names      []unix.RawSockaddrAny
	iovecs     []unix.Iovec
	messages   []mmsghdr
	pending    []mmsghdr
	drops      DatagramWriteDrops
	writeErr   syscall.Errno
	writeFunc  func(uintptr) bool
}

func newOOBPacketBatchWriter(conn *net.UDPConn, ipv6 bool, disableGSO bool) (OOBPacketBatchWriter, bool) {
	if conn == nil {
		return nil, false
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, false
	}
	writer := &oobPacketBatchWriter{
		offload:    datagramBatchOffload{disabled: disableGSO},
		disableGSO: disableGSO,
		rawConn:    rawConn,
		ipv6:       ipv6,
	}
	writer.writeFunc = writer.write
	return writer, true
}

func (w *oobPacketBatchWriter) DisableGSO() bool {
	return w.disableGSO
}

func (w *oobPacketBatchWriter) WriteOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || (len(oobs) != 0 && len(buffers) != len(oobs)) || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	w.access.Lock()
	defer w.access.Unlock()
	defer buf.ReleaseMulti(buffers)
	w.names = growSlice(w.names, len(buffers))
	w.iovecs = growSlice(w.iovecs, len(buffers))
	w.messages = growSlice(w.messages, len(buffers))
	defer func() {
		w.offload.reset()
		w.pending = nil
		clear(w.iovecs)
		clear(w.messages)
		w.names = w.names[:0]
		w.iovecs = w.iovecs[:0]
		w.messages = w.messages[:0]
	}()
	for index, buffer := range buffers {
		w.names[index] = unix.RawSockaddrAny{}
		w.iovecs[index] = unix.Iovec{}
		w.messages[index] = mmsghdr{}
		w.messages[index].msgHdr.Name = (*byte)(unsafe.Pointer(&w.names[index]))
		w.messages[index].msgHdr.Namelen = M.AddrPortToRawSockaddrAny(
			&w.names[index],
			destinations[index].AddrPort(),
			w.ipv6,
		)
		if !buffer.IsEmpty() {
			w.iovecs[index] = buffer.Iovec(buffer.Len())
			w.messages[index].msgHdr.Iov = &w.iovecs[index]
			w.messages[index].msgHdr.SetIovlen(1)
		}
		if len(oobs) > 0 && len(oobs[index]) > 0 {
			w.messages[index].msgHdr.Control = &oobs[index][0]
			w.messages[index].msgHdr.SetControllen(len(oobs[index]))
		}
	}
	w.pending = w.messages
	w.drops = DatagramWriteDrops{}
	w.writeErr = 0
	err := w.rawConn.Write(w.writeFunc)
	runtime.KeepAlive(buffers)
	runtime.KeepAlive(oobs)
	runtime.KeepAlive(destinations)
	if w.writeErr != 0 {
		err = os.NewSyscallError("sendmmsg", w.writeErr)
	}
	if w.drops.Busy == 0 && w.drops.TooLarge == 0 {
		return err
	}
	return errors.Join(&DatagramWriteDrops{Busy: w.drops.Busy, TooLarge: w.drops.TooLarge}, err)
}

func (w *oobPacketBatchWriter) write(fd uintptr) bool {
	var done bool
	w.writeErr, done = writeMMsgBatch(int(fd), &w.pending, &w.drops, w.offload.send)
	return done
}

func writeMMsgBatch(fd int, pending *[]mmsghdr, drops *DatagramWriteDrops, send func(int, []mmsghdr, int) (int, syscall.Errno)) (syscall.Errno, bool) {
	for len(*pending) > 0 {
		written, errno := send(fd, *pending, 0)
		if written > 0 {
			if written > len(*pending) {
				return syscall.EIO, true
			}
			*pending = (*pending)[written:]
		}
		switch errno {
		case 0:
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			return 0, false
		default:
			if errno == syscall.EWOULDBLOCK {
				return 0, false
			}
			// sendmmsg returns a successful prefix before exposing an error
			// on the next call. Only the first pending packet failed.
			if drops.Add(errno) {
				*pending = (*pending)[1:]
				continue
			}
			return errno, true
		}
		if written <= 0 {
			return syscall.EIO, true
		}
	}
	return 0, true
}

// The same sendmmsg path handles ordinary datagrams without ancillary data.
func (w *oobPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	return w.WriteOOBPacketBatch(buffers, nil, destinations)
}

func growSlice[T any](values []T, size int) []T {
	if cap(values) < size {
		return make([]T, size)
	}
	return values[:size]
}

func recvmmsg(fd int, messages []mmsghdr, flags int) (int, syscall.Errno) {
	return mmsgSyscall(unix.SYS_RECVMMSG, fd, messages, flags)
}

func sendmmsg(fd int, messages []mmsghdr, flags int) (int, syscall.Errno) {
	return mmsgSyscall(unix.SYS_SENDMMSG, fd, messages, flags)
}

func mmsgSyscall(trap uintptr, fd int, messages []mmsghdr, flags int) (int, syscall.Errno) {
	result, _, errno := unix.Syscall6(
		trap,
		uintptr(fd),
		uintptr(unsafe.Pointer(&messages[0])),
		uintptr(len(messages)),
		uintptr(flags),
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(result), 0
}
