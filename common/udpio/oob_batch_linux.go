//go:build linux

package udpio

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

type mmsghdr struct {
	msgHdr unix.Msghdr
	msgLen uint32
}

type oobPacketBatchReadWaiter struct {
	rawConn  syscall.RawConn
	readErr  error
	readN    int
	oobSize  int
	readFunc func(fd uintptr) bool
	returned []*buf.Buffer
	buffers  []*buf.Buffer
	oobs     [][]byte
	control  [][]byte
	sources  []M.Socksaddr
	names    []unix.RawSockaddrAny
	iovecs   []unix.Iovec
	messages []mmsghdr
	options  N.ReadWaitOptions
}

func newOOBPacketBatchReadWaiter(conn *net.UDPConn, oobSize int) (OOBPacketBatchReadWaiter, bool) {
	if conn == nil || oobSize <= 0 {
		return nil, false
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, false
	}
	return &oobPacketBatchReadWaiter{rawConn: rawConn, oobSize: oobSize}, true
}

func (w *oobPacketBatchReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	w.releaseBuffers()
	if options.BatchSize <= 0 {
		options.BatchSize = 1
	}
	w.options = options
	w.buffers = make([]*buf.Buffer, options.BatchSize)
	w.returned = make([]*buf.Buffer, options.BatchSize)
	w.oobs = make([][]byte, options.BatchSize)
	w.control = make([][]byte, options.BatchSize)
	w.sources = make([]M.Socksaddr, options.BatchSize)
	w.names = make([]unix.RawSockaddrAny, options.BatchSize)
	w.iovecs = make([]unix.Iovec, options.BatchSize)
	w.messages = make([]mmsghdr, options.BatchSize)
	for index := range w.control {
		w.control[index] = make([]byte, w.oobSize)
	}
	w.readFunc = func(fd uintptr) bool {
		for {
			for index := range w.messages {
				buffer := w.buffers[index]
				if buffer == nil {
					buffer = w.options.NewPacketBuffer()
					w.buffers[index] = buffer
				}
				w.names[index] = unix.RawSockaddrAny{}
				w.iovecs[index] = buffer.Iovec(buffer.FreeLen())
				w.messages[index] = mmsghdr{}
				w.messages[index].msgHdr.Name = (*byte)(unsafe.Pointer(&w.names[index]))
				w.messages[index].msgHdr.Namelen = unix.SizeofSockaddrAny
				w.messages[index].msgHdr.Iov = &w.iovecs[index]
				w.messages[index].msgHdr.SetIovlen(1)
				w.oobs[index] = nil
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
			validN := 0
			for index := 0; index < rawN; index++ {
				message := &w.messages[index]
				if message.msgHdr.Flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
					w.buffers[index].Release()
					w.buffers[index] = nil
					continue
				}
				buffer := w.buffers[index]
				buffer.Truncate(int(message.msgLen))
				w.options.PostReturn(buffer)
				oobLen := min(int(message.msgHdr.Controllen), len(w.control[index]))
				if validN != index {
					w.buffers[validN] = buffer
					w.buffers[index] = nil
				}
				w.oobs[validN] = w.control[index][:oobLen]
				w.sources[validN] = M.SocksaddrFromRawSockaddrAny(&w.names[index])
				validN++
			}
			if validN == 0 {
				w.readN = 0
				return true
			}
			w.readN = validN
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
			continue
		}
		break
	}
	clear(w.returned)
	buffers = w.returned[:w.readN]
	sources = w.sources[:w.readN]
	for index := 0; index < w.readN; index++ {
		buffers[index] = w.buffers[index]
		w.buffers[index] = nil
	}
	oobs = w.oobs[:w.readN]
	w.readN = 0
	return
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
