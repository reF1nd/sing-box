//go:build linux

package udpio

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// datagramBatchOffload follows sing's UDP_SEGMENT grouping. The public sing
// writer does not expose partial progress after releasing its buffers, so the
// reply path needs to retain that progress here for packet-local error recovery.
// Datagrams with identical control data (for example, IP_PKTINFO) can be
// grouped too; the source-selection control is preserved before UDP_SEGMENT.
type datagramBatchOffload struct {
	disabled bool
	messages []mmsghdr
	controls [][offloadControlSpace]byte
	counts   []int
}

// offloadControlSpace fits IPV6_PKTINFO followed by UDP_SEGMENT.
const offloadControlSpace = 64

func messageControl(header unix.Msghdr) []byte {
	if header.Control == nil || header.Controllen == 0 {
		return nil
	}
	return unsafe.Slice(header.Control, int(header.Controllen))
}

func validMessageControl(control []byte) bool {
	for len(control) != 0 {
		if len(control) < unix.CmsgLen(0) {
			return false
		}
		header := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		length := int(header.Len)
		if length < unix.CmsgLen(0) || length > len(control) {
			return false
		}
		space := unix.CmsgSpace(length - unix.CmsgLen(0))
		if space > len(control) {
			return false
		}
		control = control[space:]
	}
	return true
}

func (o *datagramBatchOffload) reset() {
	clear(o.messages[:cap(o.messages)])
}

func (o *datagramBatchOffload) send(fd int, messages []mmsghdr, flags int) (int, syscall.Errno) {
	return o.sendWith(fd, messages, flags, sendmmsg)
}

func (o *datagramBatchOffload) sendWith(fd int, messages []mmsghdr, flags int, send func(int, []mmsghdr, int) (int, syscall.Errno)) (int, syscall.Errno) {
	if o.disabled || len(messages) < 2 {
		return send(fd, messages, flags)
	}
	o.messages = growSlice(o.messages, len(messages))
	o.controls = growSlice(o.controls, len(messages))
	o.counts = growSlice(o.counts, len(messages))
	groups := 0
	segmentControlSpace := unix.CmsgSpace(2)
	for start := 0; start < len(messages); {
		first := messages[start].msgHdr
		firstControl := messageControl(first)
		end := start + 1
		groupable := validMessageControl(firstControl) && len(firstControl)+segmentControlSpace <= offloadControlSpace
		if groupable && first.Iovlen == 1 && first.Iov.Len > 0 {
			segmentSize := int(first.Iov.Len)
			length := segmentSize
			for end < len(messages) && end-start < 64 {
				next := messages[end].msgHdr
				if next.Iovlen != 1 || next.Iov.Len == 0 || int(next.Iov.Len) > segmentSize || length+int(next.Iov.Len) > 65507 || next.Namelen != first.Namelen {
					break
				}
				if first.Name != nil && (next.Name == nil || *(*unix.RawSockaddrAny)(unsafe.Pointer(first.Name)) != *(*unix.RawSockaddrAny)(unsafe.Pointer(next.Name))) {
					break
				}
				if !bytes.Equal(messageControl(next), firstControl) {
					break
				}
				length += int(next.Iov.Len)
				end++
				if int(next.Iov.Len) < segmentSize {
					break
				}
			}
			if end-start > 1 {
				control := o.controls[groups][:len(firstControl)+segmentControlSpace]
				copy(control, firstControl)
				segment := control[len(firstControl):]
				clear(segment)
				header := (*unix.Cmsghdr)(unsafe.Pointer(&segment[0]))
				header.Level = unix.IPPROTO_UDP
				header.Type = unix.UDP_SEGMENT
				header.SetLen(unix.CmsgLen(2))
				binary.NativeEndian.PutUint16(segment[unix.CmsgLen(0):], uint16(segmentSize))
				first.Control = &control[0]
				first.SetControllen(len(control))
				first.SetIovlen(end - start)
			}
		}
		o.messages[groups] = mmsghdr{msgHdr: first}
		o.counts[groups] = end - start
		groups++
		start = end
	}
	if groups == len(messages) {
		return send(fd, messages, flags)
	}
	count, errno := send(fd, o.messages[:groups], flags)
	if errno != 0 {
		switch errno {
		case unix.EINVAL, unix.EIO, unix.ENOPROTOOPT, unix.EOPNOTSUPP:
			o.disabled = true
		case unix.EMSGSIZE, unix.ENOBUFS, unix.ENOMEM:
			// No group was sent. Retry the original unsent datagrams to
			// isolate a too-large packet or account for individual drops.
		default:
			return 0, errno
		}
		return send(fd, messages, flags)
	}
	sent := 0
	for index := range count {
		sent += o.counts[index]
	}
	return sent, 0
}
