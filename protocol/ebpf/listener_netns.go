//go:build with_ebpf && (linux || android)

package ebpf

import (
	"syscall"

	"github.com/sagernet/sing-box/common/listener"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

var listenerSocketNetnsCookie = func(fd int) (uint64, error) {
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

// networkNamespaceCookie reads the actual listener sockets so a namespace
// change on a Go runtime thread cannot make the filter target the wrong netns.
func (s *internalListenerSet) networkNamespaceCookie() (uint64, error) {
	s.access.RLock()
	defer s.access.RUnlock()
	var cookie uint64
	for _, current := range []*listener.Listener{s.tcp4, s.tcp6, s.udp4, s.udp6} {
		if current == nil {
			continue
		}
		var socket syscall.Conn
		if tcpListener := current.TCPListener(); tcpListener != nil {
			var ok bool
			socket, ok = tcpListener.(syscall.Conn)
			if !ok {
				return 0, E.New("internal eBPF TCP listener does not expose its socket")
			}
		} else if udpConn := current.UDPConn(); udpConn != nil {
			socket = udpConn
		} else {
			return 0, E.New("internal eBPF listener does not expose its socket")
		}
		raw, err := socket.SyscallConn()
		if err != nil {
			return 0, E.Cause(err, "access internal eBPF listener socket")
		}
		var currentCookie uint64
		var socketErr error
		if err = raw.Control(func(fd uintptr) {
			currentCookie, socketErr = listenerSocketNetnsCookie(int(fd))
		}); err != nil {
			return 0, E.Cause(err, "access internal eBPF listener socket")
		}
		if socketErr != nil {
			return 0, E.Cause(socketErr, "read SO_NETNS_COOKIE from internal eBPF listener")
		}
		if currentCookie == 0 {
			return 0, E.New("internal eBPF listener returned a zero network namespace cookie")
		}
		if cookie != 0 && cookie != currentCookie {
			return 0, E.New("internal eBPF listeners belong to different network namespaces")
		}
		cookie = currentCookie
	}
	if cookie == 0 {
		return 0, E.New("no internal eBPF listener for network namespace filtering")
	}
	return cookie, nil
}
