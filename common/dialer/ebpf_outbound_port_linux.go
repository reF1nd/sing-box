//go:build with_ebpf && (linux || android)

package dialer

import (
	"bufio"
	"errors"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	ebpfOutboundPortAttempts = 8
	ebpfOutboundPortRetries  = 3
	ebpfOutboundPortRefresh  = time.Minute
)

func ebpfReservesOutboundPorts(networkManager adapter.NetworkManager) bool {
	provider, loaded := networkManager.(interface{ EBPFLocalSocketAssign() bool })
	return loaded && provider.EBPFLocalSocketAssign()
}

// appendEBPFOutboundPortReservation reserves a TCP source port before connect
// only while local socket assignment is active. This prevents an intercepted
// socket and its direct outbound connection from sharing the same tuple, while
// avoiding repeated kernel scans through a nearly exhausted ephemeral range.
func appendEBPFOutboundPortReservation(networkManager adapter.NetworkManager, controlFunc control.Func, reserve4, reserve6 bool) control.Func {
	if !ebpfReservesOutboundPorts(networkManager) || !reserve4 && !reserve6 {
		return controlFunc
	}
	return control.Append(controlFunc, func(network, address string, conn syscall.RawConn) error {
		return reserveEBPFOutboundPort(network, address, conn, reserve4, reserve6)
	})
}

func ebpfOutboundPortCollided(networkManager adapter.NetworkManager, network string, err error) bool {
	return N.NetworkName(network) == N.NetworkTCP && errors.Is(err, unix.EADDRNOTAVAIL) &&
		ebpfReservesOutboundPorts(networkManager)
}

var ebpfOutboundPorts outboundPortSequence

func reserveEBPFOutboundPort(network, _ string, conn syscall.RawConn, reserve4, reserve6 bool) error {
	var bind func(fd int, port uint16) error
	switch network {
	case "tcp4":
		if !reserve4 {
			return nil
		}
		bind = func(fd int, port uint16) error { return unix.Bind(fd, &unix.SockaddrInet4{Port: int(port)}) }
	case "tcp6":
		if !reserve6 {
			return nil
		}
		bind = func(fd int, port uint16) error { return unix.Bind(fd, &unix.SockaddrInet6{Port: int(port)}) }
	default:
		return nil
	}
	return control.Raw(conn, func(fd uintptr) error {
		if err := bindEBPFOutboundPort(int(fd), &ebpfOutboundPorts, bind); err != nil {
			return E.Cause(err, "reserve eBPF outbound port")
		}
		return nil
	})
}

func bindEBPFOutboundPort(fd int, ports *outboundPortSequence, bind func(fd int, port uint16) error) error {
	for _, shared := range []bool{false, true} {
		if shared {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				return err
			}
		}
		for range ebpfOutboundPortAttempts {
			port, loaded := ports.next()
			if !loaded {
				break
			}
			err := bind(fd, port)
			switch {
			case err == nil:
				if !shared {
					_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				}
				return nil
			case errors.Is(err, unix.EADDRINUSE), errors.Is(err, unix.EACCES):
			default:
				return err
			}
		}
	}
	return bind(fd, 0)
}

type outboundPortSequence struct {
	access    sync.Mutex
	order     portPermutation
	position  uint32
	low       uint16
	reserved  []portRange
	refreshed time.Time
}

type portRange struct{ low, high uint16 }

func (s *outboundPortSequence) next() (uint16, bool) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.refreshed.IsZero() || time.Since(s.refreshed) >= ebpfOutboundPortRefresh {
		s.refreshLocked()
	}
	for range s.order.size {
		if s.position >= s.order.size {
			s.position = 0
			s.order = newPortPermutation(s.order.size)
		}
		port := s.low + uint16(s.order.at(s.position)*2+1)
		s.position++
		if !portReserved(s.reserved, port) {
			return port, true
		}
	}
	return 0, false
}

func (s *outboundPortSequence) refreshLocked() {
	s.refreshed = time.Now()
	low, high, err := readLocalPortRange()
	if err != nil {
		s.order = portPermutation{}
		return
	}
	s.reserved = readReservedPorts()
	size := (uint32(high) - uint32(low) + 1) / 2
	if size == s.order.size && low == s.low {
		return
	}
	s.low = low
	s.position = 0
	s.order = newPortPermutation(size)
}

func readLocalPortRange() (uint16, uint16, error) {
	content, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return 0, 0, err
	}
	fields := strings.Fields(string(content))
	if len(fields) != 2 {
		return 0, 0, E.New("unexpected local port range: ", string(content))
	}
	low, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return 0, 0, err
	}
	high, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return 0, 0, err
	}
	if low == 0 || low > high {
		return 0, 0, E.New("unexpected local port range: ", string(content))
	}
	return uint16(low), uint16(high), nil
}

func readReservedPorts() []portRange {
	file, err := os.Open("/proc/sys/net/ipv4/ip_local_reserved_ports")
	if err != nil {
		return nil
	}
	defer file.Close()
	content, _ := bufio.NewReader(file).ReadString('\n')
	return parseReservedPorts(content)
}

func parseReservedPorts(content string) []portRange {
	var reserved []portRange
	for _, field := range strings.Split(strings.TrimSpace(content), ",") {
		lowText, highText, isRange := strings.Cut(field, "-")
		if !isRange {
			highText = lowText
		}
		low, lowErr := strconv.ParseUint(lowText, 10, 16)
		high, highErr := strconv.ParseUint(highText, 10, 16)
		if lowErr == nil && highErr == nil {
			reserved = append(reserved, portRange{uint16(low), uint16(high)})
		}
	}
	return reserved
}

func portReserved(reserved []portRange, port uint16) bool {
	for _, entry := range reserved {
		if port >= entry.low && port <= entry.high {
			return true
		}
	}
	return false
}

type portPermutation struct {
	size     uint32
	halfBits uint32
	keys     [4]uint32
}

func newPortPermutation(size uint32) portPermutation {
	permutation := portPermutation{size: size, halfBits: 1}
	for uint32(1)<<(2*permutation.halfBits) < size {
		permutation.halfBits++
	}
	for index := range permutation.keys {
		permutation.keys[index] = rand.Uint32()
	}
	return permutation
}

func (p *portPermutation) at(index uint32) uint32 {
	mask := uint32(1)<<p.halfBits - 1
	for {
		left, right := index>>p.halfBits, index&mask
		for _, key := range p.keys {
			mixed := (right ^ key) * 0x9e3779b1
			mixed ^= mixed >> 15
			mixed *= 0x85ebca77
			left, right = right, left^(mixed>>16&mask)
		}
		index = left<<p.halfBits | right
		if index < p.size {
			return index
		}
	}
}
