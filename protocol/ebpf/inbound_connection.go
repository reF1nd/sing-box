//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

func (i *Inbound) closeListeners() error {
	return E.Errors(
		i.listeners.closeWithCleanup(i.unregisterListenerSockets),
		i.tcListeners.closeWithCleanup(i.unregisterListenerSockets),
	)
}

func (i *Inbound) unregisterListenerSockets(current *listener.Listener) error {
	if i.selfBypass == nil || !i.selfBypass.NeedsUserspaceUnregister() {
		return nil
	}
	var unregisterErr error
	unregister := func(conn syscall.Conn) {
		rawConn, err := conn.SyscallConn()
		if err != nil {
			unregisterErr = E.Errors(unregisterErr, err)
			return
		}
		cookie, err := i.selfBypass.SocketCookie(rawConn)
		if err != nil {
			unregisterErr = E.Errors(unregisterErr, err)
			return
		}
		unregisterErr = E.Errors(unregisterErr, i.selfBypass.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie}))
	}
	if tcpListener := current.TCPListener(); tcpListener != nil {
		if conn, loaded := tcpListener.(syscall.Conn); loaded {
			unregister(conn)
		}
	}
	if udpConn := current.UDPConn(); udpConn != nil {
		unregister(udpConn)
	}
	return unregisterErr
}

func (i *Inbound) NewConnection(
	ctx context.Context,
	conn net.Conn,
	metadata adapter.InboundContext,
	onClose N.CloseHandlerFunc,
) {
	if i.localCgroupEnabled() && i.isCgroupRedirectAddress(M.SocksaddrFromNet(conn.LocalAddr()).AddrPort().Addr()) {
		backend := i.cgroupBackendInstance()
		if backend == nil {
			_ = conn.Close()
			return
		}
		listenerDestination := M.SocksaddrFromNet(conn.LocalAddr()).AddrPort()
		original, err := backend.TakeOriginal(commonEBPF.ProtocolTCP, listenerDestination)
		if err != nil {
			if !errors.Is(err, unix.ENOENT) {
				i.tcpWarnings.errorContext(i.logger, ctx, "lookup cgroup eBPF TCP original destination: ", err)
			}
			_ = conn.Close()
			return
		}
		metadata = i.routeMetadata(metadata, M.SocksaddrFromNet(conn.RemoteAddr()), M.SocksaddrFromNetIP(original.Destination))
		metadata.ProcessInfo = i.lookupProcessInfo(original.SocketCookie)
		i.router.RouteConnectionEx(ctx, conn, metadata, onClose)
		return
	}
	backend := i.tcBackend()
	if backend == nil {
		_ = conn.Close()
		return
	}
	i.newTCConnection(ctx, backend, conn, metadata, onClose)
}

func (i *Inbound) NewPacket(buffer *buf.Buffer, oob []byte, source M.Socksaddr) {
	i.handlePacket(buffer, oob, source, false)
}

func (i *Inbound) handlePacket(buffer *buf.Buffer, oob []byte, source M.Socksaddr, takeOwnership bool) bool {
	if i.localCgroupEnabled() {
		if redirectAddress, err := redirectAddressFromOOB(oob); err == nil && i.isCgroupRedirectAddress(redirectAddress) {
			return i.newCgroupPacket(buffer, oob, source, takeOwnership)
		}
	}
	backend := i.tcBackend()
	if backend == nil {
		return false
	}
	return i.newTCPacket(backend, buffer, oob, source, takeOwnership)
}

func (i *Inbound) NewOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr) {
	if len(buffers) != len(oobs) || len(buffers) != len(sources) {
		buf.ReleaseMulti(buffers)
		return
	}
	for index, buffer := range buffers {
		if !i.handlePacket(buffer, oobs[index], sources[index], true) {
			buffer.Release()
		}
	}
}

func (i *Inbound) newCgroupPacket(buffer *buf.Buffer, oob []byte, source M.Socksaddr, takeOwnership bool) bool {
	redirectAddress, _, _, err := packetDestinationsFromOOB(oob)
	if err != nil {
		i.udpWarnings.packetInfo.warn(i.logger, "read cgroup eBPF UDP redirect address: ", err)
		return false
	}
	backend := i.cgroupBackendInstance()
	if backend == nil || !i.isCgroupRedirectAddress(redirectAddress) {
		i.udpWarnings.originalDestination.warn(i.logger, "cgroup eBPF UDP redirect address is not owned: ", redirectAddress)
		return false
	}
	client := source.AddrPort()
	redirectDestination := netip.AddrPortFrom(redirectAddress, i.listeners.selectedPort())
	key, original, loaded := i.udpClientTable.cachedCgroupOriginal(client, redirectAddress)
	if !loaded {
		original, err = backend.LookupOriginal(commonEBPF.ProtocolUDP, redirectDestination)
		if errors.Is(err, unix.ENOENT) {
			original, err = backend.RecoverUDPOriginal(redirectDestination)
		}
		if errors.Is(err, unix.ENOENT) && shouldRecoverConnectedUDPOriginal(backend.UDPCleanupMode(), backend.UDPStorageMode()) {
			original, err = backend.RecoverConnectedUDPOriginal(redirectDestination)
		}
		if err != nil {
			// UDP mappings can disappear while a queued datagram is being
			// delivered after socket close. ENOENT is the normal stale-state
			// outcome; invalid FDs and other backend errors remain visible.
			if !errors.Is(err, unix.ENOENT) {
				i.udpWarnings.originalDestination.warn(i.logger, "lookup cgroup eBPF UDP original destination: ", err)
			}
			return false
		}
		key = udpSessionKey{
			Source:       client,
			Scope:        udpSessionScopeLocalCgroup,
			SocketCookie: original.SocketCookie,
		}
		i.udpClientTable.setCgroupBinding(key, original, redirectAddress)
	}
	if takeOwnership {
		i.udpNat.NewPacketBuffer(key, buffer, source, M.SocksaddrFromNetIP(original.Destination), nil)
		return true
	}
	i.udpNat.NewPacket(key, [][]byte{buffer.Bytes()}, source, M.SocksaddrFromNetIP(original.Destination), nil)
	return false
}

func shouldRecoverConnectedUDPOriginal(cleanupMode, storageMode string) bool {
	return cleanupMode != "socket_release" && storageMode != "socket_storage"
}

func (i *Inbound) NewPacketConnectionEx(
	ctx context.Context,
	conn N.PacketConn,
	source M.Socksaddr,
	destination M.Socksaddr,
	onClose N.CloseHandlerFunc,
) {
	metadata := i.routeMetadata(adapter.InboundContext{}, source, destination)
	key, keyLoaded := udpSessionKeyFromContext(ctx)
	if clientState, loaded := i.udpClientTable.load(key); keyLoaded && loaded {
		metadata.SourceMACAddress = clientState.sourceMACAddress()
		metadata.ProcessInfo = i.lookupProcessInfo(clientState.processSocketCookie())
		if binding, found := clientState.redirectBinding(destination.AddrPort()); found {
			metadata.UDPConnect = binding.connected
		}
	}
	i.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) preparePacketConnection(
	key udpSessionKey,
	source M.Socksaddr,
	destination M.Socksaddr,
	_ any,
) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	ok, ctx, writer, onClose := i.prepareTCPacketConnection(source, destination, key)
	if ok {
		ctx = context.WithValue(ctx, udpNATContextKey{}, key)
	}
	return ok, ctx, writer, onClose
}

func (i *Inbound) socketControl(ipv6Listener bool) control.Func {
	return func(network string, _ string, rawConn syscall.RawConn) error {
		var configureErr error
		if ipv6Listener {
			configureErr = control.Raw(rawConn, func(fd uintptr) error {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
					return err
				}
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
					return err
				}
				if strings.HasPrefix(network, "udp") {
					if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1); err != nil {
						return err
					}
					return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
				}
				return nil
			})
		} else if network == "udp4" {
			configureErr = control.Raw(rawConn, func(fd uintptr) error {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					return err
				}
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1); err != nil {
					return err
				}
				return unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			})
		} else if network == "tcp4" || network == "tcp" {
			configureErr = control.Raw(rawConn, func(fd uintptr) error {
				return unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			})
		}
		if configureErr != nil {
			return configureErr
		}
		// Registration happens after a successful bind. Control runs before
		// bind, so registering here would leak a cookie when listen fails.
		return nil
	}
}

func (i *Inbound) registerListenerSocket(current *listener.Listener) error {
	if !i.selfBypassNeedsSocketRegistration() {
		return nil
	}
	var registerErr error
	var registered []commonEBPF.SocketRegistration
	register := func(conn syscall.Conn) {
		if registerErr != nil {
			return
		}
		rawConn, err := conn.SyscallConn()
		if err != nil {
			registerErr = err
			return
		}
		var registration commonEBPF.SocketRegistration
		if registration, registerErr = i.selfBypass.RegisterSocket(rawConn); registerErr == nil && registration.Active() {
			registered = append(registered, registration)
		}
	}
	if tcpListener := current.TCPListener(); tcpListener != nil {
		if conn, loaded := tcpListener.(syscall.Conn); loaded {
			register(conn)
		} else {
			return E.New("eBPF TCP listener does not expose syscall.Conn")
		}
	}
	if udpConn := current.UDPConn(); udpConn != nil {
		register(udpConn)
	}
	if registerErr != nil {
		for index := len(registered) - 1; index >= 0; index-- {
			registerErr = E.Errors(registerErr, i.selfBypass.UnregisterSocket(registered[index]))
		}
	}
	return registerErr
}

// selfBypassNeedsSocketRegistration reports whether listener sockets need
// userspace cookie registration.
func (i *Inbound) selfBypassNeedsSocketRegistration() bool {
	if i.selfBypass == nil {
		return false
	}
	return i.selfBypass.NeedsUserspaceRegistration()
}

func redirectAddressFromOOB(oob []byte) (netip.Addr, error) {
	address, _, _, err := packetDestinationsFromOOB(oob)
	return address, err
}

func packetDestinationsFromOOB(oob []byte) (netip.Addr, netip.AddrPort, uint32, error) {
	var packetAddress netip.Addr
	var originalDestination netip.AddrPort
	var interfaceIndex uint32
	for len(oob) > 0 {
		header, data, remainder, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return netip.Addr{}, netip.AddrPort{}, 0, E.Cause(err, "parse IP packet info")
		}
		switch {
		case header.Level == unix.IPPROTO_IP && header.Type == unix.IP_PKTINFO:
			if len(data) < unix.SizeofInet4Pktinfo {
				return netip.Addr{}, netip.AddrPort{}, 0, E.New("invalid IPv4 packet info length: ", len(data))
			}
			interfaceIndex = binary.NativeEndian.Uint32(data[:4])
			var address [4]byte
			copy(address[:], data[8:12])
			packetAddress = netip.AddrFrom4(address)
		case header.Level == unix.IPPROTO_IPV6 && header.Type == unix.IPV6_PKTINFO:
			if len(data) < unix.SizeofInet6Pktinfo {
				return netip.Addr{}, netip.AddrPort{}, 0, E.New("invalid IPv6 packet info length: ", len(data))
			}
			interfaceIndex = binary.NativeEndian.Uint32(data[16:20])
			var address [16]byte
			copy(address[:], data[:16])
			packetAddress = netip.AddrFrom16(address)
		case header.Level == unix.SOL_IP && header.Type == unix.IP_RECVORIGDSTADDR && len(data) >= 8:
			var address [4]byte
			copy(address[:], data[4:8])
			originalDestination = netip.AddrPortFrom(netip.AddrFrom4(address), binary.BigEndian.Uint16(data[2:4]))
		case header.Level == unix.SOL_IPV6 && header.Type == unix.IPV6_RECVORIGDSTADDR && len(data) >= 24:
			var address [16]byte
			copy(address[:], data[8:24])
			originalDestination = netip.AddrPortFrom(netip.AddrFrom16(address), binary.BigEndian.Uint16(data[2:4]))
		}
		oob = remainder
	}
	if !packetAddress.IsValid() {
		return netip.Addr{}, netip.AddrPort{}, 0, E.New("IP packet info is missing")
	}
	return packetAddress, originalDestination, interfaceIndex, nil
}
