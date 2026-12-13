//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

func (i *Inbound) newTCConnection(
	ctx context.Context,
	backend *commonEBPF.TCBackend,
	conn net.Conn,
	metadata adapter.InboundContext,
	onClose N.CloseHandlerFunc,
) {
	source := M.SocksaddrFromNet(conn.RemoteAddr()).AddrPort()
	destination := M.SocksaddrFromNet(conn.LocalAddr()).AddrPort()
	assignment, err := backend.LookupAssignment(commonEBPF.ProtocolTCP, source, destination, 0, true)
	i.requestTCAssignmentMaintenance()
	if err != nil {
		i.counters.recordAssignmentLookupFailure(err)
		i.tcpWarnings.errorContext(i.logger, ctx, "lookup TC eBPF TCP assignment: ", err)
		_ = conn.Close()
		return
	}
	returnHandle, err := backend.AcquireReturnRoute(commonEBPF.ProtocolTCP, source, destination)
	if err != nil {
		i.tcpWarnings.errorContext(i.logger, ctx, "retain TC eBPF TCP return route: ", err)
		_ = conn.Close()
		return
	}
	onClose = N.AppendClose(onClose, N.OnceClose(func(error) { returnHandle.Release() }))
	metadata = i.routeMetadata(metadata, M.SocksaddrFromNetIP(source), M.SocksaddrFromNetIP(destination))
	metadata.ProcessInfo = i.lookupProcessInfo(assignment.SocketCookie)
	if assignment.Path == commonEBPF.TCPathShared && assignment.SourceMACValid != 0 {
		metadata.SourceMACAddress = net.HardwareAddr(assignment.SourceMAC[:])
	}
	i.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) newTCPacket(
	backend *commonEBPF.TCBackend,
	buffer *buf.Buffer,
	oob []byte,
	source M.Socksaddr,
	takeOwnership bool,
) bool {
	return i.newTCPacket0(backend, buffer, oob, source, takeOwnership, true)
}

func (i *Inbound) newTCPacket0(
	backend *commonEBPF.TCBackend,
	buffer *buf.Buffer,
	oob []byte,
	source M.Socksaddr,
	takeOwnership bool,
	requestMaintenance bool,
) bool {
	key, destination, loaded := i.prepareTCPacket(backend, oob, source, requestMaintenance)
	if !loaded {
		return false
	}
	if takeOwnership {
		i.udpNat.NewPacketBuffer(key, buffer, source, destination, nil)
		return true
	}
	i.udpNat.NewPacket(key, [][]byte{buffer.Bytes()}, source, destination, nil)
	return false
}

func (i *Inbound) prepareTCPacket(
	backend *commonEBPF.TCBackend,
	oob []byte,
	source M.Socksaddr,
	requestMaintenance bool,
) (udpSessionKey, M.Socksaddr, bool) {
	return i.prepareTCPacketWithCache(backend, oob, source, requestMaintenance, nil)
}

// tcPacketBatchCache is deliberately limited to one recvmmsg batch. The
// assignment map is still looked up for every datagram; this cache only avoids
// repeating userspace binding and return-route locks when the kernel reports
// the same assignment incarnation for adjacent packets. Keeping it batch-local
// avoids stale tuple reuse and generation/ABA hazards across receive batches.
type tcPacketBatchCache struct {
	valid       bool
	key         udpSessionKey
	destination netip.AddrPort
	assignment  commonEBPF.TCAssignment
}

func (c *tcPacketBatchCache) matches(key udpSessionKey, destination netip.AddrPort, assignment commonEBPF.TCAssignment) bool {
	if c == nil || !c.valid || c.key != key || c.destination != destination {
		return false
	}
	left, right := c.assignment, assignment
	left.LastSeenNS, right.LastSeenNS = 0, 0
	return left == right
}

func (c *tcPacketBatchCache) remember(key udpSessionKey, destination netip.AddrPort, assignment commonEBPF.TCAssignment) {
	if c == nil {
		return
	}
	c.valid = true
	c.key = key
	c.destination = destination
	c.assignment = assignment
}

func (i *Inbound) prepareTCPacketWithCache(
	backend *commonEBPF.TCBackend,
	oob []byte,
	source M.Socksaddr,
	requestMaintenance bool,
	cache *tcPacketBatchCache,
) (udpSessionKey, M.Socksaddr, bool) {
	_, destination, _, err := packetDestinationsFromOOB(oob)
	if err != nil {
		i.udpWarnings.packetInfo.warn(i.logger, "read TC eBPF UDP destination: ", err)
		return udpSessionKey{}, M.Socksaddr{}, false
	}
	if !destination.IsValid() {
		i.udpWarnings.packetInfo.warn(i.logger, "TC eBPF UDP original destination is missing")
		return udpSessionKey{}, M.Socksaddr{}, false
	}
	client := source.AddrPort()
	// The receiving ifindex belongs to the isolated namespace, not the
	// original host interface. Original interface metadata is in the value.
	assignmentKeyInterfaceIndex := uint32(0)
	assignment, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, client, destination, assignmentKeyInterfaceIndex, false)
	if requestMaintenance {
		i.requestTCAssignmentMaintenance()
	}
	if err != nil {
		i.counters.recordAssignmentLookupFailure(err)
		i.udpWarnings.originalDestination.warn(i.logger, "lookup TC eBPF UDP assignment: ", err)
		return udpSessionKey{}, M.Socksaddr{}, false
	}
	var sourceMAC net.HardwareAddr
	if assignment.Path == commonEBPF.TCPathShared && assignment.SourceMACValid != 0 {
		sourceMAC = net.HardwareAddr(assignment.SourceMAC[:])
	}
	scope := udpSessionScopeLocalTC
	if assignment.Path == commonEBPF.TCPathShared {
		scope = udpSessionScopeSharedTC
	}
	key := udpSessionKey{
		Source:         client,
		Scope:          scope,
		SocketCookie:   assignment.SocketCookie,
		InterfaceIndex: assignment.InterfaceIndex,
	}
	if cache.matches(key, destination, assignment) && i.udpClientTable.hasDirectAssignmentBinding(key, destination, assignment) {
		return key, M.SocksaddrFromNetIP(destination), true
	}
	i.udpClientTable.setDirectAssignmentBinding(key, destination, sourceMAC, assignmentKeyInterfaceIndex, assignment)
	state, loaded := i.udpClientTable.load(key)
	if !loaded {
		return udpSessionKey{}, M.Socksaddr{}, false
	}
	if err = state.retainTCReturn(backend, client, destination); err != nil {
		i.udpWarnings.originalDestination.warn(i.logger, "retain TC eBPF UDP return route: ", err)
		return udpSessionKey{}, M.Socksaddr{}, false
	}
	cache.remember(key, destination, assignment)
	return key, M.SocksaddrFromNetIP(destination), true
}

func (i *Inbound) lookupProcessInfo(socketCookie uint64) *adapter.ConnectionOwner {
	if socketCookie == 0 {
		return nil
	}
	tracker := i.processOwners.Load()
	if tracker == nil {
		return nil
	}
	owner, err := (*tracker).LookupOwner(socketCookie)
	if err != nil {
		i.logger.Trace("lookup eBPF socket process owner: ", err)
		return nil
	}
	cacheKey := processInfoCacheKey{processID: owner.ProcessID, userID: owner.UserID}
	processInfo, pathErr, resolved := i.processInfoCache.loadOrResolve(cacheKey, func() (*adapter.ConnectionOwner, error) {
		return process.FindProcessInfoByPID(
			owner.ProcessID,
			owner.UserID,
			i.networkManager.PackageManager(),
		)
	})
	if resolved && pathErr != nil {
		i.logger.Trace("resolve eBPF socket process path: ", pathErr)
	}
	return processInfo
}

func (i *Inbound) prepareTCPacketConnection(
	_ M.Socksaddr,
	_ M.Socksaddr,
	key udpSessionKey,
) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	ctx := log.ContextWithNewID(i.ctx)
	clientState := i.udpClientTable.claimNATState(key)
	var writer N.PacketWriter
	if key.Scope == udpSessionScopeLocalCgroup {
		writer = &cgroupPacketWriter{inbound: i, key: key, clientState: clientState}
	} else {
		writer = &tcPacketWriter{inbound: i, key: key, clientState: clientState}
	}
	return true, ctx, writer, func(error) {
		cleanup := i.udpClientTable.deleteWithCleanup(key, clientState)
		for _, handle := range cleanup.tcReturns {
			handle.Release()
		}
		i.deleteCgroupUDPRedirects(cleanup.cgroupRedirects)
		i.deleteTCAssignments(key, cleanup.tcAssignments)
	}
}

func (i *Inbound) deleteTCAssignments(key udpSessionKey, assignments []tcAssignmentCleanup) {
	if len(assignments) == 0 || (key.Scope != udpSessionScopeLocalTC && key.Scope != udpSessionScopeSharedTC) {
		return
	}
	i.tcDataPlaneAccess.RLock()
	dataPlane := i.tcDataPlane
	i.tcDataPlaneAccess.RUnlock()
	if dataPlane == nil {
		return
	}
	backend := dataPlane.Backend()
	if backend == nil || backend.IsClosed() {
		return
	}
	for _, cleanup := range assignments {
		if _, err := backend.RemoveAssignmentIfMatch(
			commonEBPF.ProtocolUDP,
			key.Source,
			cleanup.destination,
			cleanup.keyInterfaceIndex,
			cleanup.assignment,
		); err != nil && !errors.Is(err, unix.EBADF) {
			i.udpWarnings.cleanup.warn(i.logger, "delete TC eBPF UDP assignment: ", err)
		}
	}
}

type tcPacketWriter struct {
	inbound        *Inbound
	key            udpSessionKey
	clientState    *udpClientState
	newReplySocket func(netip.AddrPort) (*net.UDPConn, func(), error)
}

func (w *tcPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	destinationAddress := destination.AddrPort()
	if _, err := w.ensureReplyBinding(destinationAddress); err != nil {
		var rejected udpReplyRejected
		rejected.reject(err)
		return rejected.err()
	}
	entry, release, err := w.inbound.udpReplySockets.get(destinationAddress, w.replySocketFactory())
	if err != nil {
		w.logReplySocketError(err)
		if errors.Is(err, errUDPReplySocketCapacity) {
			var rejected udpReplyRejected
			rejected.reject(err)
			return rejected.err()
		}
		return err
	}
	defer release()
	_, err = entry.conn.WriteToUDPAddrPort(buffer.Bytes(), w.key.Source)
	return udpio.DatagramWriteResult(err)
}

func (w *tcPacketWriter) ensureReplyBinding(destinationAddress netip.AddrPort) (udpRedirectBinding, error) {
	binding, loaded := w.clientState.redirectBinding(destinationAddress)
	if !loaded {
		if !w.clientState.hasAddressFamily(destinationAddress.Addr().Is4()) {
			return udpRedirectBinding{}, E.New("TC eBPF UDP reply alias limit reached or address family unavailable")
		}
		installed := w.inbound.udpClientTable.setDirectReplyBinding(
			w.key,
			w.clientState,
			destinationAddress,
		)
		if !installed {
			return udpRedirectBinding{}, E.New("TC eBPF UDP session closed or reply alias was rejected")
		}
		binding, loaded = w.clientState.redirectBinding(destinationAddress)
		if !loaded {
			return udpRedirectBinding{}, E.New("TC eBPF UDP reply binding is unavailable")
		}
	}
	if w.newReplySocket == nil && !binding.tcReturn.IsValid() {
		backend := w.inbound.tcBackend()
		if backend == nil {
			return udpRedirectBinding{}, E.New("TC eBPF backend is closed")
		}
		if err := w.clientState.retainTCReplyReturn(backend, destinationAddress); err != nil {
			return udpRedirectBinding{}, err
		}
	}
	return binding, nil
}

func (w *tcPacketWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	scratch := acquireUDPPacketGroups()
	defer releaseUDPPacketGroups(scratch)
	client := M.SocksaddrFromNetIP(w.key.Source)
	for index, destination := range destinations {
		group, _ := scratch.group(destination.AddrPort())
		group.buffers = append(group.buffers, buffers[index])
		group.destinations = append(group.destinations, client)
	}
	var (
		batchErr error
		rejected udpReplyRejected
	)
	for index := range scratch.groups {
		group := &scratch.groups[index]
		if _, err := w.ensureReplyBinding(group.source); err != nil {
			rejectUDPReplies(&rejected, group.buffers, err)
			continue
		}
		entry, release, err := w.inbound.udpReplySockets.get(group.source, w.replySocketFactory())
		if err != nil {
			w.logReplySocketError(err)
			if errors.Is(err, errUDPReplySocketCapacity) {
				rejectUDPReplies(&rejected, group.buffers, err)
				continue
			}
			buf.ReleaseMulti(group.buffers)
			batchErr = errors.Join(batchErr, err)
			continue
		}
		err = entry.writer.WritePacketBatch(group.buffers, group.destinations)
		release()
		batchErr = errors.Join(batchErr, err)
	}
	return errors.Join(batchErr, rejected.err())
}

func (w *tcPacketWriter) logReplySocketError(err error) {
	if errors.Is(err, errUDPReplySocketCapacity) {
		w.inbound.udpWarnings.replySocketCapacity.warn(
			w.inbound.logger,
			"UDP eBPF reply socket pool reached its global capacity; all sockets are currently in use",
		)
	}
}

func (w *tcPacketWriter) replySocketFactory() func(netip.AddrPort) (*net.UDPConn, func(), error) {
	if w.newReplySocket != nil {
		return w.newReplySocket
	}
	return w.inbound.newTCUDPReplySocket
}

var _ N.PacketBatchWriter = (*tcPacketWriter)(nil)

type cgroupRedirectBackend interface {
	LookupOriginal(protocol uint8, listenerDestination netip.AddrPort) (commonEBPF.OriginalDestination, error)
	DeleteRedirect(protocol uint8, listenerDestination netip.AddrPort) error
	IsClosed() bool
}

func (i *Inbound) deleteCgroupUDPRedirects(addresses []netip.Addr) {
	backend := i.cgroupBackendInstance()
	if backend == nil {
		return
	}
	i.deleteCgroupUDPRedirectsWith(backend, addresses)
}

func (i *Inbound) deleteCgroupUDPRedirectsWith(backend cgroupRedirectBackend, addresses []netip.Addr) {
	if backend == nil || len(addresses) == 0 {
		return
	}
	port := i.listeners.selectedPort()
	var retainedRecovery bool
	for _, address := range addresses {
		destination := netip.AddrPortFrom(address, port)
		_, lookupErr := backend.LookupOriginal(commonEBPF.ProtocolUDP, destination)
		if errors.Is(lookupErr, unix.ENOENT) {
			continue
		}
		if err := backend.DeleteRedirect(commonEBPF.ProtocolUDP, destination); err != nil && !errors.Is(err, unix.ENOENT) {
			i.udpWarnings.cleanup.warn(i.logger, "delete cgroup eBPF UDP redirect: ", err)
			if lookupErr == nil && !backend.IsClosed() {
				retainedRecovery = true
			}
			continue
		}
		retainedRecovery = true
	}
	if retainedRecovery {
		i.requestCgroupRecoveryExpirySweep()
	}
}

func (i *Inbound) newTCUDPReplySocket(source netip.AddrPort) (*net.UDPConn, func(), error) {
	network := "udp6"
	if source.Addr().Is4() {
		network = "udp4"
	}
	fragmentControl := control.DisableUDPFragment()
	if i.udpFragment {
		fragmentControl = control.EnableUDPFragment()
	}
	listenConfig := net.ListenConfig{Control: control.Append(
		listener.UDPSocketBufferControl(),
		// This socket is created outside common/listener.Listener, so it
		// must mirror ebpf.udp_fragment explicitly.
		fragmentControl,
	)}
	selfBypass := dialer.EBPFSelfBypassRegistryFrom(i.networkManager)
	listenConfig.Control = control.Append(listenConfig.Control, func(_ string, _ string, rawConn syscall.RawConn) error {
		err := control.Raw(rawConn, func(fd uintptr) error {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				return err
			}
			if source.Addr().Is4() {
				return unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			}
			if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
				return err
			}
			return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
		})
		if err != nil {
			return err
		}
		return nil
	})
	i.tcNamespaceAccess.RLock()
	defer i.tcNamespaceAccess.RUnlock()
	if i.tcNamespace == nil || i.tcNamespace.Path() == "" {
		return nil, nil, E.New("TC eBPF network namespace is closed")
	}
	packetConnection, err := listener.ListenNetworkNamespace(i.ctx, i.tcNamespace.Path(), func() (net.PacketConn, error) {
		return listenConfig.ListenPacket(i.ctx, network, source.String())
	})
	if err != nil {
		return nil, nil, E.Cause(err, "bind TC eBPF UDP reply socket to ", source)
	}
	udpConnection, loaded := packetConnection.(*net.UDPConn)
	if !loaded {
		_ = packetConnection.Close()
		return nil, nil, E.New("TC eBPF UDP reply socket has unexpected type")
	}
	var cleanup func()
	if selfBypass != nil {
		rawConn, rawErr := udpConnection.SyscallConn()
		if rawErr != nil {
			_ = packetConnection.Close()
			return nil, nil, rawErr
		}
		registration, registerErr := selfBypass.RegisterSocket(rawConn)
		if registerErr != nil {
			_ = packetConnection.Close()
			return nil, nil, E.Cause(registerErr, "register TC eBPF UDP reply socket")
		}
		if registration.Active() {
			cleanup = func() { _ = selfBypass.UnregisterCookie(registration.Cookie) }
		}
	}
	return udpConnection, cleanup, nil
}
