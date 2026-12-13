package route

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

var _ adapter.ConnectionManager = (*ConnectionManager)(nil)

type ConnectionManager struct {
	logger         logger.ContextLogger
	urlTestHistory *urltest.HistoryStorage
	access         sync.Mutex
	connections    list.List[io.Closer]
}

func NewConnectionManager(ctx context.Context, logger logger.ContextLogger) *ConnectionManager {
	return &ConnectionManager{
		logger:         logger,
		urlTestHistory: service.PtrFromContext[urltest.HistoryStorage](ctx),
	}
}

func (m *ConnectionManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		m.CloseAll()
		return nil
	})
	return nil
}

func (m *ConnectionManager) Count() int {
	m.access.Lock()
	defer m.access.Unlock()
	return m.connections.Len()
}

func (m *ConnectionManager) CloseAll() {
	m.access.Lock()
	var closers []io.Closer
	for element := m.connections.Front(); element != nil; {
		nextElement := element.Next()
		closers = append(closers, element.Value)
		m.connections.Remove(element)
		element = nextElement
	}
	m.access.Unlock()
	for _, closer := range closers {
		common.Close(closer)
	}
}

func (m *ConnectionManager) TrackConn(conn net.Conn) net.Conn {
	tracked := &trackedConn{
		Conn:        conn,
		socketOwner: socketOwner{original: conn},
		manager:     m,
	}
	m.access.Lock()
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

func (m *ConnectionManager) TrackPacketConn(conn net.PacketConn) net.PacketConn {
	tracked := &trackedPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		socketOwner:   socketOwner{original: conn},
		manager:       m,
	}
	m.access.Lock()
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

type dialFailureObserver struct {
	N.Dialer
	failed atomic.Bool
}

func (d *dialFailureObserver) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil && adapter.ShouldNotifyConnectionFailure(ctx, err) {
		d.failed.Store(true)
	}
	return conn, err
}

func (d *dialFailureObserver) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil && adapter.ShouldNotifyConnectionFailure(ctx, err) {
		d.failed.Store(true)
	}
	return conn, err
}

func notifyConnectionFailure(ctx context.Context, chain []adapter.Outbound, err error, observedFailure bool) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	if !observedFailure && !adapter.ShouldNotifyConnectionFailure(ctx, err) {
		return
	}
	for _, outbound := range chain {
		if listener, ok := outbound.(adapter.ConnectionFailureListener); ok {
			listener.OnConnectionFailure(ctx)
		}
	}
}

func (m *ConnectionManager) NewConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = adapter.WithContext(ctx, &metadata)
	var (
		remoteConn net.Conn
		err        error
		observer   dialFailureObserver
	)
	if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
		remoteConn, err = parallelDialer.DialParallelNetwork(ctx, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
	} else if len(metadata.DestinationAddresses) > 0 {
		if parallelDialer, isParallel := this.(N.ParallelDialer); isParallel {
			remoteConn, err = parallelDialer.DialParallel(ctx, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses)
		} else {
			observer.Dialer = this
			remoteConn, err = N.DialSerial(ctx, &observer, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses)
		}
	} else {
		remoteConn, err = this.DialContext(ctx, N.NetworkTCP, metadata.Destination)
	}
	if err != nil {
		var remoteString string
		if len(metadata.DestinationAddresses) > 0 {
			remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
		} else {
			remoteString = metadata.Destination.String()
		}
		var dialerString string
		if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
			dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
		}
		notifyConnectionFailure(ctx, metadata.OutboundChain, err, observer.failed.Load())
		err = E.Cause(err, "open connection to ", remoteString, dialerString)
		m.deleteURLTestHistory(metadata.OutboundChain, err)
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	if metadata.TLSFragment != "" {
		fragmentConn, fragmentErr := tf.NewConn(remoteConn, ctx, metadata.TLSFragment, metadata.TLSFragmentFallbackDelay)
		if fragmentErr != nil {
			fragmentErr = E.Cause(fragmentErr, "tls_fragment setup")
			remoteConn.Close()
			N.CloseOnHandshakeFailure(conn, onClose, fragmentErr)
			m.logger.ErrorContext(ctx, fragmentErr)
			return
		}
		remoteConn = fragmentConn
	}
	err = N.ReportConnHandshakeSuccess(conn, remoteConn)
	if err != nil {
		err = E.Cause(err, "report handshake success")
		remoteConn.Close()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	if metadata.TLSFragment == "" && metadata.TLSSpoof == "" {
		var spliced bool
		spliced, err = m.spliceConnection(ctx, conn, remoteConn, onClose)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			remoteConn.Close()
			m.logger.ErrorContext(ctx, err)
			return
		}
		if spliced {
			return
		}
	}
	if metadata.TLSSpoof != "" {
		spoofConn, spoofErr := tlsspoof.NewConn(remoteConn, metadata.TLSSpoofMethod, metadata.TLSSpoof)
		if spoofErr != nil {
			spoofErr = E.Cause(spoofErr, "tls_spoof setup")
			remoteConn.Close()
			N.CloseOnHandshakeFailure(conn, onClose, spoofErr)
			m.logger.ErrorContext(ctx, spoofErr)
			return
		}
		remoteConn = spoofConn
	}
	var done atomic.Bool
	if closed, _ := m.kickWriteHandshake(ctx, remoteConn, conn, false, true, &done, onClose); closed {
		return
	}
	waitPayload := !sniff.Skip(&metadata) && !E.IsTimeout(metadata.SniffError)
	closed, sourceEOF := m.kickWriteHandshake(ctx, conn, remoteConn, waitPayload, false, &done, onClose)
	if closed {
		return
	}
	if sourceEOF {
		go m.finishConnectionCopy(ctx, conn, remoteConn, nil, false, &done, onClose)
	} else {
		go m.connectionCopy(ctx, conn, remoteConn, false, &done, onClose)
	}
	go m.connectionCopy(ctx, remoteConn, conn, true, &done, onClose)
}

func (m *ConnectionManager) NewPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = adapter.WithContext(ctx, &metadata)
	var (
		remotePacketConn   net.PacketConn
		remoteConn         net.Conn
		destinationAddress netip.Addr
		err                error
		observer           dialFailureObserver
	)
	if metadata.UDPConnect {
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remoteConn, err = parallelDialer.DialParallelNetwork(ctx, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
		} else if len(metadata.DestinationAddresses) > 0 {
			if parallelDialer, isParallel := this.(N.ParallelDialer); isParallel {
				remoteConn, err = parallelDialer.DialParallel(ctx, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses)
			} else {
				observer.Dialer = this
				remoteConn, err = N.DialSerial(ctx, &observer, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses)
			}
		} else {
			remoteConn, err = this.DialContext(ctx, N.NetworkUDP, metadata.Destination)
		}
		if err != nil {
			var remoteString string
			if len(metadata.DestinationAddresses) > 0 {
				remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
			} else {
				remoteString = metadata.Destination.String()
			}
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			notifyConnectionFailure(ctx, metadata.OutboundChain, err, observer.failed.Load())
			err = E.Cause(err, "open packet connection to ", remoteString, dialerString)
			m.deleteURLTestHistory(metadata.OutboundChain, err)
			N.CloseOnHandshakeFailure(conn, onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		remotePacketConn = bufio.NewUnbindPacketConn(remoteConn)
		connRemoteAddr := M.AddrFromNet(remoteConn.RemoteAddr())
		if connRemoteAddr != metadata.Destination.Addr {
			destinationAddress = connRemoteAddr
		}
		if _, isLocalEndpoint := this.(adapter.LocalAddressEndpoint); isLocalEndpoint {
			expectedDest := metadata.Destination
			if connRemoteAddr.IsValid() {
				expectedDest = M.SocksaddrFrom(connRemoteAddr.Unmap(), metadata.Destination.Port)
			}
			remotePacketConn = newConnectedEndpointPacketConn(remotePacketConn, expectedDest)
		}
	} else {
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remotePacketConn, destinationAddress, err = parallelDialer.ListenSerialNetworkPacket(ctx, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy)
		} else if len(metadata.DestinationAddresses) > 0 {
			observer.Dialer = this
			remotePacketConn, destinationAddress, err = N.ListenSerial(ctx, &observer, metadata.Destination, metadata.DestinationAddresses)
		} else if packetDialer, withDestination := this.(dialer.PacketDialerWithDestination); withDestination {
			remotePacketConn, destinationAddress, err = packetDialer.ListenPacketWithDestination(ctx, metadata.Destination)
		} else {
			remotePacketConn, err = this.ListenPacket(ctx, metadata.Destination)
		}
		if err != nil {
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			notifyConnectionFailure(ctx, metadata.OutboundChain, err, observer.failed.Load())
			err = E.Cause(err, "listen packet connection", dialerString)
			m.deleteURLTestHistory(metadata.OutboundChain, err)
			N.CloseOnHandshakeFailure(conn, onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		if destinationAddress == metadata.Destination.Addr {
			destinationAddress = netip.Addr{}
		}
	}
	err = N.ReportPacketConnHandshakeSuccess(conn, remotePacketConn)
	if err != nil {
		err = E.Cause(err, "report handshake success")
		remotePacketConn.Close()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	udpTimeout := packetTimeout(&metadata)
	var (
		spliceRemote any = remotePacketConn
		spliced      bool
	)
	if remoteConn != nil {
		if _, isFilteredConnected := remotePacketConn.(*connectedEndpointPacketConn); !isFilteredConnected {
			spliceRemote = remoteConn
		}
	}
	conn, spliced = m.splicePacketConnection(ctx, conn, spliceRemote, &metadata, destinationAddress, udpTimeout, onClose)
	if spliced {
		return
	}
	if fakeIPConn, isFakeIPNAT := common.Cast[*fakeIPNATPacketConn](conn); isFakeIPNAT {
		if destinationAddress.IsValid() {
			fakeIPConn.UpdateDestination(destinationAddress)
		}
		_, isLocalEndpoint := this.(adapter.LocalAddressEndpoint)
		if endpoint.IsLocalPacketConn(remotePacketConn) || (metadata.UDPConnect && isLocalEndpoint) {
			fakeIPConn.SetTargetLocked(true)
		}
	} else if destinationAddress.IsValid() {
		var originDestination M.Socksaddr
		if metadata.RouteOriginalDestination.IsValid() {
			originDestination = metadata.RouteOriginalDestination
		} else {
			originDestination = metadata.Destination
		}
		if natConn, loaded := common.Cast[bufio.NATPacketConn](conn); loaded {
			natConn.UpdateDestination(destinationAddress)
			if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination.Port != metadata.Destination.Port {
				remotePacketConn = bufio.NewDestinationNATPacketConn(
					bufio.NewPacketConn(remotePacketConn),
					M.SocksaddrFrom(destinationAddress, metadata.Destination.Port),
					M.SocksaddrFrom(destinationAddress, metadata.RouteOriginalDestination.Port),
				)
			}
		} else {
			destination := M.SocksaddrFrom(destinationAddress, metadata.Destination.Port)
			if metadata.Destination != destination {
				if metadata.UDPDisableDomainUnmapping {
					if originDestination.Port != destination.Port {
						remotePacketConn = newUnidirectionalPortNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
					} else {
						remotePacketConn = bufio.NewUnidirectionalNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
					}
				} else if originDestination.Port != destination.Port {
					remotePacketConn = bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				} else {
					remotePacketConn = bufio.NewNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				}
			} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
				remotePacketConn = wrapRouteOverrideNATPacketConn(remotePacketConn, metadata)
			}
		}
	} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
		remotePacketConn = wrapRouteOverrideNATPacketConn(remotePacketConn, metadata)
	}
	if udpTimeout > 0 {
		ctx, conn = canceler.NewPacketConn(ctx, conn, udpTimeout)
	}
	destination := bufio.NewPacketConn(remotePacketConn)
	var done atomic.Bool
	go m.packetConnectionCopy(ctx, conn, destination, false, &done, onClose)
	go m.packetConnectionCopy(ctx, destination, conn, true, &done, onClose)
}

func wrapRouteOverrideNATPacketConn(remotePacketConn net.PacketConn, metadata adapter.InboundContext) net.PacketConn {
	if metadata.UDPDisableDomainUnmapping && metadata.RouteOriginalDestination.IsDomain() && metadata.Destination.IsIP() {
		if metadata.RouteOriginalDestination.Port != metadata.Destination.Port {
			return newUnidirectionalPortNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
		}
		return bufio.NewUnidirectionalNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
	}
	return bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
}

func (m *ConnectionManager) deleteURLTestHistory(chain []adapter.Outbound, err error) {
	if !adapter.ShouldDeleteURLTestHistory(err) {
		return
	}
	urlTestGroups := common.FilterIsInstance(chain, func(it adapter.Outbound) (adapter.URLTestGroup, bool) {
		group, isURLTestGroup := it.(adapter.URLTestGroup)
		return group, isURLTestGroup
	})
	if len(urlTestGroups) == 0 {
		return
	}
	m.urlTestHistory.DeleteURLTestHistory(chain[len(chain)-1].Tag())
	for _, group := range slices.Backward(urlTestGroups) {
		group.PerformUpdateCheck()
	}
}

// connectedEndpointPacketConn enforces that a connected UDP socket opened on a
// LocalAddressEndpoint only transmits packets matching its established logical
// destination, preventing multi-target UDP sessions (e.g. SOCKS5 UDP with
// udp_connect) from sending later packets destined for the endpoint's own
// address into a tunnel socket connected to a remote peer.
type connectedEndpointPacketConn struct {
	N.NetPacketConn
	expected M.Socksaddr
}

func newConnectedEndpointPacketConn(conn net.PacketConn, expected M.Socksaddr) *connectedEndpointPacketConn {
	if expected.IsIP() {
		expected = M.SocksaddrFrom(expected.Addr.Unmap(), expected.Port)
	}
	return &connectedEndpointPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		expected:      expected,
	}
}

func (c *connectedEndpointPacketConn) matches(destination M.Socksaddr) bool {
	if !c.expected.IsValid() {
		return true
	}
	if destination.IsIP() {
		destination = M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	}
	return destination == c.expected
}

func (c *connectedEndpointPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.matches(M.SocksaddrFromNet(addr)) {
		return len(p), nil
	}
	return c.NetPacketConn.WriteTo(p, addr)
}

func (c *connectedEndpointPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if !c.matches(destination) {
		buffer.Release()
		return nil
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *connectedEndpointPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &connectedEndpointPacketBatchWriter{c, writer}, true
}

func (c *connectedEndpointPacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	return nil, false
}

type connectedEndpointPacketBatchWriter struct {
	*connectedEndpointPacketConn
	writer N.PacketBatchWriter
}

func (w *connectedEndpointPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	writeIndex := 0
	for index, destination := range destinations {
		if !w.matches(destination) {
			buffers[index].Release()
			continue
		}
		buffers[writeIndex] = buffers[index]
		destinations[writeIndex] = destination
		writeIndex++
	}
	if writeIndex == 0 {
		return nil
	}
	return w.writer.WritePacketBatch(buffers[:writeIndex], destinations[:writeIndex])
}

// unidirectionalPortNATPacketConn translates outbound packets from destination
// (original domain + original port) to origin (resolved IP + override port),
// while on inbound reads it keeps the resolved IP (honoring
// udp_disable_domain_unmapping) and only maps the overridden port back to the
// client's original port.
type unidirectionalPortNATPacketConn struct {
	N.NetPacketConn
	origin      M.Socksaddr
	destination M.Socksaddr
}

func newUnidirectionalPortNATPacketConn(conn N.NetPacketConn, origin M.Socksaddr, destination M.Socksaddr) *unidirectionalPortNATPacketConn {
	return &unidirectionalPortNATPacketConn{
		NetPacketConn: conn,
		origin:        origin,
		destination:   destination,
	}
}

func (c *unidirectionalPortNATPacketConn) rewriteRead(addr M.Socksaddr) M.Socksaddr {
	if addr.Addr.Unmap() == c.origin.Addr.Unmap() && addr.Port == c.origin.Port {
		return M.SocksaddrFrom(addr.Addr, c.destination.Port)
	}
	return addr
}

func (c *unidirectionalPortNATPacketConn) rewriteWrite(addr M.Socksaddr) M.Socksaddr {
	if addr == c.destination {
		return c.origin
	}
	return addr
}

func (c *unidirectionalPortNATPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.NetPacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	return n, c.rewriteRead(M.SocksaddrFromNet(addr)).UDPAddr(), nil
}

func (c *unidirectionalPortNATPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.NetPacketConn.WriteTo(p, c.rewriteWrite(M.SocksaddrFromNet(addr)).UDPAddr())
}

func (c *unidirectionalPortNATPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.NetPacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	return c.rewriteRead(destination), nil
}

func (c *unidirectionalPortNATPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return c.NetPacketConn.WritePacket(buffer, c.rewriteWrite(destination))
}

func (c *unidirectionalPortNATPacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &unidirectionalPortNATBatchWriter{c, writer}, true
}

func (c *unidirectionalPortNATPacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	return nil, false
}

type unidirectionalPortNATBatchWriter struct {
	*unidirectionalPortNATPacketConn
	writer N.PacketBatchWriter
}

func (w *unidirectionalPortNATBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, destination := range destinations {
		destinations[index] = w.rewriteWrite(destination)
	}
	return w.writer.WritePacketBatch(buffers, destinations)
}

func (m *ConnectionManager) connectionCopy(ctx context.Context, source net.Conn, destination net.Conn, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyWithIncreateBuffer(destination, source, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
	m.finishConnectionCopy(ctx, source, destination, err, direction, done, onClose)
}

func (m *ConnectionManager) finishConnectionCopy(ctx context.Context, source net.Conn, destination net.Conn, err error, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	if err != nil {
		common.Close(source, destination)
	} else {
		destinationWriter, _ := N.UnwrapCountWriter(destination, nil)
		duplexDst, isDuplex := N.UnwrapWriter(destinationWriter).(N.WriteCloser)
		if isDuplex {
			err = duplexDst.CloseWrite()
			if err != nil {
				common.Close(source, destination)
			}
		} else {
			destination.Close()
		}
	}
	if done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
		common.Close(source, destination)
	}
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "connection upload finished")
		} else if isSnellRemoteEOF(err) {
			m.logger.DebugContext(ctx, "connection upload closed: ", err)
		} else if !E.IsClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection upload closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection upload closed")
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "connection download finished")
		} else if isSnellRemoteEOF(err) {
			m.logger.DebugContext(ctx, "connection download closed: ", err)
		} else if !E.IsClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection download closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection download closed")
		}
	}
}

func isSnellRemoteEOF(err error) bool {
	// Follow single-error wrappers only. A joined error may contain another
	// failure that must retain its normal log level.
	for err != nil {
		if response, ok := err.(*snell.ServerResponseError); ok {
			return response.IsRemoteEOF()
		}
		err = errors.Unwrap(err)
	}
	return false
}

func (m *ConnectionManager) kickWriteHandshake(ctx context.Context, source net.Conn, destination net.Conn, waitPayload bool, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) (bool, bool) {
	if !N.NeedHandshakeForWrite(destination) {
		return false, false
	}
	sourceReader, readCounters := N.UnwrapCountReader(source, nil)
	destinationWriter, writeCounters := N.UnwrapCountWriter(destination, nil)
	var (
		payload   *buf.Buffer
		sourceEOF bool
		err       error
	)
	if cachedReader, ok := sourceReader.(N.CachedReader); ok {
		payload = cachedReader.ReadCached()
	}
	if payload == nil && waitPayload && source.SetReadDeadline(time.Now().Add(C.ReadPayloadTimeout)) == nil {
		sourceReader, readCounters = N.UnwrapCountReader(source, nil)
		payload = buf.NewPacket()
		_, err = payload.ReadOnceFrom(sourceReader)
		_ = source.SetReadDeadline(time.Time{})
		if errors.Is(err, io.EOF) {
			sourceEOF = true
			err = nil
		} else if E.IsTimeout(err) {
			err = nil
		} else if err != nil {
			err = E.Cause(err, "read payload")
		}
		if err != nil || payload.IsEmpty() {
			payload.Release()
			payload = nil
		}
	}
	switch {
	case err != nil:
	case payload != nil:
		dataLen := payload.Len()
		_, err = destinationWriter.Write(payload.Bytes())
		payload.Release()
		if err == nil {
			for _, counter := range readCounters {
				counter(int64(dataLen))
			}
			for _, counter := range writeCounters {
				counter(int64(dataLen))
			}
			return false, sourceEOF
		}
	default:
		_ = destination.SetWriteDeadline(time.Now().Add(C.ReadPayloadTimeout))
		_, err = destinationWriter.Write(nil)
		_ = destination.SetWriteDeadline(time.Time{})
		if err == nil || E.IsMulti(err, os.ErrInvalid, context.DeadlineExceeded, io.EOF) || E.IsTimeout(err) {
			return false, sourceEOF
		}
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(source, destination)
	if !direction {
		m.logger.ErrorContext(ctx, "connection upload handshake: ", err)
	} else {
		m.logger.ErrorContext(ctx, "connection download handshake: ", err)
	}
	return true, false
}

func (m *ConnectionManager) packetConnectionCopy(ctx context.Context, source N.PacketReader, destination N.PacketWriter, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyPacket(destination, source)
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "packet upload finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet upload closed")
		} else {
			m.logger.DebugContext(ctx, "packet upload closed: ", err)
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "packet download finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet download closed")
		} else {
			m.logger.DebugContext(ctx, "packet download closed: ", err)
		}
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(source, destination)
}

type socketOwner struct {
	access   sync.Mutex
	original io.Closer
	owner    io.Closer
	closed   bool
}

func (o *socketOwner) Attach(closer io.Closer) (io.Closer, bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if o.closed || o.owner != nil {
		return nil, false
	}
	o.owner = closer
	return o.original, true
}

func (o *socketOwner) detach() bool {
	o.access.Lock()
	defer o.access.Unlock()
	o.owner = nil
	return o.closed
}

func (o *socketOwner) close() bool {
	o.access.Lock()
	o.closed = true
	owner := o.owner
	o.access.Unlock()
	if owner == nil {
		return false
	}
	owner.Close()
	return true
}

type trackedConn struct {
	net.Conn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.Conn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedConn) Detach() {
	if c.socketOwner.detach() {
		c.Conn.Close()
	}
}

func (c *trackedConn) Close() error {
	c.manager.access.Lock()
	c.manager.connections.Remove(c.element)
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.Conn.Close()
}

func (c *trackedConn) Upstream() any {
	return c.Conn
}

func (c *trackedConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedConn) WriterReplaceable() bool {
	return true
}

type trackedPacketConn struct {
	N.NetPacketConn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedPacketConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.NetPacketConn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedPacketConn) Detach() {
	if c.socketOwner.detach() {
		c.NetPacketConn.Close()
	}
}

func (c *trackedPacketConn) Close() error {
	c.manager.access.Lock()
	c.manager.connections.Remove(c.element)
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.NetPacketConn.Close()
}

func (c *trackedPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *trackedPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedPacketConn) WriterReplaceable() bool {
	return true
}

var (
	_ tun.SpliceSocket = (*trackedConn)(nil)
	_ tun.SpliceSocket = (*trackedPacketConn)(nil)
)
