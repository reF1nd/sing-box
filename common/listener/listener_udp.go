package listener

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/redir"
	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common/buf"
	sBufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const udpOutputBatchSize = 128

type oobPacketBatchHandler interface {
	NewOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr)
}

func (l *Listener) ListenUDP() (net.PacketConn, error) {
	return l.ListenUDPWithConfig(net.ListenConfig{})
}

func (l *Listener) ListenUDPWithConfig(listenConfig net.ListenConfig) (net.PacketConn, error) {
	bindAddr := M.SocksaddrFrom(l.listenOptions.Listen.Build(netip.AddrFrom4([4]byte{127, 0, 0, 1})), l.listenOptions.ListenPort)
	var followInterface func(conn syscall.Conn)
	listenConfig.Control = control.Append(listenConfig.Control, l.socketControl)
	if l.listenOptions.BindInterface != "" {
		var bindFunc control.Func
		bindFunc, followInterface = l.followBindInterface()
		listenConfig.Control = control.Append(listenConfig.Control, bindFunc)
	}
	if l.listenOptions.RoutingMark != 0 {
		listenConfig.Control = control.Append(listenConfig.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
	}
	if l.listenOptions.ReuseAddr {
		listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
	}
	var udpFragment bool
	if l.listenOptions.UDPFragment != nil {
		udpFragment = *l.listenOptions.UDPFragment
	} else {
		udpFragment = l.listenOptions.UDPFragmentDefault
	}
	if udpFragment {
		listenConfig.Control = control.Append(listenConfig.Control, control.EnableUDPFragment())
	} else {
		listenConfig.Control = control.Append(listenConfig.Control, control.DisableUDPFragment())
	}
	if l.tproxy {
		listenConfig.Control = control.Append(listenConfig.Control, func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return redir.TProxy(fd, !strings.HasSuffix(network, "4"), true)
			})
		})
	}
	udpConn, err := ListenNetworkNamespace[net.PacketConn](l.ctx, l.listenOptions.NetNs, func() (net.PacketConn, error) {
		return listenConfig.ListenPacket(l.ctx, M.NetworkFromNetAddr(N.NetworkUDP, bindAddr.Addr), bindAddr.String())
	})
	if err != nil {
		return nil, err
	}
	rawUDPConn := udpConn.(*net.UDPConn)
	if !l.disablePacketOutput && l.listenOptions.NetNs == "" {
		cleanup, registerErr := registerEBPFSelfBypassUDP(l.ctx, rawUDPConn)
		if registerErr != nil {
			_ = rawUDPConn.Close()
			return nil, registerErr
		}
		l.addEBPFCleanup(cleanup)
	}
	l.udpConn = rawUDPConn
	l.udpAddr = bindAddr
	if followInterface != nil {
		followInterface(l.udpConn)
	}
	if !l.disableLog {
		l.logger.Info("udp server started at ", udpConn.LocalAddr())
	}
	return udpConn, err
}

func (l *Listener) DialContext(dialer net.Dialer, ctx context.Context, network string, address string) (net.Conn, error) {
	return ListenNetworkNamespace[net.Conn](l.ctx, l.listenOptions.NetNs, func() (net.Conn, error) {
		if l.listenOptions.BindInterface != "" {
			dialer.Control = control.Append(dialer.Control, l.bindInterfaceFunc())
		}
		if l.listenOptions.RoutingMark != 0 {
			dialer.Control = control.Append(dialer.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
		}
		if l.listenOptions.ReuseAddr {
			dialer.Control = control.Append(dialer.Control, control.ReuseAddr())
		}
		return dialer.DialContext(ctx, network, address)
	})
}

func (l *Listener) ListenPacket(listenConfig net.ListenConfig, ctx context.Context, network string, address string) (net.PacketConn, error) {
	packetConn, cleanup, err := l.ListenPacketWithCleanup(listenConfig, ctx, network, address)
	if err != nil {
		return nil, err
	}
	l.addEBPFCleanup(cleanup)
	return packetConn, nil
}

// ListenPacketWithCleanup binds a packet socket like ListenPacket, but returns
// any eBPF self-bypass cleanup callback directly to the caller instead of
// binding its lifetime to Listener.Close. Callers that close short-lived or
// session-scoped UDP sockets before Listener.Close should invoke cleanup before
// closing the socket so the cookie is unregistered while the FD is still open.
func (l *Listener) ListenPacketWithCleanup(listenConfig net.ListenConfig, ctx context.Context, network string, address string) (net.PacketConn, func(), error) {
	packetConn, err := ListenNetworkNamespace[net.PacketConn](l.ctx, l.listenOptions.NetNs, func() (net.PacketConn, error) {
		if l.listenOptions.BindInterface != "" {
			listenConfig.Control = control.Append(listenConfig.Control, l.bindInterfaceFunc())
		}
		if l.listenOptions.RoutingMark != 0 {
			listenConfig.Control = control.Append(listenConfig.Control, control.RoutingMark(uint32(l.listenOptions.RoutingMark)))
		}
		if l.listenOptions.ReuseAddr {
			listenConfig.Control = control.Append(listenConfig.Control, control.ReuseAddr())
		}
		return listenConfig.ListenPacket(ctx, network, address)
	})
	if err != nil {
		return nil, nil, err
	}
	var cleanup func()
	if !l.disablePacketOutput && l.listenOptions.NetNs == "" {
		if rawUDPConn, ok := packetConn.(*net.UDPConn); ok {
			var registerErr error
			cleanup, registerErr = registerEBPFSelfBypassUDP(l.ctx, rawUDPConn)
			if registerErr != nil {
				_ = packetConn.Close()
				return nil, nil, registerErr
			}
		}
	}
	return packetConn, cleanup, nil
}

func (l *Listener) UDPAddr() M.Socksaddr {
	return l.udpAddr
}

func (l *Listener) PacketWriter() N.PacketWriter {
	return (*packetWriter)(l)
}

func (l *Listener) loopUDPIn() {
	defer close(l.packetOutboundClosed)
	if l.oobPacketHandler != nil {
		if batchHandler, isBatchHandler := l.oobPacketHandler.(oobPacketBatchHandler); isBatchHandler {
			if readWaiter, created := udpio.NewOOBPacketBatchReadWaiter(l.udpConn, 1024); created {
				readWaiter.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: sBufio.DefaultPacketReadBatchSize})
				l.udpReadAccess.Lock()
				l.udpBatchReader = readWaiter
				l.udpReadAccess.Unlock()
				l.loopUDPInOOBBatch(batchHandler, readWaiter)
				return
			}
		}
	} else {
		if batchHandler, isBatchHandler := l.packetHandler.(adapter.PacketBatchHandler); isBatchHandler {
			packetConn := sBufio.NewPacketConn(l.udpConn)
			if readWaiter, created := sBufio.CreatePacketBatchReadWaiter(packetConn); created {
				l.loopUDPInBatch(batchHandler, readWaiter)
				return
			}
		}
	}
	var (
		buffer    *buf.Buffer
		readCount int
	)
	if !l.threadUnsafePacketWriter {
		buffer = buf.NewPacket()
		defer buffer.Release()
		buffer.IncRef()
		defer buffer.DecRef()
	}
	if l.oobPacketHandler != nil {
		oob := make([]byte, 1024)
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, oobN, _, addr, err := l.udpConn.ReadMsgUDPAddrPort(buffer.FreeBytes(), oob)
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				l.udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			l.oobPacketHandler.NewPacket(buffer, oob[:oobN], M.SocksaddrFromNetIP(addr).Unwrap())
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	} else {
		for {
			if l.threadUnsafePacketWriter {
				buffer = buf.NewPacket()
			} else {
				buffer.Reset()
			}
			n, addr, err := l.udpConn.ReadFromUDPAddrPort(buffer.FreeBytes())
			if err != nil {
				if l.threadUnsafePacketWriter {
					buffer.Release()
				}
				if l.shutdown.Load() && E.IsClosed(err) {
					return
				}
				l.udpConn.Close()
				l.logger.Error("udp listener closed: ", err)
				return
			}
			buffer.Truncate(n)
			l.packetHandler.NewPacket(buffer, M.SocksaddrFromNetIP(addr).Unwrap())
			readCount++
			if readCount == sBufio.DefaultPacketReadBatchSize {
				readCount = 0
				runtime.Gosched()
			}
		}
	}
}

func (l *Listener) UDPReadDiagnostics() (udpio.OOBPacketBatchReadDiagnostics, bool) {
	l.udpReadAccess.RLock()
	reader := l.udpBatchReader
	l.udpReadAccess.RUnlock()
	if reader == nil {
		return udpio.OOBPacketBatchReadDiagnostics{}, false
	}
	return reader.Diagnostics(), true
}

func (l *Listener) loopUDPInOOBBatch(handler oobPacketBatchHandler, reader udpio.OOBPacketBatchReadWaiter) {
	batchSize := sBufio.DefaultPacketReadBatchSize
	for {
		fullBatchesBefore := reader.Diagnostics().FullBatches
		buffers, oobs, sources, err := reader.WaitReadOOBPackets()
		if err != nil {
			buf.ReleaseMulti(buffers)
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.udpConn.Close()
			l.logger.Error("UDP listener closed: ", err)
			return
		}
		fullBatch := len(buffers) >= batchSize || reader.Diagnostics().FullBatches > fullBatchesBefore
		handler.NewOOBPacketBatch(buffers, oobs, sources)
		if fullBatch {
			runtime.Gosched()
		}
	}
}

func (l *Listener) loopUDPInBatch(handler adapter.PacketBatchHandler, readWaiter N.PacketBatchReadWaiter) {
	readWaitOptions := N.ReadWaitOptions{
		BatchSize: sBufio.DefaultPacketReadBatchSize,
	}
	readWaiter.InitializeReadWaiter(readWaitOptions)
	for {
		buffers, sources, err := readWaiter.WaitReadPackets()
		if err != nil {
			buf.ReleaseMulti(buffers)
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.udpConn.Close()
			l.logger.Error("udp listener closed: ", err)
			return
		}
		fullBatch := len(buffers) == readWaitOptions.BatchSize
		handler.NewPacketBatch(buffers, sources)
		if fullBatch {
			runtime.Gosched()
		}
	}
}

func (l *Listener) loopUDPOut() {
	packetConn := sBufio.NewPacketConn(l.udpConn)
	batchWriter := sBufio.NewPacketBatchWriter(packetConn)
	packets := make([]*N.PacketBuffer, 0, udpOutputBatchSize)
	buffers := make([]*buf.Buffer, 0, udpOutputBatchSize)
	destinations := make([]M.Socksaddr, 0, udpOutputBatchSize)
	for {
		select {
		case packet := <-l.packetOutbound:
			packets = append(packets, packet)
		case <-l.packetOutboundClosed:
			l.releasePacketOutbound()
			return
		}
	drain:
		for len(packets) < udpOutputBatchSize {
			select {
			case packet := <-l.packetOutbound:
				packets = append(packets, packet)
			default:
				break drain
			}
		}
		for _, packet := range packets {
			buffers = append(buffers, packet.Buffer)
			destinations = append(destinations, packet.Destination)
		}
		err := batchWriter.WritePacketBatch(buffers, destinations)
		for _, packet := range packets {
			N.PutPacketBuffer(packet)
		}
		packets = packets[:0]
		buffers = buffers[:0]
		destinations = destinations[:0]
		if err != nil && !N.IsPacketTooBig(err) {
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.logger.Error("udp listener write back: ", err)
		}
	}
}

func (l *Listener) releasePacketOutbound() {
	for {
		select {
		case packet := <-l.packetOutbound:
			packet.Buffer.Release()
			N.PutPacketBuffer(packet)
		default:
			return
		}
	}
}

type packetWriter Listener

func (w *packetWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	packet := N.NewPacketBuffer()
	packet.Buffer = buffer
	packet.Destination = destination
	select {
	case w.packetOutbound <- packet:
		return nil
	default:
		buffer.Release()
		N.PutPacketBuffer(packet)
		if w.shutdown.Load() {
			return os.ErrClosed
		}
		w.logger.Trace("dropped packet to ", destination)
		return nil
	}
}

func (w *packetWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, buffer := range buffers {
		packet := N.NewPacketBuffer()
		packet.Buffer = buffer
		packet.Destination = destinations[index]
		select {
		case w.packetOutbound <- packet:
		default:
			buffer.Release()
			N.PutPacketBuffer(packet)
			buf.ReleaseMulti(buffers[index+1:])
			if w.shutdown.Load() {
				return os.ErrClosed
			}
			w.logger.Trace("dropped packet batch to ", destinations[index])
			return nil
		}
	}
	return nil
}

func (w *packetWriter) WriteIsThreadUnsafe() {
}
