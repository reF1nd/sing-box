package iponly

import (
	"net"
	"net/netip"
	"os"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type PacketConn struct {
	N.NetPacketConn
	logger       logger.Logger
	reject       func(netip.Addr) bool
	rejectTarget func(M.Socksaddr) bool
}

func NewPacketConn(logger logger.Logger, conn net.PacketConn) *PacketConn {
	return &PacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		logger:        logger,
	}
}

func NewPacketConnWithFilter(logger logger.Logger, conn net.PacketConn, reject func(netip.Addr) bool) *PacketConn {
	return &PacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		logger:        logger,
		reject:        reject,
	}
}

func NewPacketConnWithTargetFilter(logger logger.Logger, conn net.PacketConn, rejectTarget func(M.Socksaddr) bool) *PacketConn {
	return &PacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		logger:        logger,
		rejectTarget:  rejectTarget,
	}
}

func (c *PacketConn) HasFilter() bool {
	return c.reject != nil || c.rejectTarget != nil
}

func (c *PacketConn) Rejects(addr netip.Addr) bool {
	return c.reject != nil && addr.IsValid() && c.reject(addr)
}

func (c *PacketConn) RejectsDestination(destination M.Socksaddr) bool {
	if !destination.IsIP() {
		return false
	}
	if c.rejectTarget != nil && c.rejectTarget(destination) {
		return true
	}
	return c.reject != nil && c.reject(destination.Addr)
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		c.logger.Debug("dropped packet to non-IP destination ", destination)
		return len(p), nil
	}
	if c.RejectsDestination(destination) {
		c.logger.Debug("dropped packet to local endpoint destination ", destination)
		return len(p), nil
	}
	return c.NetPacketConn.WriteTo(p, addr)
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if !destination.IsIP() {
		buffer.Release()
		c.logger.Debug("dropped packet to non-IP destination ", destination)
		return nil
	}
	if c.RejectsDestination(destination) {
		buffer.Release()
		c.logger.Debug("dropped packet to local endpoint destination ", destination)
		return nil
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *PacketConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(c.NetPacketConn)
	if !created {
		return nil, false
	}
	return &packetBatchWriter{c, writer}, true
}

func (c *PacketConn) CreateConnectedPacketBatchWriter() (N.ConnectedPacketBatchWriter, bool) {
	if c.HasFilter() {
		return nil, false
	}
	return bufio.CreateConnectedPacketBatchWriter(c.NetPacketConn)
}

func (c *PacketConn) ReaderReplaceable() bool {
	return true
}

func (c *PacketConn) Upstream() any {
	return c.NetPacketConn
}

type packetBatchWriter struct {
	*PacketConn
	writer N.PacketBatchWriter
}

func (w *packetBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	writeIndex := 0
	for index, destination := range destinations {
		if !destination.IsIP() {
			buffers[index].Release()
			w.logger.Debug("dropped packet to non-IP destination ", destination)
			continue
		}
		if w.RejectsDestination(destination) {
			buffers[index].Release()
			w.logger.Debug("dropped packet to local endpoint destination ", destination)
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

var (
	_ N.NetPacketConn                    = (*PacketConn)(nil)
	_ N.PacketBatchWriteCreator          = (*PacketConn)(nil)
	_ N.ConnectedPacketBatchWriteCreator = (*PacketConn)(nil)
)
