package udpio

import (
	"net"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// OOBPacketBatchReadWaiter receives packet payloads and their associated
// ancillary data in one operation. Returned buffers belong to the caller;
// all returned slices remain valid only until the next wait call. Copy the
// buffer-pointer slice before retaining a batch asynchronously; buffer objects
// themselves remain owned by the caller until released.
type OOBPacketBatchReadWaiter interface {
	N.ReadWaitable
	WaitReadOOBPackets() (buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr, err error)
	Diagnostics() OOBPacketBatchReadDiagnostics
}

// OOBPacketBatchReadDiagnostics is a lock-free snapshot of one receive
// socket. KernelDrops is the latest SO_RXQ_OVFL value reported by Linux for
// that socket; the other counters start when this reader is created.
type OOBPacketBatchReadDiagnostics struct {
	GROEnabled       bool
	BatchSize        int
	ReadBuffer       int
	KernelDrops      uint64
	ReadBatches      uint64
	FullBatches      uint64
	MaxBatch         uint64
	PartialBatches   uint64
	ReceivedMessages uint64
	Datagrams        uint64
	GROPackets       uint64
	GROSegments      uint64
	Truncated        uint64
}

// OOBPacketBatchWriter writes one ancillary-data message per packet and takes
// ownership of every buffer, including when the write fails. An empty OOB
// slice sends ordinary datagrams. DatagramWriteDrops reports packet-local
// losses after processing the batch; other errors remain fatal to the caller.
type OOBPacketBatchWriter interface {
	N.PacketBatchWriter
	WriteOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, destinations []M.Socksaddr) error
}

func NewOOBPacketBatchReadWaiter(conn *net.UDPConn, oobSize int) (OOBPacketBatchReadWaiter, bool) {
	return newOOBPacketBatchReadWaiter(conn, oobSize)
}

func NewOOBPacketBatchWriter(conn *net.UDPConn, ipv6 bool) (OOBPacketBatchWriter, bool) {
	return newOOBPacketBatchWriter(conn, ipv6, false)
}

func NewOOBPacketBatchWriterWithOptions(conn *net.UDPConn, ipv6 bool, disableGSO bool) (OOBPacketBatchWriter, bool) {
	return newOOBPacketBatchWriter(conn, ipv6, disableGSO)
}
