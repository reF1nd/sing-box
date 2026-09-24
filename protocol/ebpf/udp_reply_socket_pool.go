//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/udpgso"
	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

const (
	udpReplySocketCapacity    = 4096
	udpReplySocketIdleTimeout = 5 * time.Minute
	udpReplySocketInUseRetry  = time.Second
)

var errUDPReplySocketCapacity = ebpfRuntime.ErrDeadlinePoolCapacity

type udpReplySocketEntry struct {
	conn    *net.UDPConn
	writer  N.PacketBatchWriter
	cleanup func()
}

type udpReplySocketPool struct {
	once        sync.Once
	pool        *ebpfRuntime.DeadlinePool[netip.AddrPort, *udpReplySocketEntry]
	capacity    int64
	idleTimeout time.Duration
}

func (p *udpReplySocketPool) initialize() {
	p.once.Do(func() {
		capacity := p.capacity
		if capacity <= 0 {
			capacity = udpReplySocketCapacity
		}
		idleTimeout := p.idleTimeout
		if idleTimeout <= 0 {
			idleTimeout = udpReplySocketIdleTimeout
		}
		p.pool = ebpfRuntime.NewDeadlinePool(ebpfRuntime.DeadlinePoolConfig[netip.AddrPort, *udpReplySocketEntry]{
			Capacity:    capacity,
			Shards:      udpClientShardCount,
			IdleTimeout: idleTimeout,
			InUseRetry:  min(idleTimeout, udpReplySocketInUseRetry),
			Shard:       shardIndexForAddrPort,
			Close: func(entry *udpReplySocketEntry) error {
				if entry.cleanup != nil {
					entry.cleanup()
				}
				return entry.conn.Close()
			},
		})
	})
}

func (p *udpReplySocketPool) get(
	source netip.AddrPort,
	create func(netip.AddrPort) (*net.UDPConn, func(), error),
) (*udpReplySocketEntry, func(), error) {
	p.initialize()
	lease, err := p.pool.Acquire(source, func(source netip.AddrPort) (*udpReplySocketEntry, error) {
		socket, cleanup, createErr := create(source)
		if createErr != nil {
			return nil, createErr
		}
		// sing's batch writer releases the whole batch on error and does not
		// expose partial progress. Use the OOB sender without control data so
		// reply congestion can discard one packet and preserve the suffix.
		writer := newUDPReplyBatchWriter(socket, source.Addr().Is6(), udpgso.Disabled(nil))
		return &udpReplySocketEntry{
			conn:    socket,
			writer:  writer,
			cleanup: cleanup,
		}, nil
	})
	if errors.Is(err, ebpfRuntime.ErrDeadlinePoolClosed) {
		return nil, nil, net.ErrClosed
	}
	if err != nil {
		return nil, nil, err
	}
	return lease.Value(), lease.Release, nil
}

func (p *udpReplySocketPool) snapshot() adapter.EBPFUDPReplySocketDiagnostics {
	p.initialize()
	snapshot := p.pool.Snapshot()
	return adapter.EBPFUDPReplySocketDiagnostics{
		Count:            snapshot.Count,
		Peak:             snapshot.Peak,
		Evicted:          snapshot.Evicted,
		CapacityRejected: snapshot.CapacityRejected,
	}
}

func newUDPReplyBatchWriter(socket *net.UDPConn, ipv6 bool, disableGSO bool) N.PacketBatchWriter {
	if batchWriter, loaded := udpio.NewOOBPacketBatchWriterWithOptions(socket, ipv6, disableGSO); loaded {
		return batchWriter
	}
	if disableGSO {
		return bufio.NewPacketBatchWriter(bufio.NewUDPConnWithoutGSO(socket))
	}
	return bufio.NewPacketBatchWriter(bufio.NewPacketConn(socket))
}

func (p *udpReplySocketPool) socketCapacity() int64 {
	if p.capacity > 0 {
		return p.capacity
	}
	return udpReplySocketCapacity
}

func (p *udpReplySocketPool) startSweeper(ctx context.Context) {
	p.initialize()
	p.pool.Start(ctx)
}

func (p *udpReplySocketPool) stopSweeper() {
	p.initialize()
	p.pool.Stop()
}

func (p *udpReplySocketPool) reset() error {
	p.initialize()
	return p.pool.Reset()
}

func (p *udpReplySocketPool) close() error {
	p.initialize()
	return p.pool.Close()
}
