package route

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type queuedSniffConn struct {
	N.PacketConn
	packet      *buf.Buffer
	destination M.Socksaddr
}

func (c *queuedSniffConn) ReadPacketContext(_ context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error) {
	if deadline.IsZero() || c.packet == nil {
		panic("unexpected sniff read")
	}
	packet := c.packet
	c.packet = nil
	return packet, c.destination, nil
}

func TestSniffRetainsQueuedDNSPacket(t *testing.T) {
	query, err := new(mDNS.Msg).SetQuestion("example.org.", mDNS.TypeA).Pack()
	require.NoError(t, err)
	packet := buf.As(query)
	dst := M.ParseSocksaddr("192.0.2.1:5353")
	conn := &queuedSniffConn{packet: packet, destination: dst}
	router := Router{logger: log.NewNOPFactory().Logger()}
	metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: dst}
	_, cached, err := router.actionSniff(t.Context(), &metadata, &R.RuleActionSniff{}, nil, conn, nil, nil)
	defer N.ReleaseMultiPacketBuffer(cached)
	require.NoError(t, err)
	require.Equal(t, C.ProtocolDNS, metadata.Protocol)
	require.Len(t, cached, 1)
	require.Same(t, packet, cached[0].Buffer)
	require.Equal(t, dst, cached[0].Destination)
}

type blockingSniffConn struct {
	N.PacketConn
	started  chan struct{}
	closed   chan struct{}
	finished chan struct{}
}

func (c *blockingSniffConn) SetReadDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		close(c.finished)
	}
	return nil
}

func (c *blockingSniffConn) Close() error {
	close(c.closed)
	return nil
}

func (c *blockingSniffConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	close(c.started)
	<-c.closed
	return M.Socksaddr{}, io.ErrClosedPipe
}

func TestSniffCancellationClosesBlockingReader(t *testing.T) {
	conn := &blockingSniffConn{started: make(chan struct{}), closed: make(chan struct{}), finished: make(chan struct{})}
	router := Router{logger: log.NewNOPFactory().Logger()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr("192.0.2.1:443")}
		_, cached, err := router.actionSniff(ctx, &metadata, &R.RuleActionSniff{}, nil, conn, nil, nil)
		N.ReleaseMultiPacketBuffer(cached)
		done <- err
	}()
	select {
	case <-conn.started:
	case <-time.After(time.Second):
		t.Fatal("sniff did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("sniff did not stop")
	}
	select {
	case <-conn.finished:
	case <-time.After(time.Second):
		t.Fatal("blocked reader did not exit")
	}
}
