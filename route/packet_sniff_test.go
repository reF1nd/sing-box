package route

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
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
	_, cached, outConn, err := router.actionSniff(t.Context(), &metadata, &R.RuleActionSniff{}, nil, conn, nil, nil)
	defer N.ReleaseMultiPacketBuffer(cached)
	require.NoError(t, err)
	require.Same(t, conn, outConn)
	require.Equal(t, C.ProtocolDNS, metadata.Protocol)
	require.Len(t, cached, 1)
	require.Same(t, packet, cached[0].Buffer)
	require.Equal(t, dst, cached[0].Destination)
}

type blockingSniffConn struct {
	N.PacketConn
	started   chan struct{}
	closed    chan struct{}
	finished  chan struct{}
	closeOnce sync.Once
}

func (c *blockingSniffConn) SetReadDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		close(c.finished)
	}
	return nil
}

func (c *blockingSniffConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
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
	var outConn N.PacketConn
	go func() {
		metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: M.ParseSocksaddr("192.0.2.1:443")}
		var cached []*N.PacketBuffer
		var err error
		_, cached, outConn, err = router.actionSniff(ctx, &metadata, &R.RuleActionSniff{}, nil, conn, nil, nil)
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
		require.Same(t, conn, outConn)
	case <-time.After(time.Second):
		t.Fatal("sniff did not stop")
	}
	select {
	case <-conn.finished:
	case <-time.After(time.Second):
		t.Fatal("blocked reader did not exit")
	}
}

type invalidDeadlineSniffConn struct {
	N.PacketConn
	deadlineErr error
	packets     chan []byte
	dst         M.Socksaddr
	closed      chan struct{}
	closeOnce   sync.Once
}

func (c *invalidDeadlineSniffConn) SetReadDeadline(time.Time) error {
	return c.deadlineErr
}

func (c *invalidDeadlineSniffConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

func (c *invalidDeadlineSniffConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	return nil
}

func (c *invalidDeadlineSniffConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case payload := <-c.packets:
		_, err := buffer.Write(payload)
		return c.dst, err
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func TestSniffInvalidDeadlineFallsBackToWrapperAndPropagatesOtherErrors(t *testing.T) {
	dst := M.ParseSocksaddr("192.0.2.1:5353")
	query, err := new(mDNS.Msg).SetQuestion("wrapped.example.", mDNS.TypeA).Pack()
	require.NoError(t, err)

	// os.ErrInvalid wraps in deadline.NewPacketConn and returns the wrapper.
	conn := &invalidDeadlineSniffConn{
		deadlineErr: os.ErrInvalid,
		packets:     make(chan []byte, 1),
		dst:         dst,
		closed:      make(chan struct{}),
	}
	conn.packets <- query
	router := Router{logger: log.NewNOPFactory().Logger()}
	metadata := adapter.InboundContext{Network: N.NetworkUDP, Destination: dst}
	_, cached, outConn, err := router.actionSniff(t.Context(), &metadata, &R.RuleActionSniff{Timeout: time.Second}, nil, conn, nil, nil)
	defer N.ReleaseMultiPacketBuffer(cached)
	require.NoError(t, err)
	require.NotSame(t, conn, outConn)
	require.Equal(t, C.ProtocolDNS, metadata.Protocol)
	require.Len(t, cached, 1)
	require.NoError(t, outConn.Close())

	// Non-os.ErrInvalid SetReadDeadline errors propagate directly without wrapping.
	otherErr := errors.New("deadline failed")
	failConn := &invalidDeadlineSniffConn{deadlineErr: otherErr, closed: make(chan struct{})}
	metadata2 := adapter.InboundContext{Network: N.NetworkUDP, Destination: dst}
	_, cached2, outConn2, err := router.actionSniff(t.Context(), &metadata2, &R.RuleActionSniff{Timeout: time.Second}, nil, failConn, nil, nil)
	defer N.ReleaseMultiPacketBuffer(cached2)
	require.ErrorIs(t, err, otherErr)
	require.Same(t, failConn, outConn2)
}
