//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/udpio"
	C "github.com/sagernet/sing-box/constant"
	dnsOutbound "github.com/sagernet/sing-box/protocol/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func newPacketTestService(t testing.TB, writer N.PacketWriter, timeout time.Duration) func() *udpNATConn {
	connections := make(chan udpNATTestConnection, 1)
	service := newUDPNATService(&udpNATTestHandler{connections: connections},
		func(udpSessionKey, M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), writer, nil
		}, timeout)
	t.Cleanup(func() { service.Close() })
	return func() *udpNATConn {
		_, ok := service.connection(udpSessionKey{}, M.Socksaddr{}, M.Socksaddr{}, nil)
		if !ok {
			t.Fatal("failed to open NAT session")
		}
		return (<-connections).conn.(*udpNATConn)
	}
}

func TestPacketContextRead(t *testing.T) {
	conn := newPacketTestService(t, udpNATTestWriter{}, time.Minute)()
	var reader udpio.ContextPacketReader = conn
	dst := M.ParseSocksaddr("192.0.2.1:443")
	packet := buf.NewSize(128)
	conn.newPacketBuffer(packet, dst)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := reader.ReadPacketContext(ctx, time.Time{})
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = reader.ReadPacketContext(t.Context(), time.Now().Add(-time.Second))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	got, destination, err := reader.ReadPacketContext(t.Context(), time.Now().Add(time.Second))
	require.NoError(t, err)
	require.Same(t, packet, got)
	require.Equal(t, dst, destination)
	require.Zero(t, conn.service.queuedBytes.Load())
	got.Release()
	_, _, err = reader.ReadPacketContext(t.Context(), time.Now().Add(time.Millisecond))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.Close())
	_, _, err = reader.ReadPacketContext(t.Context(), time.Time{})
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

type packetDNSRouter struct{ adapter.DNSRouter }

func (packetDNSRouter) ExchangeAsync(_ context.Context, query *mDNS.Msg, _ adapter.DNSQueryOptions, callback func(*mDNS.Msg, error)) {
	callback(new(mDNS.Msg).SetReply(query), nil)
}

type packetDNSWriter struct {
	replies chan M.Socksaddr
	err     error
}

func (w packetDNSWriter) WritePacket(buffer *buf.Buffer, dst M.Socksaddr) error {
	buffer.Release()
	if w.replies != nil {
		w.replies <- dst
	}
	return w.err
}

func packetDNSQuery(t testing.TB) []byte {
	query, err := new(mDNS.Msg).SetQuestion("example.org.", mDNS.TypeA).Pack()
	require.NoError(t, err)
	return query
}

type countedDNSConn struct {
	N.PacketConn
	bytes int64
}

func (c *countedDNSConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	return c.PacketConn, []N.CountFunc{func(n int64) { c.bytes += n }}
}

func TestPacketDNSDestinations(t *testing.T) {
	for _, tc := range []struct {
		name           string
		idle, wantIdle time.Duration
		wrapped        bool
	}{
		{"native", time.Minute, C.DNSTimeout, false},
		{"shorter", 5 * time.Second, 5 * time.Second, false},
		{"counted", time.Minute, time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := make(chan M.Socksaddr, 2)
			conn := newPacketTestService(t, packetDNSWriter{replies: replies}, tc.idle)()
			var input N.PacketConn = conn
			counter := &countedDNSConn{PacketConn: conn}
			if tc.wrapped {
				input = counter
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			query := packetDNSQuery(t)
			first, second := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("[2001:db8::2]:53")
			cached := N.NewPacketBuffer()
			cached.Buffer, cached.Destination = buf.As(query), first
			conn.newPacketBuffer(buf.As(query), second)
			done := make(chan error, 1)
			go func() {
				done <- dnsOutbound.NewDNSPacketConnection(ctx, packetDNSRouter{}, input, []*N.PacketBuffer{cached}, adapter.InboundContext{})
			}()
			for _, dst := range []M.Socksaddr{first, second} {
				select {
				case reply := <-replies:
					require.Equal(t, dst, reply)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.Equal(t, tc.wantIdle, conn.Timeout())
			if tc.wrapped {
				require.EqualValues(t, 2*len(query), counter.bytes)
			}
			cancel()
			select {
			case err := <-done:
				if tc.wrapped {
					require.True(t, errors.Is(err, context.Canceled) || errors.Is(err, io.ErrClosedPipe), "unexpected cancellation error: %v", err)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
			case <-time.After(time.Second):
				t.Fatal("DNS read did not stop")
			}
			require.True(t, conn.isClosed())
		})
	}
}

func TestPacketDNSWriteFailure(t *testing.T) {
	failure := errors.New("reply failed")
	conn := newPacketTestService(t, packetDNSWriter{err: failure}, time.Minute)()
	conn.newPacketBuffer(buf.As(packetDNSQuery(t)), M.ParseSocksaddr("192.0.2.1:53"))
	err := dnsOutbound.NewDNSPacketConnection(t.Context(), packetDNSRouter{}, conn, nil, adapter.InboundContext{InboundType: C.TypeEBPF})
	require.ErrorIs(t, err, failure)
	require.True(t, conn.isClosed())
}

func BenchmarkUDPFirstPacketDNS(b *testing.B) {
	for _, direct := range []bool{false, true} {
		name := "copy"
		if direct {
			name = "queue"
		}
		b.Run(name, func(b *testing.B) {
			conn := newPacketTestService(b, udpNATTestWriter{}, time.Minute)()
			var reader N.PacketConn = conn
			if !direct {
				reader = struct{ N.PacketConn }{conn}
			}
			query := packetDNSQuery(b)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			b.ReportAllocs()
			for b.Loop() {
				conn.newPacketBuffer(buf.As(query), dst)
				deadline := time.Now().Add(time.Second)
				var (
					buffer *buf.Buffer
					err    error
				)
				if contextReader, ok := reader.(udpio.ContextPacketReader); ok {
					buffer, _, err = contextReader.ReadPacketContext(b.Context(), deadline)
				} else {
					buffer = buf.NewPacket()
					_ = reader.SetReadDeadline(deadline)
					_, err = reader.ReadPacket(buffer)
					_ = reader.SetReadDeadline(time.Time{})
				}
				if err != nil {
					if buffer != nil {
						buffer.Release()
					}
					b.Fatal(err)
				}
				if err = sniff.DomainNameQuery(b.Context(), &adapter.InboundContext{}, buffer.Bytes()); err != nil {
					b.Fatal(err)
				}
				buffer.Release()
			}
		})
	}
}

// Include session creation, one local reply and teardown. End both paths
// through the same writer error without waiting for an idle timeout.
func BenchmarkUDPDNSSession(b *testing.B) {
	for _, name := range []string{"standard", "queue"} {
		b.Run(name, func(b *testing.B) {
			open := newPacketTestService(b, packetDNSWriter{err: io.ErrClosedPipe}, time.Minute)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			query := packetDNSQuery(b)
			b.ReportAllocs()
			for b.Loop() {
				conn := open()
				conn.newPacketBuffer(buf.As(query), dst)
				var input N.PacketConn = conn
				if name == "standard" {
					input = struct {
						N.PacketConn
						N.PacketReadWaiter
					}{conn, conn}
				}
				_ = dnsOutbound.NewDNSPacketConnection(b.Context(), packetDNSRouter{}, input, nil, adapter.InboundContext{})
			}
		})
	}
}
