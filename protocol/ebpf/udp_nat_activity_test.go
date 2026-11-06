//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpNATActivityWriter struct {
	err     error
	entered chan struct{}
	resume  chan struct{}
}

func (w *udpNATActivityWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	w.wait()
	return w.err
}

func (w *udpNATActivityWriter) WritePacketBatch(buffers []*buf.Buffer, _ []M.Socksaddr) error {
	buf.ReleaseMulti(buffers)
	w.wait()
	return w.err
}

func (w *udpNATActivityWriter) wait() {
	if w.entered != nil {
		close(w.entered)
		<-w.resume
	}
}

func newUDPNATActivityTest(t *testing.T, writer N.PacketWriter, scope udpSessionScope) (*udpNATService, *udpNATConn) {
	t.Helper()
	connections := make(chan udpNATTestConnection, 8)
	service := newUDPNATService(&udpNATTestHandler{connections: connections},
		func(key udpSessionKey, _, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.WithValue(context.Background(), udpNATContextKey{}, key), writer, nil
		}, time.Minute)
	t.Cleanup(func() { _ = service.Close() })
	source := M.ParseSocksaddr("192.0.2.10:53000")
	destination := M.ParseSocksaddr("1.1.1.1:53")
	key := udpSessionKey{Source: source.AddrPort(), Scope: scope, SocketCookie: 42}
	service.NewPacket(key, [][]byte{[]byte("request")}, source, destination, nil)
	return service, receiveUDPNATTestConnection(t, connections).conn.(*udpNATConn)
}

func udpNATTestLifetime(c *udpNATConn) time.Time {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	_, lifetime, _ := c.cache.PeekWithLifetime(c.key)
	return lifetime
}

func TestUDPNATDownlinkRefreshesLifetime(t *testing.T) {
	for _, scope := range []udpSessionScope{udpSessionScopeLocalCgroup, udpSessionScopeLocalTC, udpSessionScopeSharedRewrite} {
		for _, batch := range []bool{false, true} {
			t.Run(fmt.Sprintf("scope=%d/batch=%t", scope, batch), func(t *testing.T) {
				service, conn := newUDPNATActivityTest(t, &udpNATActivityWriter{}, scope)
				_, wrapped := canceler.NewPacketConn(context.Background(), conn, time.Minute)
				if wrapped != conn {
					t.Fatal("sing installed a second timeout owner")
				}
				before := udpNATTestLifetime(conn)
				conn.service.cleanup.access.Lock()
				cleanupDeadline := conn.cleanupEntry.deadline
				conn.service.cleanup.access.Unlock()
				time.Sleep(5 * time.Millisecond) // cache timestamps have millisecond precision
				var err error
				if batch {
					writer, ok := bufio.CreatePacketBatchWriter(wrapped)
					if !ok {
						t.Fatal("sing could not create NAT batch writer")
					}
					err = writer.WritePacketBatch([]*buf.Buffer{buf.NewPacket()}, []M.Socksaddr{conn.localAddr})
				} else {
					err = wrapped.WritePacket(buf.NewPacket(), conn.localAddr)
				}
				if err != nil || !udpNATTestLifetime(conn).After(before) {
					t.Fatalf("downlink failed to renew NAT lifetime: %v", err)
				}
				if conn.Timeout() != time.Minute || service.diagnostics().CreatedSessions != 1 {
					t.Fatal("refresh changed configured timeout or session creation count")
				}
				conn.service.cleanup.access.Lock()
				defer conn.service.cleanup.access.Unlock()
				if conn.cleanupEntry.deadline != cleanupDeadline {
					t.Fatal("packet write unnecessarily rescheduled cleanup heap")
				}
			})
		}
	}
}

func TestUDPNATTimeoutCooperatesWithSing(t *testing.T) {
	service, conn := newUDPNATActivityTest(t, &udpNATActivityWriter{}, udpSessionScopeLocalTC)
	_, wrapped := canceler.NewPacketConn(context.Background(), conn, 10*time.Second)
	if wrapped != conn || conn.Timeout() != 10*time.Second {
		t.Fatal("sing did not shorten the NAT idle interval")
	}
	_, wrapped = canceler.NewPacketConn(context.Background(), conn, 30*time.Second)
	if wrapped != conn || conn.Timeout() != 10*time.Second {
		t.Fatal("sing lengthened an existing shorter timeout")
	}
	before := udpNATTestLifetime(conn)
	time.Sleep(5 * time.Millisecond)
	service.NewPacket(conn.key, [][]byte{[]byte("uplink")}, conn.localAddr, conn.localAddr, nil)
	after := udpNATTestLifetime(conn)
	if !after.After(before) || time.Until(after) > 10*time.Second {
		t.Fatal("uplink lost the per-session timeout override")
	}
	if !conn.SetTimeout(0) || conn.Timeout() != 0 {
		t.Fatal("failed to disable idle timeout")
	}
	if err := conn.WritePacket(buf.NewPacket(), conn.localAddr); err != nil {
		t.Fatal(err)
	}
	service.cacheAccess.Lock()
	_, lifetime, loaded := conn.cache.PeekWithLifetime(conn.key)
	service.cacheAccess.Unlock()
	// freelru represents a disabled deadline as UnixMilli(0).
	if !loaded || lifetime.UnixMilli() != 0 {
		t.Fatal("downlink re-enabled disabled timeout")
	}
}

func TestUDPNATLateBatchCannotRefreshReplacement(t *testing.T) {
	writer := &udpNATActivityWriter{entered: make(chan struct{}), resume: make(chan struct{})}
	service, conn := newUDPNATActivityTest(t, writer, udpSessionScopeLocalTC)
	batch, _ := bufio.CreatePacketBatchWriter(conn)
	done := make(chan error, 1)
	go func() { done <- batch.WritePacketBatch([]*buf.Buffer{buf.NewPacket()}, []M.Socksaddr{conn.localAddr}) }()
	<-writer.entered
	service.cacheAccess.Lock()
	service.cache.Remove(conn.key)
	service.cacheAccess.Unlock()
	service.NewPacket(conn.key, [][]byte{[]byte("replacement")}, conn.localAddr, conn.localAddr, nil)
	service.cacheAccess.Lock()
	replacement, _, _ := service.cache.PeekWithLifetime(conn.key)
	service.cacheAccess.Unlock()
	before := udpNATTestLifetime(replacement)
	time.Sleep(5 * time.Millisecond)
	close(writer.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if after := udpNATTestLifetime(replacement); after != before {
		t.Fatal("late batch refreshed the replacement generation")
	}
	if conn.SetTimeout(time.Hour) {
		t.Fatal("old generation changed replacement timeout")
	}
}

func TestUDPNATWriteErrorBoundaries(t *testing.T) {
	for _, test := range []struct {
		name           string
		err            error
		busy, tooLarge uint64
		fatal          bool
	}{
		{"congestion", &udpio.DatagramWriteDrops{Busy: 2}, 2, 0, false},
		{"oversized", &udpio.DatagramWriteDrops{TooLarge: 2}, 0, 2, false},
		{"mixed", errors.Join(&udpio.DatagramWriteDrops{Busy: 1}, net.ErrClosed), 1, 0, true},
		{"setup_enobufs", syscall.ENOBUFS, 0, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, conn := newUDPNATActivityTest(t, &udpNATActivityWriter{err: test.err}, udpSessionScopeLocalTC)
			before := udpNATTestLifetime(conn)
			time.Sleep(5 * time.Millisecond)
			batch, _ := bufio.CreatePacketBatchWriter(conn)
			err := batch.WritePacketBatch([]*buf.Buffer{buf.NewPacket(), buf.NewPacket()}, []M.Socksaddr{conn.localAddr, conn.localAddr})
			if (err != nil) != test.fatal {
				t.Fatalf("fatal result = %v", err)
			}
			if udpNATTestLifetime(conn) != before {
				t.Fatal("fully dropped or failed batch refreshed deadline")
			}
			d := service.diagnostics()
			if d.SendBusyDrops != test.busy || d.SendTooLargeDrops != test.tooLarge {
				t.Fatalf("incorrect drop counters: %+v", d)
			}
		})
	}
}

func TestUDPNATConcurrentActivityAndClose(t *testing.T) {
	service, conn := newUDPNATActivityTest(t, &udpNATActivityWriter{}, udpSessionScopeLocalTC)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 100 {
				_ = conn.WritePacket(buf.NewPacket(), conn.localAddr)
				conn.SetTimeout(time.Minute)
				_ = conn.Timeout()
			}
		})
	}
	_ = conn.Close()
	_ = service.Close()
	workers.Wait()
}

func TestUDPNATDownlinkOnlyStaysAliveUntilIdle(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("batch=%t", batch), func(t *testing.T) {
			_, conn := newUDPNATActivityTest(t, &udpNATActivityWriter{}, udpSessionScopeLocalTC)
			if !conn.SetTimeout(500 * time.Millisecond) {
				t.Fatal("could not shorten idle timeout")
			}
			writer, _ := bufio.CreatePacketBatchWriter(conn)
			for range 4 {
				time.Sleep(150 * time.Millisecond)
				var err error
				if batch {
					err = writer.WritePacketBatch([]*buf.Buffer{buf.NewPacket()}, []M.Socksaddr{conn.localAddr})
				} else {
					err = conn.WritePacket(buf.NewPacket(), conn.localAddr)
				}
				if err != nil || conn.isClosed() {
					t.Fatalf("downlink-only session expired while active: %v", err)
				}
			}
			select {
			case <-conn.doneChan:
			case <-time.After(2 * time.Second):
				t.Fatal("downlink-only session did not expire after becoming idle")
			}
		})
	}
}

func TestUDPNATDownlinkUpdatesEvictionOrder(t *testing.T) {
	service, active := newUDPNATActivityTest(t, &udpNATActivityWriter{}, udpSessionScopeLocalTC)
	// Avoid retaining handler notifications while filling the bounded cache.
	service.handler = &udpNATTestHandler{connections: make(chan udpNATTestConnection, 1024)}
	for cookie := uint64(43); cookie < 1066; cookie++ {
		key := active.key
		key.SocketCookie = cookie
		service.NewPacket(key, [][]byte{[]byte("request")}, active.localAddr, active.localAddr, nil)
	}
	if err := active.WritePacket(buf.NewPacket(), active.localAddr); err != nil {
		t.Fatal(err)
	}
	key := active.key
	key.SocketCookie = 1066
	service.NewPacket(key, [][]byte{[]byte("new")}, active.localAddr, active.localAddr, nil)
	if active.isClosed() {
		t.Fatal("capacity pressure evicted an active downlink session")
	}
	if d := service.diagnostics(); d.CreatedSessions != 1025 || d.CapacityEvictions != 1 {
		t.Fatalf("refresh changed session metrics: %+v", d)
	}
}

func BenchmarkUDPNATDownlinkActivity(b *testing.B) {
	service := newIdleUDPNATService(nil, nil, time.Minute)
	defer service.Close()
	conn := &udpNATConn{service: service, cache: service.cache, timeout: time.Minute, doneChan: make(chan struct{})}
	service.cache.Add(conn.key, conn)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = conn.writeResult(nil, 32)
	}
}
