//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Use a distinct flow per worker so profiles separate cache contention
// from producer/consumer contention on a single session.
func BenchmarkUDPNATDuplex(b *testing.B) {
	for _, duplex := range []bool{false, true} {
		name := "uplink"
		if duplex {
			name = "duplex"
		}
		b.Run(name, func(b *testing.B) {
			n := runtime.GOMAXPROCS(0)
			handler := &udpNATTestHandler{connections: make(chan udpNATTestConnection, n)}
			service := newUDPNATService(handler, func(_ udpSessionKey, _, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
				return true, context.Background(), udpNATTestWriter{}, nil
			}, time.Minute)
			b.Cleanup(func() { service.Close() })
			dst := M.ParseSocksaddr("203.0.113.1:443")
			keys := make([]udpSessionKey, n)
			for j := range keys {
				src := M.ParseSocksaddr("192.0.2.1:53000")
				src.Port += uint16(j)
				keys[j] = udpSessionKey{Scope: udpSessionScopeLocalTC, Source: src.AddrPort(), SocketCookie: uint64(j + 1)}
				if _, ok := service.connection(keys[j], src, dst, nil); !ok {
					b.Fatal("prepare session")
				}
				<-handler.connections
			}
			var id atomic.Uint32
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				key := keys[id.Add(1)-1]
				src := M.SocksaddrFromNetIP(key.Source)
				for pb.Next() {
					conn, ok := service.connection(key, src, dst, nil)
					if !ok {
						b.Error("missing session")
						return
					}
					conn.newPacketBufferBatch([]*buf.Buffer{buf.As([]byte("u"))}, []M.Socksaddr{dst})
					packet, _, err := conn.WaitReadPacket()
					if err != nil {
						b.Error(err)
						return
					}
					packet.Release()
					if duplex {
						if err = conn.WritePacket(buf.As([]byte("d")), dst); err != nil {
							b.Error(err)
							return
						}
					}
				}
			})
		})
	}
}
