//go:build linux

package udpio

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func BenchmarkOOBBatchReceive(b *testing.B) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	reader, ok := NewOOBPacketBatchReadWaiter(receiver, 256)
	if !ok {
		b.Fatal("no batch reader")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 8})
	if err = receiver.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
		b.Fatal(err)
	}
	target := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	payload := make([]byte, 512)
	b.ReportAllocs()
	b.SetBytes(8 * int64(len(payload)))
	b.ResetTimer()
	for b.Loop() {
		for range 8 {
			if _, err := sender.WriteToUDPAddrPort(payload, target); err != nil {
				b.Fatal(err)
			}
		}
		received := 0
		for received < 8 {
			buffers, _, _, err := reader.WaitReadOOBPackets()
			if err != nil {
				b.Fatal(err)
			}
			received += len(buffers)
			buf.ReleaseMulti(buffers)
		}
	}
}

func BenchmarkUDPReplyBatch(b *testing.B) {
	for _, kind := range []string{"sing", "datagram_isolation"} {
		b.Run(kind, func(b *testing.B) {
			receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer receiver.Close()
			sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				b.Fatal(err)
			}
			defer sender.Close()
			reader, _ := NewOOBPacketBatchReadWaiter(receiver, 256)
			reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 32})
			_ = receiver.SetReadDeadline(time.Now().Add(time.Minute))
			var writer N.PacketBatchWriter
			if kind == "sing" {
				writer = bufio.NewPacketBatchWriter(bufio.NewPacketConn(sender))
			} else {
				writer, _ = NewOOBPacketBatchWriter(sender, false)
			}
			buffers := make([]*buf.Buffer, 32)
			destinations := make([]M.Socksaddr, 32)
			for index := range destinations {
				destinations[index] = M.SocksaddrFromNet(receiver.LocalAddr())
			}
			b.ReportAllocs()
			b.SetBytes(32 * 512)
			b.ResetTimer()
			for b.Loop() {
				for index := range buffers {
					buffers[index] = buf.NewSize(512)
					buffers[index].Extend(512)
				}
				if err = writer.WritePacketBatch(buffers, destinations); err != nil {
					b.Fatal(err)
				}
				for received := 0; received < 32; {
					packets, _, _, readErr := reader.WaitReadOOBPackets()
					if readErr != nil {
						b.Fatal(readErr)
					}
					received += len(packets)
					buf.ReleaseMulti(packets)
				}
			}
		})
	}
}
