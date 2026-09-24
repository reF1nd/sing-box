package redirect

import (
	"net"
	"testing"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestTProxyPacketWriterGSOPolicy(t *testing.T) {
	peerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peerConn.Close()

	for _, disableGSO := range []bool{false, true} {
		name := "enabled"
		if disableGSO {
			name = "disabled"
		}
		t.Run(name, func(t *testing.T) {
			replyConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			dest := M.SocksaddrFromNet(replyConn.LocalAddr()).Unwrap()
			src := peerConn.LocalAddr().(*net.UDPAddr).AddrPort()
			writer := &tproxyPacketWriter{
				source:      src,
				destination: dest,
				disableGSO:  disableGSO,
				conn:        replyConn,
			}
			defer writer.close()

			if got := N.IsGSODisabled(writer.packetConnForBatch(replyConn)); got != disableGSO {
				t.Fatalf("IsGSODisabled(packetConnForBatch) = %v, want %v", got, disableGSO)
			}

			batchWriter, created := writer.CreatePacketBatchWriter()
			if !created {
				t.Skip("batch writer not supported on this platform")
			}
			cached, err := writer.cachedBatchWriter()
			if err != nil {
				t.Fatalf("cachedBatchWriter: %v", err)
			}
			if cached == nil {
				t.Fatal("expected non-nil cached batch writer")
			}

			payloads := [][]byte{[]byte("packet-1"), []byte("packet-2")}
			buffers := make([]*buf.Buffer, len(payloads))
			destinations := make([]M.Socksaddr, len(payloads))
			for i, payload := range payloads {
				b := buf.NewPacket()
				common.Must1(b.Write(payload))
				buffers[i] = b
				destinations[i] = dest
			}
			if err := batchWriter.WritePacketBatch(buffers, destinations); err != nil {
				t.Fatalf("WritePacketBatch: %v", err)
			}

			readBuf := make([]byte, 64)
			for i, want := range payloads {
				n, _, err := peerConn.ReadFromUDPAddrPort(readBuf)
				if err != nil {
					t.Fatalf("read %d: %v", i, err)
				}
				if string(readBuf[:n]) != string(want) {
					t.Fatalf("packet %d = %q, want %q", i, string(readBuf[:n]), string(want))
				}
			}
		})
	}
}
