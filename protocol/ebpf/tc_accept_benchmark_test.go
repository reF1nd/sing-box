//go:build with_ebpf && (linux || android)

package ebpf

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	M "github.com/sagernet/sing/common/metadata"
)

var tcpMetadataSink adapter.InboundContext

func BenchmarkTCMetadata(b *testing.B) {
	in := new(Inbound)
	remote := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.10:50000"))
	local := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.10:443"))
	for _, test := range []struct {
		name       string
		assignment commonEBPF.TCAssignment
	}{
		{"local", commonEBPF.TCAssignment{SocketCookie: 42}},
		{"shared", commonEBPF.TCAssignment{Path: commonEBPF.TCPathShared, SourceMACValid: 1, SourceMAC: commonEBPF.MACAddress{2, 0, 0, 0, 0, 1}}},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				assignment := test.assignment
				source := M.SocksaddrFromNet(remote).AddrPort()
				destination := M.SocksaddrFromNet(local).AddrPort()
				metadata := in.routeMetadata(adapter.InboundContext{}, M.SocksaddrFromNetIP(source), M.SocksaddrFromNetIP(destination))
				in.applyTCPAssignment(&metadata, &assignment)
				tcpMetadataSink = metadata
			}
		})
	}
}

func BenchmarkTCMaintenanceWake(b *testing.B) {
	in := new(Inbound)
	in.tcAssignmentWake = make(chan struct{}, 1)
	in.requestTCAssignmentMaintenance()
	b.ReportAllocs()
	for b.Loop() {
		in.requestTCAssignmentMaintenance()
	}
	if len(in.tcAssignmentWake) != 1 {
		b.Fatal("wake not coalesced")
	}
}

func BenchmarkTCProcessInfo(b *testing.B) {
	key := processInfoCacheKey{processID: uint32(os.Getpid()), userID: uint32(os.Getuid())}
	resolve := func() (*adapter.ConnectionOwner, error) {
		return process.FindProcessInfoByPID(key.processID, key.userID, nil)
	}
	b.Run("procfs", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := resolve(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("hit", func(b *testing.B) {
		c := newProcessInfoCache()
		if _, err, _ := c.loadOrResolve(key, resolve); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if _, err, _ := c.loadOrResolve(key, resolve); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("churn", func(b *testing.B) {
		c := newProcessInfoCache()
		now := time.Unix(100, 0)
		info := &adapter.ConnectionOwner{}
		var id uint32
		b.ReportAllocs()
		for b.Loop() {
			id++
			c.store(processInfoCacheKey{processID: id}, info, nil, now.Add(time.Duration(id)*time.Millisecond))
		}
	})
}

func TestTCMetadataMACOwnership(t *testing.T) {
	in := new(Inbound)
	original := commonEBPF.MACAddress{2, 0, 0, 0, 0, 7}
	a := commonEBPF.TCAssignment{Path: commonEBPF.TCPathShared, SourceMAC: original, SourceMACValid: 1}
	var metadata adapter.InboundContext
	in.applyTCPAssignment(&metadata, &a)
	a.SourceMAC[5]++
	if !bytes.Equal(metadata.SourceMACAddress, original[:]) {
		t.Fatal("shared MAC does not own its storage")
	}
	for _, v := range []commonEBPF.TCAssignment{{SourceMACValid: 1, SourceMAC: original}, {Path: commonEBPF.TCPathShared, SourceMAC: original}} {
		var m adapter.InboundContext
		in.applyTCPAssignment(&m, &v)
		if m.SourceMACAddress != nil {
			t.Fatalf("unexpected MAC: %v", m.SourceMACAddress)
		}
	}
}
