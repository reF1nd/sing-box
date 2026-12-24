//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
)

func newLoopbackUDPSocket(netip.AddrPort) (*net.UDPConn, func(), error) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	return socket, nil, err
}

func TestUDPReplySocketPoolReusesWriterAndRunsCleanup(t *testing.T) {
	var pool udpReplySocketPool
	var cleaned atomic.Int32
	create := func(netip.AddrPort) (*net.UDPConn, func(), error) {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		return socket, func() { cleaned.Add(1) }, err
	}
	destination := netip.MustParseAddrPort("203.0.113.1:53")
	first, release, err := pool.get(destination, create)
	if err != nil {
		t.Fatal(err)
	}
	release()
	second, release, err := pool.get(destination, create)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if first != second || first.writer == nil || first.writer != second.writer {
		t.Fatal("reply socket entry or packet batch writer was not reused")
	}
	if err = pool.reset(); err != nil {
		t.Fatal(err)
	}
	if cleaned.Load() != 1 {
		t.Fatalf("cleanup count after reset = %d, want 1", cleaned.Load())
	}
	if err = pool.close(); err != nil {
		t.Fatal(err)
	}
}

func TestUDPReplySocketPoolPreservesCapacityPolicy(t *testing.T) {
	pool := udpReplySocketPool{capacity: 2}
	defer pool.close()
	var releases []func()
	for port := uint16(1); port <= 2; port++ {
		_, release, err := pool.get(netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), port), newLoopbackUDPSocket)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	_, _, err := pool.get(netip.MustParseAddrPort("203.0.113.1:3"), newLoopbackUDPSocket)
	if !errors.Is(err, errUDPReplySocketCapacity) {
		t.Fatalf("capacity error = %v", err)
	}
	for _, release := range releases {
		release()
	}
	snapshot := pool.snapshot()
	if snapshot.Count != 2 || snapshot.Peak != 2 || snapshot.CapacityRejected != 1 {
		t.Fatalf("unexpected reply socket diagnostics: %+v", snapshot)
	}
}
