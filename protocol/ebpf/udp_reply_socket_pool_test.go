//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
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

func TestUDPReplyBatchWriterRespectsGSOPolicy(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receiver.Close() })
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	target := M.SocksaddrFromNetIP(receiver.LocalAddr().(*net.UDPAddr).AddrPort())

	for _, disabled := range []bool{false, true} {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		writer := newUDPReplyBatchWriter(socket, false, disabled)
		if N.IsGSODisabled(writer) != disabled {
			t.Fatalf("reply batch writer GSO policy lost: disabled=%v got=%v", disabled, N.IsGSODisabled(writer))
		}
		buffers := []*buf.Buffer{
			buf.As([]byte("batch-a")).ToOwned(),
			buf.As([]byte("batch-b")).ToOwned(),
		}
		if err = writer.WritePacketBatch(buffers, []M.Socksaddr{target, target}); err != nil {
			t.Fatalf("WritePacketBatch(disabled=%v): %v", disabled, err)
		}
		received := make(map[string]bool, 2)
		packet := make([]byte, 32)
		for range 2 {
			n, _, readErr := receiver.ReadFromUDPAddrPort(packet)
			if readErr != nil {
				t.Fatalf("ReadFromUDPAddrPort(disabled=%v): %v", disabled, readErr)
			}
			received[string(packet[:n])] = true
		}
		if !received["batch-a"] || !received["batch-b"] {
			t.Fatalf("unexpected received payloads (disabled=%v): %v", disabled, received)
		}
	}
}

func TestUDPReplySocketPoolRespectsGlobalGSODisable(t *testing.T) {
	const childEnv = "SING_BOX_TEST_EBPF_REPLY_GSO_CHILD"
	if mode := os.Getenv(childEnv); mode != "" {
		var pool udpReplySocketPool
		t.Cleanup(func() { _ = pool.close() })

		entry, release, err := pool.get(netip.MustParseAddrPort("203.0.113.2:53"), newLoopbackUDPSocket)
		if err != nil {
			t.Fatal(err)
		}
		defer release()

		wantDisabled := mode == "true"
		if N.IsGSODisabled(entry.writer) != wantDisabled {
			t.Fatalf("pool reply batch writer GSO disabled = %v, want %v (SING_BOX_DISABLE_GSO=%q)", N.IsGSODisabled(entry.writer), wantDisabled, os.Getenv("SING_BOX_DISABLE_GSO"))
		}
		return
	}

	baseEnv := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "SING_BOX_DISABLE_GSO=") || strings.HasPrefix(entry, childEnv+"=") {
			continue
		}
		baseEnv = append(baseEnv, entry)
	}
	for _, mode := range []string{"false", "true"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestUDPReplySocketPoolRespectsGlobalGSODisable$")
		cmd.Env = append(append([]string(nil), baseEnv...), "SING_BOX_DISABLE_GSO="+mode, childEnv+"="+mode)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("global SING_BOX_DISABLE_GSO=%s check failed: %v\n%s", mode, err, output)
		}
	}
}
