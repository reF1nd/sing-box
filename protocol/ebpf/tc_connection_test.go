//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net"
	"net/netip"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestTCPacketWriterBatchesByReplySource(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	client := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	firstSource := reserveUDPSource(t)
	secondSource := reserveUDPSource(t)
	for secondSource == firstSource {
		secondSource = reserveUDPSource(t)
	}

	key := udpSessionKey{Source: client, Scope: udpSessionScopeLocalTC}
	inbound := &Inbound{}
	inbound.udpClientTable.setDirectBinding(key, firstSource, nil, 0)
	state, loaded := inbound.udpClientTable.load(key)
	if !loaded {
		t.Fatal("UDP client state is missing")
	}
	created := make(map[netip.AddrPort]int)
	writer := &tcPacketWriter{
		inbound:     inbound,
		key:         key,
		clientState: state,
		newReplySocket: func(source netip.AddrPort) (*net.UDPConn, func(), error) {
			created[source]++
			socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(source))
			return socket, nil, err
		},
	}
	if _, loaded = any(writer).(N.PacketBatchWriter); !loaded {
		t.Fatal("TC packet writer does not advertise batch writes")
	}
	buffers := []*buf.Buffer{
		buf.As([]byte("first-a")).ToOwned(),
		buf.As([]byte("second")).ToOwned(),
		buf.As([]byte("first-b")).ToOwned(),
	}
	if err = writer.WritePacketBatch(buffers, []M.Socksaddr{
		M.SocksaddrFromNetIP(firstSource),
		M.SocksaddrFromNetIP(secondSource),
		M.SocksaddrFromNetIP(firstSource),
	}); err != nil {
		t.Fatal(err)
	}
	defer inbound.udpReplySockets.close()
	if created[firstSource] != 1 || created[secondSource] != 1 {
		t.Fatalf("reply sockets were not reused per source: %v", created)
	}

	received := make(map[string]netip.AddrPort)
	packet := make([]byte, 64)
	for range 3 {
		n, source, readErr := receiver.ReadFromUDPAddrPort(packet)
		if readErr != nil {
			t.Fatal(readErr)
		}
		received[string(packet[:n])] = source
	}
	if received["first-a"] != firstSource || received["first-b"] != firstSource || received["second"] != secondSource {
		t.Fatalf("unexpected batch reply sources: %v", received)
	}
}

func TestTCPacketWriterDropsOnlyRejectedReplies(t *testing.T) {
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if err = receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	client := receiver.LocalAddr().(*net.UDPAddr).AddrPort()
	source := reserveUDPSource(t)
	key := udpSessionKey{Source: client, Scope: udpSessionScopeLocalTC}
	inbound := &Inbound{}
	inbound.udpClientTable.setDirectBinding(key, source, nil, 0)
	state, loaded := inbound.udpClientTable.load(key)
	if !loaded {
		t.Fatal("UDP client state is missing")
	}
	writer := &tcPacketWriter{
		inbound:     inbound,
		key:         key,
		clientState: state,
		newReplySocket: func(source netip.AddrPort) (*net.UDPConn, func(), error) {
			socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(source))
			return socket, nil, err
		},
	}
	defer inbound.udpReplySockets.close()
	unreachable := M.SocksaddrFromNetIP(netip.MustParseAddrPort("[2001:db8::1]:443"))
	err = writer.WritePacketBatch([]*buf.Buffer{
		buf.As([]byte("kept-a")).ToOwned(),
		buf.As([]byte("rejected")).ToOwned(),
		buf.As([]byte("kept-b")).ToOwned(),
	}, []M.Socksaddr{
		M.SocksaddrFromNetIP(source), unreachable, M.SocksaddrFromNetIP(source),
	})
	var drops udpWriteDrops
	if fatal := collectUDPWriteDrops(err, &drops); fatal != nil || drops.rejected != 1 {
		t.Fatalf("batch result %v: fatal %v, rejected %d", err, fatal, drops.rejected)
	}
	packet := make([]byte, 64)
	received := make(map[string]bool)
	for range 2 {
		n, _, readErr := receiver.ReadFromUDPAddrPort(packet)
		if readErr != nil {
			t.Fatal(readErr)
		}
		received[string(packet[:n])] = true
	}
	if !received["kept-a"] || !received["kept-b"] {
		t.Fatalf("deliverable replies were lost: %v", received)
	}
}

func TestSelfBypassSocketRegistrationContract(t *testing.T) {
	tracker, err := commonEBPF.NewSelfBypassWithCapacity(1)
	if err != nil {
		t.Fatal(err)
	}
	defer tracker.Close()

	inbound := &Inbound{inboundResources: inboundResources{selfBypass: tracker}}
	if !inbound.selfBypassNeedsSocketRegistration() {
		t.Fatal("userspace self-bypass mode must register sockets")
	}
	inbound.selfBypassCgroup = true
	if !inbound.selfBypassNeedsSocketRegistration() {
		t.Fatal("registration must follow the selected producer, not an inbound attachment flag")
	}
}

func TestTCPacketBatchCacheIgnoresActivityTimestampOnly(t *testing.T) {
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.10:40000"), Scope: udpSessionScopeLocalTC, SocketCookie: 7}
	destination := netip.MustParseAddrPort("198.51.100.10:443")
	assignment := commonEBPF.TCAssignment{SocketCookie: 7, Generation: 9, LastSeenNS: 100, NetworkGeneration: 3}
	var cache tcPacketBatchCache
	cache.remember(key, destination, assignment)
	updated := assignment
	updated.LastSeenNS = 200
	if !cache.matches(key, destination, updated) {
		t.Fatal("activity refresh should not invalidate a batch-local assignment cache")
	}
	updated.Generation++
	if cache.matches(key, destination, updated) {
		t.Fatal("a new assignment generation must invalidate the cache")
	}
}

func reserveUDPSource(t *testing.T) netip.AddrPort {
	t.Helper()
	connection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := connection.LocalAddr().(*net.UDPAddr).AddrPort()
	if err = connection.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}
