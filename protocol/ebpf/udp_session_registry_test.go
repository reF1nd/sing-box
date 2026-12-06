//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"testing"
)

func BenchmarkUDPClientStateBinding(b *testing.B) {
	var table udpClientTable
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeLocalTC}
	destination := netip.MustParseAddrPort("192.0.2.2:443")
	table.setDirectBinding(key, destination, nil, 1)
	state, _ := table.load(key)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		table.setDirectReplyBinding(key, state, destination)
	}
}

func BenchmarkSharedUDPClientStateBinding(b *testing.B) {
	var table sharedUDPClientTable
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeSharedRewrite}
	destination := netip.MustParseAddrPort("192.0.2.2:443")
	redirectAddress := netip.MustParseAddr("127.0.0.2")
	table.setBinding(key, destination, redirectAddress, false)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		table.setBinding(key, destination, redirectAddress, false)
	}
}
