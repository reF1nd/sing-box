package dialer

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUDPGSOPerDialer(t *testing.T) {
	enabledTrue, enabledFalse := true, false
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	for _, enabled := range []*bool{nil, &enabledTrue, &enabledFalse} {
		dialer, err := NewDefault(context.Background(), option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled}})
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		destination := M.SocksaddrFromNet(receiver.LocalAddr())
		conn, err := dialer.DialContext(context.Background(), "udp", destination)
		if err != nil {
			t.Fatal(err)
		}
		if N.IsGSODisabled(conn) != want {
			t.Fatal("connected socket lost policy")
		}
		conn.Close()
		packet, err := dialer.ListenPacket(context.Background(), destination)
		if err != nil {
			t.Fatal(err)
		}
		if N.IsGSODisabled(packet) != want {
			t.Fatal("unconnected socket lost policy")
		}
		packet.Close()
	}
}

func TestDefaultDialerBindPreservesUDPGSO(t *testing.T) {
	receiver, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	destination := M.SocksaddrFromNet(receiver.LocalAddr())
	for _, enabled := range []*bool{nil, new(true), new(false)} {
		parent, err := NewDefault(t.Context(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{UDPGSO: enabled},
		})
		if err != nil {
			t.Fatal(err)
		}
		want := enabled != nil && !*enabled
		bound := parent.Bind("", 0, netip.MustParseAddr("127.0.0.1"))
		if N.IsGSODisabled(bound) != want {
			t.Fatalf("Bind dialer udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(bound), want)
		}
		conn, err := bound.DialContext(t.Context(), "udp", destination)
		if err != nil {
			t.Fatal(err)
		}
		if N.IsGSODisabled(conn) != want {
			_ = conn.Close()
			t.Fatalf("Bind DialContext udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(conn), want)
		}
		_ = conn.Close()
		packet, err := bound.ListenPacket(t.Context(), destination)
		if err != nil {
			t.Fatal(err)
		}
		if N.IsGSODisabled(packet) != want {
			_ = packet.Close()
			t.Fatalf("Bind ListenPacket udp_gso=%v: got DisableGSO=%v, want %v", enabled, N.IsGSODisabled(packet), want)
		}
		_ = packet.Close()
	}
}
