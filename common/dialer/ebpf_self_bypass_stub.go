//go:build !with_ebpf || (!linux && !android)

package dialer

import (
	"context"
	"net"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"

	"github.com/database64128/tfo-go/v2"
)

func appendEBPFSelfBypassDialer(_ adapter.NetworkManager, _ *net.Dialer) {}

func (d *DefaultDialer) selfBypassTracker() any { return nil }

func dialWithEBPFSelfBypass(_ adapter.NetworkManager, ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}

func (d *DefaultDialer) dialWithSelfBypass(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}

func (d *DefaultDialer) dialTFOWithSelfBypass(ctx context.Context, dialer *tfo.Dialer, network, address string, payload []byte) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address, payload)
}

func bindEBPFSelfBypassConnLifecycle(_ adapter.NetworkManager, conn net.Conn) net.Conn {
	return conn
}

func bindEBPFSelfBypassPacketConnLifecycle(_ adapter.NetworkManager, conn net.PacketConn) net.PacketConn {
	return conn
}

func RegisterEBPFSelfBypassPacketConn(_ adapter.NetworkManager, _ net.PacketConn) error {
	return nil
}

func EBPFSelfBypassCleanup(adapter.NetworkManager, syscall.RawConn) func() {
	return nil
}

func PrepareEBPFSelfBypass(adapter.NetworkManager, []option.Inbound) error {
	return nil
}

func CloseUnclaimedEBPFSelfBypass(adapter.NetworkManager) error {
	return nil
}

func AppendEBPFSelfBypass(_ adapter.NetworkManager, controlFunc control.Func) control.Func {
	return controlFunc
}
