//go:build !with_ebpf || (!linux && !android)

package dialer

import (
	"context"
	"net"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/database64128/tfo-go/v2"
)

func appendEBPFSelfBypassDialer(_ adapter.NetworkManager, _ *net.Dialer) {}

func appendEBPFOutboundPortReservation(_ adapter.NetworkManager, controlFunc control.Func, _, _ bool) control.Func {
	return controlFunc
}

func (d *DefaultDialer) selfBypassTracker() any { return nil }

func dialWithEBPFSelfBypass(_ adapter.NetworkManager, ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}

func (d *DefaultDialer) dialWithSelfBypass(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}

func (d *DefaultDialer) dialSlowWithSelfBypass(dialer *tfo.Dialer, ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return DialSlowContext(dialer, ctx, d.netns, network, destination)
}

func bindEBPFSelfBypassConnLifecycle(_ adapter.NetworkManager, conn net.Conn) net.Conn {
	return conn
}

func bindEBPFSelfBypassPacketConnLifecycle(_ adapter.NetworkManager, conn net.PacketConn) net.PacketConn {
	return conn
}

func RegisterEBPFSelfBypassSocket(_ adapter.NetworkManager, _ any) (func(), error) {
	return nil, nil
}

func RegisterEBPFSelfBypassPacketConn(_ adapter.NetworkManager, _ net.PacketConn) error {
	return nil
}

func EBPFSelfBypassCleanup(adapter.NetworkManager, syscall.RawConn) func() {
	return nil
}

func RegisterEBPFUDPListener(adapter.NetworkManager, net.PacketConn) (func(), error) {
	return nil, nil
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

func appendEBPFSelfBypass(_ adapter.NetworkManager, dialerControl, listenerControl control.Func) (control.Func, control.Func) {
	return dialerControl, listenerControl
}
