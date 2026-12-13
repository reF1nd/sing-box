package dialer

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// LocalDialer opens controlled host-local TCP/UDP sockets for endpoint
// self-access without binding to external interfaces, detours, or user routing
// marks, while still preserving Android VPN socket protection, Linux
// auto-redirect output marks, eBPF self-bypass, and connection tracking.
type LocalDialer struct {
	dialer            net.Dialer
	listenConfig      net.ListenConfig
	networkManager    adapter.NetworkManager
	connectionManager adapter.ConnectionManager
}

func NewLocal(ctx context.Context) *LocalDialer {
	var (
		networkManager    adapter.NetworkManager
		connectionManager adapter.ConnectionManager
	)
	if ctx != nil {
		networkManager = service.FromContext[adapter.NetworkManager](ctx)
		connectionManager = service.FromContext[adapter.ConnectionManager](ctx)
	}
	var (
		d  net.Dialer
		lc net.ListenConfig
	)
	d.Timeout = C.TCPConnectTimeout
	socketBufferFunc := control.UDPSocketBuffer(listener.UDPSocketBufferSize())
	d.Control = control.Append(d.Control, socketBufferFunc)
	lc.Control = control.Append(lc.Control, socketBufferFunc)
	if networkManager != nil {
		if protectFunc := networkManager.ProtectFunc(); protectFunc != nil {
			d.Control = control.Append(d.Control, protectFunc)
			lc.Control = control.Append(lc.Control, protectFunc)
		}
		if markFunc := networkManager.AutoRedirectOutputMarkFunc(); markFunc != nil {
			d.Control = control.Append(d.Control, markFunc)
			lc.Control = control.Append(lc.Control, markFunc)
		}
		appendEBPFSelfBypassDialer(networkManager, &d)
	}
	return &LocalDialer{
		dialer:            d,
		listenConfig:      lc,
		networkManager:    networkManager,
		connectionManager: connectionManager,
	}
}

func (d *LocalDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.DialLocalContext(ctx, network, destination, false)
}

func (d *LocalDialer) DialLocalContext(ctx context.Context, network string, destination M.Socksaddr, bindSource bool) (net.Conn, error) {
	if !destination.IsValid() {
		return nil, E.New("invalid local destination")
	}
	if destination.IsDomain() {
		return nil, E.New("local destination domain not resolved")
	}
	if destination.Port == 0 {
		return nil, E.New("invalid local destination port: 0")
	}
	addr := destination.Addr.Unmap()
	var (
		dialNetwork string
		isTCP       bool
	)
	switch network {
	case N.NetworkTCP:
		isTCP = true
		if addr.Is6() {
			dialNetwork = "tcp6"
		} else {
			dialNetwork = "tcp4"
		}
	case "tcp4":
		isTCP = true
		if !addr.Is4() {
			return nil, E.New("local destination ", addr, " does not match network ", network)
		}
		dialNetwork = "tcp4"
	case "tcp6":
		isTCP = true
		if !addr.Is6() {
			return nil, E.New("local destination ", addr, " does not match network ", network)
		}
		dialNetwork = "tcp6"
	case N.NetworkUDP:
		if addr.Is6() {
			dialNetwork = "udp6"
		} else {
			dialNetwork = "udp4"
		}
	case "udp4":
		if !addr.Is4() {
			return nil, E.New("local destination ", addr, " does not match network ", network)
		}
		dialNetwork = "udp4"
	case "udp6":
		if !addr.Is6() {
			return nil, E.New("local destination ", addr, " does not match network ", network)
		}
		dialNetwork = "udp6"
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	dialerCopy := d.dialer
	if bindSource {
		sourceAddrPort := netip.AddrPortFrom(addr, 0)
		if isTCP {
			dialerCopy.LocalAddr = net.TCPAddrFromAddrPort(sourceAddrPort)
		} else {
			dialerCopy.LocalAddr = net.UDPAddrFromAddrPort(sourceAddrPort)
		}
	}
	target := netip.AddrPortFrom(addr, destination.Port).String()
	conn, err := dialWithEBPFSelfBypass(d.networkManager, ctx, dialerCopy, dialNetwork, target)
	if err != nil {
		return nil, err
	}
	conn = bindEBPFSelfBypassConnLifecycle(d.networkManager, conn)
	if d.connectionManager != nil {
		conn = d.connectionManager.TrackConn(conn)
	}
	return conn, nil
}

func (d *LocalDialer) ListenLocalPacket(ctx context.Context, destination M.Socksaddr, bindLoopback bool) (net.PacketConn, error) {
	if !destination.IsValid() {
		return nil, E.New("invalid local destination")
	}
	if destination.IsDomain() {
		return nil, E.New("local destination domain not resolved")
	}
	addr := destination.Addr.Unmap()
	var (
		network  string
		bindAddr string
	)
	if addr.Is6() {
		network = "udp6"
		if bindLoopback {
			bindAddr = "[::1]:0"
		} else {
			bindAddr = netip.AddrPortFrom(addr, 0).String()
		}
	} else {
		network = "udp4"
		if bindLoopback {
			bindAddr = "127.0.0.1:0"
		} else {
			bindAddr = netip.AddrPortFrom(addr, 0).String()
		}
	}
	packetConn, err := d.listenConfig.ListenPacket(ctx, network, bindAddr)
	if err != nil {
		return nil, err
	}
	if err = RegisterEBPFSelfBypassPacketConn(d.networkManager, packetConn); err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	packetConn = bindEBPFSelfBypassPacketConnLifecycle(d.networkManager, packetConn)
	if d.connectionManager != nil {
		packetConn = d.connectionManager.TrackPacketConn(packetConn)
	}
	return packetConn, nil
}
