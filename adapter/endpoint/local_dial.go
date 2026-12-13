package endpoint

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func checkLocalSelfLoop(ctx context.Context, ep adapter.LocalAddressEndpoint, destination M.Socksaddr) error {
	if metadata := adapter.ContextFrom(ctx); metadata != nil && metadata.Inbound != "" && metadata.Inbound == ep.Tag() {
		return adapter.WrapLocalServiceError(E.New("routing loop to local endpoint address: ", destination))
	}
	return nil
}

// checkSameInboundLoopbackSelfLoop catches the case where an endpoint's own
// inbound already rewrote a self-addressed packet/connection to 127.0.0.1/::1
// (recording the original tunnel IP in metadata.OriginDestination) and a route
// rule mistakenly sent it back to the same endpoint.
func checkSameInboundLoopbackSelfLoop(ctx context.Context, ep adapter.LocalAddressEndpoint, localAddresses adapter.EndpointLocalAddresses, destination M.Socksaddr) error {
	if !destination.IsIP() {
		return nil
	}
	addr := destination.Addr.Unmap()
	if !addr.IsLoopback() {
		return nil
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil || metadata.Inbound == "" || metadata.Inbound != ep.Tag() {
		return nil
	}
	if !metadata.OriginDestination.IsIP() {
		return nil
	}
	originAddr := metadata.OriginDestination.Addr.Unmap()
	if !localAddresses.Contains(originAddr) || addr != LoopbackAddressFor(originAddr) {
		return nil
	}
	return adapter.WrapLocalServiceError(E.New("routing loop to local endpoint address: ", metadata.OriginDestination))
}

// WrapRemotePacketConn wraps an endpoint's remote PacketConn so subsequent
// packets targeting the endpoint's active local addresses (for example inside
// a multi-target SOCKS5 UDP association) are dropped instead of entering the
// VPN tunnel.
func WrapRemotePacketConn(logger logger.Logger, ep adapter.LocalAddressEndpoint, conn net.PacketConn) *iponly.PacketConn {
	return iponly.NewPacketConnWithTargetFilter(logger, conn, func(destination M.Socksaddr) bool {
		if ep == nil || !destination.IsIP() {
			return false
		}
		return ep.LocalAddresses().Contains(destination.Addr) && adapter.AllowsLocalSelfAccess(ep, N.NetworkUDP, destination.AddrPort())
	})
}

type expectedLocalTarget struct {
	endpoint   adapter.LocalAddressEndpoint
	address    netip.Addr
	generation uint64
}

type expectedLocalTargetKey struct{}

// WithExpectedLocalTarget binds an L4 connection context to the endpoint local
// address and ownership generation verified during L3->L4 handoff. If ownership
// changes before the endpoint opens its socket, TryLocalDial and
// TryLocalListenPacket fail with LocalServiceError instead of falling back to
// remote tunneling.
func WithExpectedLocalTarget(ctx context.Context, ep adapter.LocalAddressEndpoint, address netip.Addr, generation uint64) context.Context {
	if ep == nil || !address.IsValid() {
		return ctx
	}
	return context.WithValue(ctx, expectedLocalTargetKey{}, expectedLocalTarget{
		endpoint:   ep,
		address:    address.Unmap(),
		generation: generation,
	})
}

func checkExpectedLocalTargetStale(ctx context.Context, ep adapter.LocalAddressEndpoint, localAddresses adapter.EndpointLocalAddresses, network string, destination M.Socksaddr) error {
	expected, ok := ctx.Value(expectedLocalTargetKey{}).(expectedLocalTarget)
	if !ok || expected.endpoint != ep {
		return nil
	}
	if destination.Addr.Unmap() != expected.address {
		return nil
	}
	if !localAddresses.Contains(expected.address) || localAddresses.Generation != expected.generation || !adapter.AllowsLocalSelfAccess(ep, network, destination.AddrPort()) {
		return adapter.WrapLocalServiceError(E.New("local endpoint address is no longer active"))
	}
	return nil
}

// TryLocalDial short-circuits literal IP dials targeting an endpoint's own
// active local address via a controlled host-local socket. Once matched,
// handled is true and callers must never fall back to the VPN tunnel.
func TryLocalDial(ctx context.Context, boxCtx context.Context, ep adapter.LocalAddressEndpoint, network string, destination M.Socksaddr) (net.Conn, bool, error) {
	if ep == nil || !destination.IsIP() {
		return nil, false, nil
	}
	localAddresses := ep.LocalAddresses()
	if err := checkSameInboundLoopbackSelfLoop(ctx, ep, localAddresses, destination); err != nil {
		return nil, true, err
	}
	if err := checkExpectedLocalTargetStale(ctx, ep, localAddresses, network, destination); err != nil {
		return nil, true, err
	}
	if !localAddresses.Contains(destination.Addr) || !adapter.AllowsLocalSelfAccess(ep, network, destination.AddrPort()) {
		return nil, false, nil
	}
	if err := checkLocalSelfLoop(ctx, ep, destination); err != nil {
		return nil, true, err
	}
	logicalAddr := destination.Addr.Unmap()
	dialAddr := logicalAddr
	if !localAddresses.System {
		dialAddr = LoopbackAddressFor(logicalAddr)
	}
	conn, err := dialer.NewLocal(boxCtx).DialLocalContext(ctx, network, M.SocksaddrFrom(dialAddr, destination.Port), localAddresses.System)
	if err != nil {
		return nil, true, adapter.WrapLocalServiceError(err)
	}
	if N.NetworkName(network) == N.NetworkUDP {
		conn = &localUDPConn{
			conn:        conn,
			endpoint:    ep,
			system:      localAddresses.System,
			generation:  localAddresses.Generation,
			logicalAddr: logicalAddr,
			logicalPort: destination.Port,
			remoteAddr:  net.UDPAddrFromAddrPort(netip.AddrPortFrom(logicalAddr, destination.Port)),
		}
	}
	return conn, true, nil
}

// TryLocalListenPacket short-circuits literal IP packet connections targeting
// an endpoint's own active local address via a controlled host-local UDP
// socket with target enforcement and bidirectional logical address mapping.
func TryLocalListenPacket(ctx context.Context, boxCtx context.Context, ep adapter.LocalAddressEndpoint, destination M.Socksaddr) (net.PacketConn, netip.Addr, bool, error) {
	if ep == nil || !destination.IsIP() {
		return nil, netip.Addr{}, false, nil
	}
	localAddresses := ep.LocalAddresses()
	if err := checkSameInboundLoopbackSelfLoop(ctx, ep, localAddresses, destination); err != nil {
		return nil, netip.Addr{}, true, err
	}
	if err := checkExpectedLocalTargetStale(ctx, ep, localAddresses, N.NetworkUDP, destination); err != nil {
		return nil, netip.Addr{}, true, err
	}
	if !localAddresses.Contains(destination.Addr) || !adapter.AllowsLocalSelfAccess(ep, N.NetworkUDP, destination.AddrPort()) {
		return nil, netip.Addr{}, false, nil
	}
	if err := checkLocalSelfLoop(ctx, ep, destination); err != nil {
		return nil, netip.Addr{}, true, err
	}
	logicalAddr := destination.Addr.Unmap()
	dialAddr := logicalAddr
	if !localAddresses.System {
		dialAddr = LoopbackAddressFor(logicalAddr)
	}
	packetConn, err := dialer.NewLocal(boxCtx).ListenLocalPacket(ctx, M.SocksaddrFrom(dialAddr, destination.Port), !localAddresses.System)
	if err != nil {
		return nil, netip.Addr{}, true, adapter.WrapLocalServiceError(err)
	}
	return &localPacketConn{
		conn:        packetConn,
		endpoint:    ep,
		system:      localAddresses.System,
		generation:  localAddresses.Generation,
		logicalAddr: logicalAddr,
		logicalPort: destination.Port,
		dialAddr:    dialAddr,
	}, logicalAddr, true, nil
}

// IsLocalPacketConn reports whether conn is a target-locked host-local packet
// connection created by TryLocalListenPacket.
func IsLocalPacketConn(conn net.PacketConn) bool {
	_, ok := common.Cast[*localPacketConn](conn)
	return ok
}

// LocalAwareDialer wraps a remote endpoint dialer so every per-IP attempt
// (including N.DialSerial / N.ListenSerial DNS candidates) is checked against
// the endpoint's local addresses without ever falling back to the tunnel on a
// local address match.
type LocalAwareDialer struct {
	boxCtx    context.Context
	endpoint  adapter.LocalAddressEndpoint
	remote    N.Dialer
	usedLocal atomic.Bool
}

func NewLocalAwareDialer(boxCtx context.Context, ep adapter.LocalAddressEndpoint, remote N.Dialer) *LocalAwareDialer {
	return &LocalAwareDialer{
		boxCtx:   boxCtx,
		endpoint: ep,
		remote:   remote,
	}
}

func (d *LocalAwareDialer) UsedLocal() bool {
	return d.usedLocal.Load()
}

func (d *LocalAwareDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if conn, handled, err := TryLocalDial(ctx, d.boxCtx, d.endpoint, network, destination); handled {
		d.usedLocal.Store(err == nil)
		return conn, err
	}
	d.usedLocal.Store(false)
	if d.remote == nil {
		return nil, E.New("endpoint remote dialer is not ready")
	}
	return d.remote.DialContext(ctx, network, destination)
}

func (d *LocalAwareDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if packetConn, _, handled, err := TryLocalListenPacket(ctx, d.boxCtx, d.endpoint, destination); handled {
		d.usedLocal.Store(err == nil)
		return packetConn, err
	}
	d.usedLocal.Store(false)
	if d.remote == nil {
		return nil, E.New("endpoint remote dialer is not ready")
	}
	return d.remote.ListenPacket(ctx, destination)
}

// localUDPConn hides the loopback RemoteAddr behind the logical endpoint IP,
// enforces ongoing ownership of logicalAddr, and intentionally avoids exposing
// tun.SpliceSocket or syscall.Conn.
type localUDPConn struct {
	conn        net.Conn
	endpoint    adapter.LocalAddressEndpoint
	system      bool
	generation  uint64
	logicalAddr netip.Addr
	logicalPort uint16
	remoteAddr  net.Addr
	closed      atomic.Bool
}

func (c *localUDPConn) checkActive() error {
	if c.closed.Load() {
		return adapter.WrapLocalServiceError(net.ErrClosed)
	}
	if c.endpoint != nil {
		current := c.endpoint.LocalAddresses()
		if current.Generation != c.generation || current.System != c.system || !current.Contains(c.logicalAddr) ||
			!adapter.AllowsLocalSelfAccess(c.endpoint, N.NetworkUDP, netip.AddrPortFrom(c.logicalAddr, c.logicalPort)) {
			c.closed.Store(true)
			_ = c.conn.Close()
			return adapter.WrapLocalServiceError(E.New("local endpoint address ", c.logicalAddr, " is no longer active"))
		}
	}
	return nil
}

func (c *localUDPConn) Read(b []byte) (int, error) {
	if err := c.checkActive(); err != nil {
		return 0, err
	}
	n, err := c.conn.Read(b)
	if err != nil {
		return n, err
	}
	if err = c.checkActive(); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *localUDPConn) Write(b []byte) (int, error) {
	if err := c.checkActive(); err != nil {
		return 0, err
	}
	return c.conn.Write(b)
}

func (c *localUDPConn) Close() error {
	c.closed.Store(true)
	return c.conn.Close()
}

func (c *localUDPConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *localUDPConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *localUDPConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *localUDPConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *localUDPConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// localPacketConn restricts writes strictly to logicalAddr (and logicalPort
// when established for a specific target port), enforces ongoing ownership of
// logicalAddr on the endpoint, translates between logicalAddr and dialAddr
// (127.0.0.1 / ::1 for non-system endpoints), and intentionally does not
// implement tun.SpliceSocket or replaceable upstreams so UDP splicing cannot
// bypass address translation or target enforcement.
type localPacketConn struct {
	conn        net.PacketConn
	endpoint    adapter.LocalAddressEndpoint
	system      bool
	generation  uint64
	logicalAddr netip.Addr
	logicalPort uint16
	dialAddr    netip.Addr
	closed      atomic.Bool
}

func (c *localPacketConn) checkActive() error {
	if c.closed.Load() {
		return adapter.WrapLocalServiceError(net.ErrClosed)
	}
	if c.endpoint != nil {
		current := c.endpoint.LocalAddresses()
		if current.Generation != c.generation || current.System != c.system || !current.Contains(c.logicalAddr) ||
			(c.logicalPort != 0 && !adapter.AllowsLocalSelfAccess(c.endpoint, N.NetworkUDP, netip.AddrPortFrom(c.logicalAddr, c.logicalPort))) {
			c.closed.Store(true)
			_ = c.conn.Close()
			return adapter.WrapLocalServiceError(E.New("local endpoint address ", c.logicalAddr, " is no longer active"))
		}
	}
	return nil
}

func (c *localPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if err := c.checkActive(); err != nil {
			return 0, nil, err
		}
		n, addr, err := c.conn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if err = c.checkActive(); err != nil {
			return 0, nil, err
		}
		source := M.SocksaddrFromNet(addr)
		if !source.IsIP() {
			continue
		}
		sourceAddr := source.Addr.Unmap()
		if sourceAddr != c.dialAddr && !(c.dialAddr == c.logicalAddr && sourceAddr.IsLoopback() && sourceAddr.Is6() == c.logicalAddr.Is6()) {
			continue
		}
		if c.logicalPort != 0 && source.Port != c.logicalPort {
			continue
		}
		return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.logicalAddr, source.Port)), nil
	}
}

func (c *localPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.checkActive(); err != nil {
		return 0, err
	}
	destination := M.SocksaddrFromNet(addr)
	if !destination.IsIP() {
		return 0, adapter.WrapLocalServiceError(E.New("invalid local packet destination: ", addr))
	}
	if destination.Port == 0 {
		return 0, adapter.WrapLocalServiceError(E.New("invalid local packet destination port: 0"))
	}
	if destination.Addr.Unmap() != c.logicalAddr {
		return 0, adapter.WrapLocalServiceError(E.New("local packet destination ", destination.Addr, " does not match endpoint address ", c.logicalAddr))
	}
	if c.logicalPort != 0 && destination.Port != c.logicalPort {
		return 0, adapter.WrapLocalServiceError(E.New("local packet destination port ", destination.Port, " does not match authorized port ", c.logicalPort))
	}
	return c.conn.WriteTo(p, net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.dialAddr, destination.Port)))
}

func (c *localPacketConn) Close() error {
	c.closed.Store(true)
	return c.conn.Close()
}

func (c *localPacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *localPacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *localPacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *localPacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}
