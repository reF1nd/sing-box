package device

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/iponly"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var _ adapter.OnDemandActivityHolder = (*peerOutbound)(nil)

type peerOutbound struct {
	outbound.Adapter
	base         adapter.Outbound
	logger       log.ContextLogger
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
	prepare      func(context.Context) (N.Dialer, error)
}

func NewPeerOutbound(ctx context.Context, base adapter.Outbound, tag string, queryOptions adapter.DNSQueryOptions, prepare func(context.Context) (N.Dialer, error)) adapter.Outbound {
	return &peerOutbound{
		Adapter:      outbound.NewAdapter(base.Type(), tag, []string{N.NetworkTCP, N.NetworkUDP}, []string{base.Tag()}),
		base:         base,
		logger:       service.FromContext[log.Factory](ctx).NewLogger("outbound/" + base.Type() + "[" + tag + "]"),
		dnsRouter:    service.FromContext[adapter.DNSRouter](ctx),
		queryOptions: queryOptions,
		prepare:      prepare,
	}
}

func (o *peerOutbound) MultiplexEnabled() bool {
	return true
}

func (o *peerOutbound) AcquireOnDemandActivity(ctx context.Context) (func(), error) {
	if holder, ok := o.base.(adapter.OnDemandActivityHolder); ok {
		return holder.AcquireOnDemandActivity(ctx)
	}
	return func() {}, nil
}

func (o *peerOutbound) HoldOnDemandActivity() func() {
	if holder, ok := o.base.(adapter.OnDemandActivityHolder); ok {
		return holder.HoldOnDemandActivity()
	}
	return nil
}

func (o *peerOutbound) onDemandEnabled() bool {
	od, ok := o.base.(adapter.OnDemandEndpoint)
	return ok && od.OnDemand()
}

func (o *peerOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	var release func()
	if o.onDemandEnabled() {
		var err error
		release, err = o.AcquireOnDemandActivity(ctx)
		if err != nil {
			return nil, err
		}
	}
	dialer, err := o.prepare(ctx)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	var conn net.Conn
	if destination.IsDomain() {
		addresses, lookupErr := o.dnsRouter.Lookup(ctx, destination.Fqdn, o.queryOptions)
		if lookupErr != nil {
			if release != nil {
				release()
			}
			return nil, lookupErr
		}
		conn, err = N.DialSerial(ctx, dialer, network, destination, addresses)
	} else if !destination.IsIP() {
		err = E.New("invalid destination: ", destination)
	} else {
		conn, err = dialer.DialContext(ctx, network, destination)
	}
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if release != nil {
		return endpoint.WrapConn(conn, release), nil
	}
	return conn, nil
}

func (o *peerOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	var release func()
	if o.onDemandEnabled() {
		var err error
		release, err = o.AcquireOnDemandActivity(ctx)
		if err != nil {
			return nil, netip.Addr{}, err
		}
	}
	dialer, err := o.prepare(ctx)
	if err != nil {
		if release != nil {
			release()
		}
		return nil, netip.Addr{}, err
	}
	var conn net.PacketConn
	address := destination.Addr
	if destination.IsDomain() {
		var addresses []netip.Addr
		addresses, err = o.dnsRouter.Lookup(ctx, destination.Fqdn, o.queryOptions)
		if err != nil {
			if release != nil {
				release()
			}
			return nil, netip.Addr{}, err
		}
		conn, address, err = N.ListenSerial(ctx, dialer, destination, addresses)
	} else {
		conn, err = dialer.ListenPacket(ctx, destination)
	}
	if err != nil {
		if release != nil {
			release()
		}
		return nil, netip.Addr{}, err
	}
	wrapped := iponly.NewPacketConn(o.logger, conn)
	if release != nil {
		return endpoint.WrapPacketConn(wrapped, release), address, nil
	}
	return wrapped, address, nil
}

func (o *peerOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, address, err := o.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if address.IsValid() && destination.IsDomain() {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), M.SocksaddrFrom(address, destination.Port), destination), nil
	}
	return conn, nil
}
