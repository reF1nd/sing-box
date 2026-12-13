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
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OnDemandActivityHolder = (*peerOutbound)(nil)
	_ adapter.LocalAddressOwner      = (*peerOutbound)(nil)
)

type directSelfChecker interface {
	CheckDirectSelf(ctx context.Context) error
}

type peerOutbound struct {
	outbound.Adapter
	ctx          context.Context
	base         adapter.Outbound
	logger       log.ContextLogger
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
	prepare      func(context.Context) (N.Dialer, error)
}

func NewPeerOutbound(ctx context.Context, base adapter.Outbound, tag string, queryOptions adapter.DNSQueryOptions, prepare func(context.Context) (N.Dialer, error)) adapter.Outbound {
	return &peerOutbound{
		Adapter:      outbound.NewAdapter(base.Type(), tag, []string{N.NetworkTCP, N.NetworkUDP}, []string{base.Tag()}),
		ctx:          ctx,
		base:         base,
		logger:       service.FromContext[log.Factory](ctx).NewLogger("outbound/" + base.Type() + "[" + tag + "]"),
		dnsRouter:    service.FromContext[adapter.DNSRouter](ctx),
		queryOptions: queryOptions,
		prepare:      prepare,
	}
}

func NewExitNodeOutbound(ctx context.Context, base adapter.Outbound, parameters json.RawMessage, queryOptions adapter.DNSQueryOptions, newDialer func(string) N.Dialer, prepareDial func(context.Context) error) (adapter.Outbound, error) {
	var options struct {
		ExitNode string `json:"exit_node"`
	}
	err := json.UnmarshalContextDisallowUnknownFields(ctx, parameters, &options)
	if err != nil {
		return nil, err
	}
	if options.ExitNode == "" {
		return nil, E.New("missing exit_node")
	}
	tag := base.Tag() + "[exit_node=" + options.ExitNode + "]"
	exitDialer := newDialer(options.ExitNode)
	return NewPeerOutbound(ctx, base, tag, queryOptions, func(ctx context.Context) (N.Dialer, error) {
		err := prepareDial(ctx)
		if err != nil {
			return nil, err
		}
		return exitDialer, nil
	}), nil
}

func (o *peerOutbound) MultiplexEnabled() bool {
	return true
}

func (o *peerOutbound) LocalAddressEndpoint() adapter.LocalAddressEndpoint {
	if ep, ok := o.base.(adapter.LocalAddressEndpoint); ok {
		return ep
	}
	return nil
}

func (o *peerOutbound) checkDirectSelf(ctx context.Context) error {
	if checker, ok := o.base.(directSelfChecker); ok {
		return checker.CheckDirectSelf(ctx)
	}
	return nil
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
	if err := o.checkDirectSelf(ctx); err != nil {
		return nil, err
	}
	localEP := o.LocalAddressEndpoint()
	if localEP != nil {
		if conn, handled, err := endpoint.TryLocalDial(ctx, o.ctx, localEP, network, destination); handled {
			return conn, err
		}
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
	var (
		conn    net.Conn
		isLocal bool
	)
	if destination.IsDomain() {
		addresses, lookupErr := o.dnsRouter.Lookup(ctx, destination.Fqdn, o.queryOptions)
		if lookupErr != nil {
			if release != nil {
				release()
			}
			return nil, lookupErr
		}
		if localEP != nil {
			localDialer := endpoint.NewLocalAwareDialer(o.ctx, localEP, dialer)
			conn, err = N.DialSerial(ctx, localDialer, network, destination, addresses)
			isLocal = err == nil && localDialer.UsedLocal()
		} else {
			conn, err = N.DialSerial(ctx, dialer, network, destination, addresses)
		}
	} else if !destination.IsIP() {
		err = E.New("invalid destination: ", destination)
	} else if localEP != nil {
		if localConn, handled, localErr := endpoint.TryLocalDial(ctx, o.ctx, localEP, network, destination); handled {
			conn, err, isLocal = localConn, localErr, localErr == nil
		} else {
			conn, err = dialer.DialContext(ctx, network, destination)
		}
	} else {
		conn, err = dialer.DialContext(ctx, network, destination)
	}
	if err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if isLocal {
		if release != nil {
			release()
		}
		return conn, nil
	}
	if release != nil {
		return endpoint.WrapConn(conn, release), nil
	}
	return conn, nil
}

func (o *peerOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := o.checkDirectSelf(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	localEP := o.LocalAddressEndpoint()
	if localEP != nil {
		if packetConn, destAddr, handled, err := endpoint.TryLocalListenPacket(ctx, o.ctx, localEP, destination); handled {
			return packetConn, destAddr, err
		}
	}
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
	var (
		conn    net.PacketConn
		isLocal bool
	)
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
		if localEP != nil {
			localDialer := endpoint.NewLocalAwareDialer(o.ctx, localEP, dialer)
			conn, address, err = N.ListenSerial(ctx, localDialer, destination, addresses)
			isLocal = err == nil && localDialer.UsedLocal()
		} else {
			conn, address, err = N.ListenSerial(ctx, dialer, destination, addresses)
		}
	} else if localEP != nil {
		if localConn, destAddr, handled, localErr := endpoint.TryLocalListenPacket(ctx, o.ctx, localEP, destination); handled {
			conn, address, err, isLocal = localConn, destAddr, localErr, localErr == nil
		} else {
			conn, err = dialer.ListenPacket(ctx, destination)
		}
	} else {
		conn, err = dialer.ListenPacket(ctx, destination)
	}
	if err != nil {
		if release != nil {
			release()
		}
		return nil, netip.Addr{}, err
	}
	if isLocal {
		if release != nil {
			release()
		}
		return conn, address, nil
	}
	var wrapped net.PacketConn
	if localEP != nil {
		wrapped = endpoint.WrapRemotePacketConn(o.logger, localEP, conn)
	} else {
		wrapped = iponly.NewPacketConn(o.logger, conn)
	}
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
