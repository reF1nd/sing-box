package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ParameterizedOutbound = (*Endpoint)(nil)

func (w *Endpoint) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	var options struct {
		Peer string `json:"peer"`
	}
	err := json.UnmarshalContextDisallowUnknownFields(w.ctx, parameters, &options)
	if err != nil {
		return nil, err
	}
	if options.Peer == "" {
		return nil, E.New("missing peer tag")
	}
	for i := range w.peers {
		peer := &w.peers[i]
		if peer.tag != options.Peer {
			continue
		}
		if !w.explicitRouting && i == 0 {
			return w, nil
		}
		tag := w.Tag() + "[peer=" + peer.tag + "]"
		return device.NewPeerOutbound(w.ctx, w, tag, w.innerDNSQueryOptions, peer.stack.prepare), nil
	}
	return nil, E.New("WireGuard peer not found: ", options.Peer)
}

type peerStack struct {
	endpoint     *Endpoint
	domain       string
	peer         *wireguard.Peer[struct{}]
	outboundOnly bool

	access    sync.Mutex
	device    device.Device
	activeDev atomic.Pointer[device.Device]
	closed    bool
}

func newPeerStack(endpoint *Endpoint, address M.Socksaddr, outboundOnly bool) *peerStack {
	var domain string
	if address.IsDomain() {
		domain = address.Fqdn
	}
	return &peerStack{
		endpoint:     endpoint,
		domain:       domain,
		outboundOnly: outboundOnly,
	}
}

func (s *peerStack) prepare(ctx context.Context) (N.Dialer, error) {
	if err := s.endpoint.ensureStarted(ctx); err != nil {
		return nil, err
	}
	if s.outboundOnly {
		return &peerCycleDialer{
			endpoint: s.endpoint,
			domain:   s.domain,
			stack:    s,
		}, nil
	}
	if err := s.endpoint.ensureLinkStarted(ctx); err != nil {
		return nil, err
	}
	if err := s.endpoint.currentCycleErrorForDomain(ctx, s.domain); err != nil {
		return nil, err
	}
	stack, err := s.load()
	if err != nil {
		return nil, err
	}
	return &peerCycleDialer{
		endpoint: s.endpoint,
		domain:   s.domain,
		dialer:   stack,
	}, nil
}

type peerCycleDialer struct {
	endpoint *Endpoint
	domain   string
	dialer   N.Dialer
	stack    *peerStack
}

func (d *peerCycleDialer) selectRoute(destination M.Socksaddr) (bool, error) {
	if !destination.IsIP() {
		return false, E.New("invalid destination: ", destination)
	}
	addr := destination.Addr.Unmap()
	if !addr.IsValid() {
		return false, E.New("invalid destination: ", destination)
	}
	if !d.endpoint.isStarted() {
		return false, net.ErrClosed
	}
	target := d.stack.peer
	wgDevice := d.endpoint.wgDevice
	if target == nil || wgDevice == nil {
		return false, net.ErrClosed
	}
	return wgDevice.Lookup(addr) == target, nil
}

func (d *peerCycleDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if d.stack == nil {
		releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
		if err != nil {
			return nil, err
		}
		defer releaseWait()
		watchCtx, cleanupWatch, err := d.endpoint.withCycleWatchForDomain(ctx, d.domain)
		if err != nil {
			return nil, err
		}
		defer cleanupWatch()
		conn, err := d.dialer.DialContext(watchCtx, network, destination)
		if err != nil {
			if cause := context.Cause(watchCtx); cause != nil && !errors.Is(cause, context.Canceled) {
				return nil, cause
			}
			return nil, err
		}
		return conn, nil
	}

	useMain, err := d.selectRoute(destination)
	if err != nil {
		return nil, err
	}
	if err := d.endpoint.ensureLinkStarted(ctx); err != nil {
		return nil, err
	}
	if err := d.endpoint.currentCycleErrorForDomain(ctx, d.domain); err != nil {
		return nil, err
	}
	releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseWait()
	watchCtx, cleanupWatch, err := d.endpoint.withCycleWatchForDomain(ctx, d.domain)
	if err != nil {
		return nil, err
	}
	defer cleanupWatch()

	var selected N.Dialer
	if useMain {
		selected = d.endpoint.device
		if selected == nil {
			return nil, net.ErrClosed
		}
	} else {
		selected, err = d.stack.load()
		if err != nil {
			return nil, err
		}
	}
	normalizedDestination := M.SocksaddrFrom(destination.Addr.Unmap(), destination.Port)
	conn, err := selected.DialContext(watchCtx, network, normalizedDestination)
	if err != nil {
		if cause := context.Cause(watchCtx); cause != nil && !errors.Is(cause, context.Canceled) {
			return nil, cause
		}
		return nil, err
	}
	return conn, nil
}

func (d *peerCycleDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if d.stack == nil {
		if err := d.endpoint.currentCycleErrorForDomain(ctx, d.domain); err != nil {
			return nil, err
		}
		releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
		if err != nil {
			return nil, err
		}
		defer releaseWait()
		return d.dialer.ListenPacket(ctx, destination)
	}

	if err := d.endpoint.ensureLinkStarted(ctx); err != nil {
		return nil, err
	}
	if err := d.endpoint.currentCycleErrorForDomain(ctx, d.domain); err != nil {
		return nil, err
	}
	releaseWait, err := d.endpoint.beginUnderlayWait(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseWait()
	return newPeerPacketConn(ctx, d.endpoint, d.stack, d.domain, destination)
}

func (s *peerStack) load() (device.Device, error) {
	if devPtr := s.activeDev.Load(); devPtr != nil {
		return *devPtr, nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.device != nil {
		return s.device, nil
	}
	w := s.endpoint
	options := w.deviceOptions
	options.System = false
	options.Configuration.Routes = nil
	options.Route = nil
	options.RouteByDestination = nil
	options.StackFlow = nil
	options.InterfaceRoute = false
	options.OutboundOnly = s.outboundOnly
	if s.outboundOnly {
		options.Handler = nil
	} else {
		options.Handler = peerHandler{w}
	}
	options.MemoryPressure = oomkiller.MemoryPressure(w.ctx)
	options.PacketFrontHeadroom = w.wgDevice.FrontHeadroom()
	options.PacketRearHeadroom = w.wgDevice.RearHeadroom()
	stack, err := device.New(options)
	if err != nil {
		return nil, err
	}
	stack.SetPacketWriter(func(packets []*buf.Buffer) error {
		if w.enqueuePendingWakeBuffersForPeer(s.peer, packets) {
			return nil
		}
		w.onOutboundPacket()
		buf.ReleaseMulti(s.peer.WriteBuffers(packets))
		return nil
	})
	err = stack.Start()
	if err != nil {
		stack.Close()
		return nil, err
	}
	s.device = stack
	published := stack
	s.activeDev.Store(&published)
	return stack, nil
}

func (s *peerStack) writeInbound(packets []*buf.Buffer) error {
	if s.outboundOnly {
		devPtr := s.activeDev.Load()
		if devPtr == nil {
			buf.ReleaseMulti(packets)
			return nil
		}
		return (*devPtr).WriteInboundBuffers(packets)
	}
	stack, err := s.load()
	if err != nil {
		buf.ReleaseMulti(packets)
		return err
	}
	return stack.WriteInboundBuffers(packets)
}

func (s *peerStack) close() error {
	s.access.Lock()
	s.closed = true
	s.activeDev.Store(nil)
	dev := s.device
	s.device = nil
	s.access.Unlock()
	if dev != nil {
		return dev.Close()
	}
	return nil
}

type peerHandler struct {
	*Endpoint
}

func (h peerHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return h.judgeFlow(false, network, source, destination, firstPacket)
}
