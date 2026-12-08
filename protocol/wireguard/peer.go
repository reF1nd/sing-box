package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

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
	if w.legacyRouting {
		return nil, E.New("peer selection is not supported with allowed_ips")
	}
	if options.Peer == "" {
		return nil, E.New("missing peer tag")
	}
	for i, peer := range w.peers {
		if peer.tag != options.Peer {
			continue
		}
		if i == 0 {
			return w, nil
		}
		tag := w.Tag() + "[peer=" + peer.tag + "]"
		return device.NewPeerOutbound(w.ctx, w, tag, w.innerDNSQueryOptions, peer.stack.prepare), nil
	}
	return nil, E.New("WireGuard peer not found: ", options.Peer)
}

type peerStack struct {
	endpoint *Endpoint
	domain   string
	peer     *wireguard.Peer[struct{}]
	access   sync.Mutex
	device   device.Device
	closed   bool
}

func (s *peerStack) prepare(ctx context.Context) (N.Dialer, error) {
	if err := s.endpoint.ensureStarted(ctx); err != nil {
		return nil, err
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
}

func (d *peerCycleDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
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

func (d *peerCycleDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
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

func (s *peerStack) load() (device.Device, error) {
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
	options.Handler = peerHandler{w}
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
	return stack, nil
}

func (s *peerStack) writeInbound(packets []*buf.Buffer) error {
	stack, err := s.load()
	if err != nil {
		buf.ReleaseMulti(packets)
		return err
	}
	return stack.WriteInboundBuffers(packets)
}

func (s *peerStack) close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	if s.device != nil {
		return s.device.Close()
	}
	return nil
}

type peerHandler struct {
	*Endpoint
}

func (h peerHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return h.judgeFlow(false, network, source, destination, firstPacket)
}
