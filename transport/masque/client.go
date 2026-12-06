package masque

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	reconnectBackoffInitial = time.Second
	reconnectBackoffMax     = time.Minute

	warpUpgradeToken = "cf-connect-ip"
	warpDefaultPath  = "/"
)

type Mode uint8

const (
	ModeDefault Mode = iota
	// ModeWARPHTTP3 represents an H3-preferred Cloudflare WARP policy (which may
	// fall back to WARP HTTP/2 per session based on the negotiated stream).
	ModeWARPHTTP3
	// ModeWARPHTTP2 represents an explicit HTTP/2-only Cloudflare WARP policy.
	ModeWARPHTTP2
)

func (m Mode) isWARP() bool {
	return m == ModeWARPHTTP3 || m == ModeWARPHTTP2
}

type Configuration struct {
	Address          []netip.Prefix
	Routes           []AddressRange
	RoutesAdvertised bool
}

type ClientHandler interface {
	UpdateConfiguration(configuration Configuration) error
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
}

type ClientOptions struct {
	Context              context.Context
	Logger               logger.ContextLogger
	HTTPClient           *transportHTTP.Client
	Mode                 Mode
	Protocol             string
	Path                 string
	HTTP2ConnectMode     string
	OmitCapsuleContextID bool
	Address              []netip.Prefix
	AdvertiseRoutes      []netip.Prefix
	Handler              ClientHandler
}

type Client struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	logger                logger.ContextLogger
	httpClient            *transportHTTP.Client
	mode                  Mode
	request               *transportHTTP.ClientTunnelRequest
	omitCapsuleContextID  bool
	staticAddresses       []netip.Prefix
	advertiseRoutes       []AddressRange
	handler               ClientHandler
	access                sync.Mutex
	cancelAttempt         context.CancelCauseFunc
	current               *clientSession
	suspended             bool
	resetting             int
	started               bool
	closed                bool
	everReady             bool
	lastError             error
	stateUpdated          chan struct{}
	loopDone              chan struct{}
	beforeRegisterSession func()
}

type clientSession struct {
	*session
	client        *Client
	access        sync.Mutex
	configuration Configuration
	ready         bool
}

func NewClient(options ClientOptions) (*Client, error) {
	path := options.Path
	if path == "" && options.Mode.isWARP() {
		path = warpDefaultPath
	}
	template, err := ParseTemplate(path)
	if err != nil {
		return nil, err
	}
	if options.Mode.isWARP() {
		if options.Protocol != "" {
			return nil, E.New("WARP mode does not support custom protocol")
		}
		if options.HTTP2ConnectMode != "" {
			return nil, E.New("WARP mode does not support http2_connect_mode")
		}
		if options.OmitCapsuleContextID {
			return nil, E.New("WARP mode does not support disable_capsule_context_id")
		}
		if len(options.Address) == 0 {
			return nil, E.New("WARP mode requires static addresses")
		}
		if options.Mode == ModeWARPHTTP2 && len(options.AdvertiseRoutes) > 0 {
			return nil, E.New("WARP HTTP/2 does not support advertise_routes")
		}
		options.Protocol = warpUpgradeToken
		options.HTTP2ConnectMode = "plain"
	} else if options.Protocol == "" {
		options.Protocol = upgradeToken
	}
	for _, prefix := range options.Address {
		if !prefix.IsValid() || prefix.Addr().IsUnspecified() || prefix.Addr().Zone() != "" {
			return nil, E.New("invalid static address: ", prefix)
		}
	}
	request, err := transportHTTP.NewClientTunnelRequest(options.Protocol, template.Expand(), options.HTTP2ConnectMode)
	if err != nil {
		return nil, err
	}
	advertiseRoutes, err := RangesFromPrefixes(options.AdvertiseRoutes, 0)
	if err != nil {
		return nil, E.Cause(err, "build advertised routes")
	}
	ctx, cancel := context.WithCancel(options.Context)
	return &Client{
		ctx:                  ctx,
		cancel:               cancel,
		logger:               options.Logger,
		httpClient:           options.HTTPClient,
		mode:                 options.Mode,
		request:              request,
		omitCapsuleContextID: options.OmitCapsuleContextID,
		staticAddresses:      slices.Clone(options.Address),
		advertiseRoutes:      advertiseRoutes,
		handler:              options.Handler,
		stateUpdated:         make(chan struct{}),
	}, nil
}

func (c *Client) Start() {
	c.access.Lock()
	if c.started || c.closed {
		c.access.Unlock()
		return
	}
	c.started = true
	c.loopDone = make(chan struct{})
	c.access.Unlock()
	go c.loop()
}

func (c *Client) Close() error {
	c.access.Lock()
	c.closed = true
	loopDone := c.loopDone
	c.notifyStateLocked()
	c.access.Unlock()
	c.cancel()
	if loopDone != nil {
		<-loopDone
	}
	return c.httpClient.Close()
}

func (c *Client) EverReady() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.everReady
}

func (c *Client) notifyStateLocked() {
	close(c.stateUpdated)
	c.stateUpdated = make(chan struct{})
}

func (c *Client) loop() {
	defer close(c.loopDone)
	backoff := reconnectBackoffInitial
	for {
		c.access.Lock()
		if c.suspended || c.resetting > 0 {
			stateUpdated := c.stateUpdated
			c.access.Unlock()
			select {
			case <-stateUpdated:
				continue
			case <-c.ctx.Done():
				return
			}
		}
		ctx, cancel := context.WithCancelCause(c.ctx)
		c.cancelAttempt = cancel
		c.lastError = nil
		c.access.Unlock()
		established, err := c.connect(ctx)
		c.access.Lock()
		interrupted := ctx.Err() != nil
		cancel(nil)
		c.cancelAttempt = nil
		if c.ctx.Err() != nil {
			c.access.Unlock()
			return
		}
		if !interrupted {
			c.lastError = err
		}
		c.notifyStateLocked()
		stateUpdated := c.stateUpdated
		c.access.Unlock()
		if interrupted {
			backoff = reconnectBackoffInitial
			continue
		}
		if err != nil {
			c.logger.Error(E.Cause(err, "connection closed"))
		}
		if established {
			backoff = reconnectBackoffInitial
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-stateUpdated:
			timer.Stop()
		case <-c.ctx.Done():
			timer.Stop()
			return
		}
		backoff = min(backoff*2, reconnectBackoffMax)
	}
}

func (c *Client) connect(ctx context.Context) (bool, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, C.TCPTimeout)
	stream, err := c.httpClient.OpenTunnel(dialCtx, c.request)
	cancelDial()
	if err == nil && c.beforeRegisterSession != nil {
		c.beforeRegisterSession()
	}
	if err != nil {
		return false, err
	}

	c.access.Lock()
	if ctx.Err() != nil {
		c.access.Unlock()
		stream.Close()
		return false, nil
	}
	_, usingHTTP3 := stream.(transportHTTP.DatagramStream)
	warpHTTP2Session := c.mode.isWARP() && !usingHTTP3
	current := &clientSession{
		client: c,
	}
	current.session = newSession(ctx, stream, current, c.handler.FrontHeadroom, sessionOptions{
		omitCapsuleContextID:   c.omitCapsuleContextID || warpHTTP2Session,
		ignoreAddressCapsules:  c.mode.isWARP(),
		disableControlCapsules: warpHTTP2Session,
	})
	c.current = current
	c.access.Unlock()

	if len(c.staticAddresses) == 0 {
		err = current.writeCapsule(newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 32)},
			{RequestID: 2, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 128)},
		}))
	}
	if err == nil && len(c.advertiseRoutes) > 0 {
		if warpHTTP2Session {
			c.logger.Warn("WARP HTTP/2 does not support advertise_routes; skipping route advertisement for this session")
		} else {
			err = current.writeCapsule(newRouteCapsule(c.advertiseRoutes))
		}
	}
	if err == nil && len(c.staticAddresses) > 0 {
		err = current.setAddresses(slices.Clone(c.staticAddresses))
	}
	if err != nil {
		current.cancel(err)
	}
	err = current.run()
	c.access.Lock()
	if c.current == current {
		c.current = nil
	}
	if usingHTTP3 && !c.suspended && ctx.Err() == nil && c.ctx.Err() == nil {
		c.httpClient.ReportTunnelError(err)
	}
	c.access.Unlock()
	current.access.Lock()
	established := current.ready
	current.ready = false
	current.access.Unlock()
	return established, err
}

func (c *Client) activeSession() *clientSession {
	c.access.Lock()
	defer c.access.Unlock()
	if c.current != nil && c.current.ctx.Err() != nil {
		return nil
	}
	return c.current
}

func (c *Client) Ready() bool {
	ready, _ := c.ReadyState()
	return ready
}

func (c *Client) ReadyState() (ready bool, everReady bool) {
	c.access.Lock()
	defer c.access.Unlock()
	everReady = c.everReady
	current := c.current
	if current == nil || c.suspended || c.resetting > 0 || current.ctx.Err() != nil {
		return false, everReady
	}
	current.access.Lock()
	defer current.access.Unlock()
	return current.ready, everReady
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.access.Lock()
		started := c.started
		closed := c.closed
		suspended := c.suspended
		current := c.current
		ready := false
		if current != nil && !suspended && c.resetting == 0 && current.ctx.Err() == nil {
			current.access.Lock()
			ready = current.ready
			current.access.Unlock()
		}
		lastError := c.lastError
		stateUpdated := c.stateUpdated
		c.access.Unlock()
		if ready {
			return nil
		}
		if closed {
			return net.ErrClosed
		}
		if !started {
			return E.New("endpoint is not ready yet")
		}
		if suspended {
			return E.Cause(context.Canceled, "client suspended")
		}
		if current == nil && lastError != nil {
			return lastError
		}
		select {
		case <-stateUpdated:
		case <-ctx.Done():
			return ctx.Err()
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	}
}

func (c *Client) Suspend() {
	c.access.Lock()
	if c.suspended {
		c.access.Unlock()
		return
	}
	c.suspended = true
	if c.cancelAttempt != nil {
		c.cancelAttempt(E.New("suspended"))
	}
	c.notifyStateLocked()
	c.access.Unlock()
	c.httpClient.SetKeepIdleConnections(false)
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.suspended {
		return
	}
	c.suspended = false
	c.lastError = nil
	c.httpClient.SetKeepIdleConnections(true)
	c.notifyStateLocked()
}

func (c *Client) RestartSession() {
	c.access.Lock()
	c.resetting++
	if c.cancelAttempt != nil {
		c.cancelAttempt(E.New("network changed"))
	}
	c.lastError = nil
	c.access.Unlock()
	c.httpClient.ResetConnections()
	c.access.Lock()
	c.resetting--
	c.notifyStateLocked()
	c.access.Unlock()
}

func (c *Client) WritePacketBuffers(packetBuffers []*buf.Buffer, forwarded bool) error {
	current := c.activeSession()
	if current == nil {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	current.access.Lock()
	configuration := current.configuration
	ready := current.ready
	current.access.Unlock()
	if !ready {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	inet4Address, inet6Address := firstAddresses(configuration.Address)
	var replies []*buf.Buffer
	routedBuffers := packetBuffers[:0]
	for _, packetBuffer := range packetBuffers {
		_, destination, protocol, valid := packetAddresses(packetBuffer.Bytes())
		if !valid {
			packetBuffer.Release()
			continue
		}
		errorType := tun.ICMPErrorNoRoute
		routed := !configuration.RoutesAdvertised || RoutesContain(configuration.Routes, destination, protocol)
		if routed && forwarded && !decrementHopLimit(packetBuffer.Bytes()) {
			routed = false
			errorType = tun.ICMPErrorHopLimitExceeded
		}
		if !routed {
			reply, built := buildICMPError(packetBuffer.Bytes(), errorType, inet4Address, inet6Address, 0, c.handler.FrontHeadroom())
			if built {
				replies = append(replies, reply)
			}
			packetBuffer.Release()
			continue
		}
		routedBuffers = append(routedBuffers, packetBuffer)
	}
	err := current.writePackets(routedBuffers)
	if err != nil {
		current.cancel(err)
	}
	if len(replies) > 0 {
		return c.handler.WriteInboundBuffers(replies)
	}
	return nil
}

func (s *clientSession) handleAddressAssign(addresses []AssignedAddress) error {
	if len(s.client.staticAddresses) > 0 {
		return nil
	}
	var assigned []netip.Prefix
	for _, address := range addresses {
		if address.RequestID != 0 && address.Prefix.Addr().IsUnspecified() && address.Prefix.IsSingleIP() {
			continue
		}
		localAddress := address.Prefix.Addr()
		if !address.Prefix.IsSingleIP() {
			localAddress = localAddress.Next()
		}
		assigned = append(assigned, netip.PrefixFrom(localAddress, address.Prefix.Bits()))
	}
	return s.setAddresses(assigned)
}

func (s *clientSession) setAddresses(addresses []netip.Prefix) error {
	s.access.Lock()
	if slices.Equal(s.configuration.Address, addresses) {
		s.access.Unlock()
		return nil
	}
	s.configuration.Address = addresses
	configuration := s.configuration
	s.access.Unlock()
	return s.updateConfiguration(configuration)
}

func (s *clientSession) handleRouteAdvertisement(routes []AddressRange) error {
	s.access.Lock()
	if s.configuration.RoutesAdvertised && slices.Equal(s.configuration.Routes, routes) {
		s.access.Unlock()
		return nil
	}
	s.configuration.Routes = routes
	s.configuration.RoutesAdvertised = true
	configuration := s.configuration
	s.access.Unlock()
	if len(configuration.Address) == 0 {
		return nil
	}
	return s.updateConfiguration(configuration)
}

func (s *clientSession) updateConfiguration(configuration Configuration) error {
	if len(configuration.Address) == 0 {
		s.client.access.Lock()
		if err := s.ctx.Err(); err != nil {
			s.client.access.Unlock()
			return err
		}
		s.access.Lock()
		s.ready = false
		s.access.Unlock()
		s.client.notifyStateLocked()
		s.client.access.Unlock()
		return nil
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	err := s.client.handler.UpdateConfiguration(configuration)
	if err != nil {
		return E.Cause(err, "update configuration")
	}
	s.client.access.Lock()
	defer s.client.access.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.client.current == s && !s.client.suspended && s.client.resetting == 0 && s.client.ctx.Err() == nil {
		s.access.Lock()
		s.ready = true
		s.access.Unlock()
		s.client.everReady = true
		s.client.lastError = nil
		s.client.notifyStateLocked()
	}
	return nil
}

func (s *clientSession) handleAddressRequest(addresses []AssignedAddress) error {
	rejections := make([]AssignedAddress, 0, len(addresses))
	for _, address := range addresses {
		unspecified := netip.IPv4Unspecified()
		if address.Prefix.Addr().Is6() {
			unspecified = netip.IPv6Unspecified()
		}
		rejections = append(rejections, AssignedAddress{RequestID: address.RequestID, Prefix: netip.PrefixFrom(unspecified, unspecified.BitLen())})
	}
	return s.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, rejections))
}

func (s *clientSession) handlePacket(buffer *buf.Buffer) {
	_, destination, _, valid := packetAddresses(buffer.Bytes())
	if !valid {
		buffer.Release()
		return
	}
	s.access.Lock()
	configuration := s.configuration
	s.access.Unlock()
	if !prefixesContain(configuration.Address, destination) && (s.disableControlCapsules || !rangesContain(s.client.advertiseRoutes, destination)) {
		inet4Address, inet6Address := firstAddresses(configuration.Address)
		reply, built := buildICMPError(buffer.Bytes(), tun.ICMPErrorNoRoute, inet4Address, inet6Address, 0, transportHTTP.CapsuleHeadroom)
		buffer.Release()
		if built {
			_ = s.writePackets([]*buf.Buffer{reply})
		}
		return
	}
	err := s.client.handler.WaitWriteInboundBuffers([]*buf.Buffer{buffer})
	if err != nil {
		s.client.logger.Debug(E.Cause(err, "write packet to device"))
	}
}

func (s *clientSession) handlePacketTooBig(buffer *buf.Buffer, mtu int) {
	s.access.Lock()
	inet4Address, inet6Address := firstAddresses(s.configuration.Address)
	s.access.Unlock()
	reply, built := buildICMPError(buffer.Bytes(), tun.ICMPErrorPacketTooBig, inet4Address, inet6Address, mtu, s.client.handler.FrontHeadroom())
	buffer.Release()
	if !built {
		return
	}
	err := s.client.handler.WriteInboundBuffers([]*buf.Buffer{reply})
	if err != nil {
		s.client.logger.Debug(E.Cause(err, "write packet to device"))
	}
}

func firstAddresses(addresses []netip.Prefix) (netip.Addr, netip.Addr) {
	var inet4Address netip.Addr
	var inet6Address netip.Addr
	for _, prefix := range addresses {
		if prefix.Addr().Is4() && !inet4Address.IsValid() {
			inet4Address = prefix.Addr()
		} else if prefix.Addr().Is6() && !inet6Address.IsValid() {
			inet6Address = prefix.Addr()
		}
	}
	return inet4Address, inet6Address
}

func prefixesContain(prefixes []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool {
		return prefix.Contains(address)
	})
}

func RoutesContain(routes []AddressRange, address netip.Addr, protocol uint8) bool {
	return slices.ContainsFunc(routes, func(route AddressRange) bool {
		return route.Contains(address) && (route.Protocol == 0 || route.Protocol == protocol || isControlProtocol(protocol))
	})
}

func rangesContain(routes []AddressRange, address netip.Addr) bool {
	return slices.ContainsFunc(routes, func(route AddressRange) bool {
		return route.Contains(address)
	})
}
