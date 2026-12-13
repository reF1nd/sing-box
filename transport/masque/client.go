package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	reconnectBackoffInitial         = time.Second
	reconnectBackoffMax             = time.Minute
	staticAddressNegotiationTimeout = C.TCPConnectTimeout

	warpUpgradeToken = "cf-connect-ip"
	warpDefaultPath  = "/"

	AddressModeStatic  = "static"
	AddressModeRequest = "request"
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
	Context                context.Context
	Logger                 logger.ContextLogger
	HTTPClient             *transportHTTP.Client
	Mode                   Mode
	Protocol               string
	Path                   string
	HTTP2ConnectMode       string
	OmitCapsuleContextID   bool
	Address                []netip.Prefix
	AddressMode            string
	AdvertiseRoutes        []netip.Prefix
	Handler                ClientHandler
	OnAddressesInvalidated func()
}

type activeAddressSnapshot struct {
	addresses  []netip.Prefix
	generation uint64
}

type Client struct {
	ctx                    context.Context
	cancel                 context.CancelFunc
	logger                 logger.ContextLogger
	httpClient             *transportHTTP.Client
	mode                   Mode
	request                *transportHTTP.ClientTunnelRequest
	omitCapsuleContextID   bool
	staticAddresses        []netip.Prefix
	addressMode            string
	advertiseRoutes        []AddressRange
	handler                ClientHandler
	onAddressesInvalidated func()
	access                 sync.Mutex
	dialCancel             context.CancelFunc
	current                *clientSession
	suspended              bool
	restarting             bool
	resetting              int
	attemptInterrupted     bool
	started                bool
	closed                 bool
	everReady              bool
	lastError              error
	stateUpdated           chan struct{}
	loopDone               chan struct{}
	beforeRegisterSession  func()
	negotiationTimeout     time.Duration
	activeAddressGen       atomic.Uint64
	activeAddresses        atomic.Pointer[activeAddressSnapshot]
}

type negotiationPhase uint8

const (
	negotiationCollecting negotiationPhase = iota
	negotiationApplying
	negotiationLive
	negotiationFailed
)

type addressRequestState struct {
	configured      netip.Prefix
	isIPv4          bool
	primaryID       uint64
	pendingID       uint64
	primaryAnswered bool
	primaryRejected bool
	fallbackSent    bool
	rejectedAll     bool
	candidates      []netip.Prefix
}

type clientAddressSnapshot struct {
	configuration Configuration
	assigned      []netip.Prefix
	advertised    []AddressRange
	activeIPv4    bool
	activeIPv6    bool
	generation    uint64
}

func (s *clientAddressSnapshot) allowsFamily(address netip.Addr) bool {
	if address.Is4() {
		return s.activeIPv4
	}
	return s.activeIPv6
}

func (s *clientAddressSnapshot) allowsPacketAddress(address netip.Addr) bool {
	return prefixesContain(s.assigned, address) || rangesContain(s.advertised, address)
}

type clientSession struct {
	*session
	client             *Client
	pureStatic         bool
	requestMode        bool
	allowIPv4          bool
	allowIPv6          bool
	controlAccess      sync.Mutex
	access             sync.Mutex
	requested          []addressRequestState
	nextRequestID      uint64
	phase              negotiationPhase
	negotiationStop    chan struct{}
	negotiationDoneCh  chan struct{}
	negotiationStopped bool
	pendingRoutes      []AddressRange
	routesAdvertised   bool
	advertisedRoutes   []AddressRange
	routesEverSent     bool
	snapshot           *clientAddressSnapshot
	generation         uint64
	recentRejection    bool
	configuration      Configuration
	ready              bool
	established        bool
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
	switch options.AddressMode {
	case "", AddressModeStatic, AddressModeRequest:
	default:
		return nil, E.New("unknown address mode: ", options.AddressMode)
	}
	if options.AddressMode != "" && len(options.Address) == 0 {
		return nil, E.New("address mode requires static addresses")
	}
	if options.Mode.isWARP() {
		if options.Protocol != "" {
			return nil, E.New("WARP mode does not support custom protocol")
		}
		if options.HTTP2ConnectMode != "" {
			return nil, E.New("WARP mode does not support http2_connect_mode")
		}
		if options.OmitCapsuleContextID {
			return nil, E.New("WARP mode does not support capsule_include_context_id")
		}
		if options.AddressMode != "" {
			return nil, E.New("WARP mode does not support address_mode")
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
	requestedStaticMode := options.Mode == ModeDefault && len(options.Address) > 0 && options.AddressMode == AddressModeRequest
	var hasStaticV4, hasStaticV6 bool
	for _, prefix := range options.Address {
		if !prefix.IsValid() || prefix.Addr().IsUnspecified() || prefix.Addr().Zone() != "" {
			return nil, E.New("invalid static address: ", prefix)
		}
		if requestedStaticMode {
			if prefix.Addr().Is4In6() {
				return nil, E.New("invalid static address: ", prefix)
			}
			if prefix.Addr().Is4() {
				if hasStaticV4 {
					return nil, E.New("multiple IPv4 static addresses are not supported")
				}
				hasStaticV4 = true
			} else {
				if hasStaticV6 {
					return nil, E.New("multiple IPv6 static addresses are not supported")
				}
				hasStaticV6 = true
			}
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
		ctx:                    ctx,
		cancel:                 cancel,
		logger:                 options.Logger,
		httpClient:             options.HTTPClient,
		mode:                   options.Mode,
		request:                request,
		omitCapsuleContextID:   options.OmitCapsuleContextID,
		staticAddresses:        slices.Clone(options.Address),
		addressMode:            options.AddressMode,
		advertiseRoutes:        advertiseRoutes,
		handler:                options.Handler,
		onAddressesInvalidated: options.OnAddressesInvalidated,
		stateUpdated:           make(chan struct{}),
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
	invalidated := c.setActiveAddressesLocked(nil)
	loopDone := c.loopDone
	c.notifyStateLocked()
	c.access.Unlock()
	c.notifyAddressesInvalidated(invalidated)
	c.cancel()
	if loopDone != nil {
		<-loopDone
	}
	if c.httpClient == nil {
		return nil
	}
	return c.httpClient.Close()
}

func (c *Client) setActiveAddressesLocked(addresses []netip.Prefix) bool {
	prev := c.activeAddresses.Load()
	hadAddresses := prev != nil && len(prev.addresses) > 0
	if len(addresses) == 0 {
		if !hadAddresses {
			return false
		}
		c.activeAddresses.Store(&activeAddressSnapshot{
			generation: c.activeAddressGen.Add(1),
		})
		return true
	}
	if prev != nil && slices.Equal(prev.addresses, addresses) {
		return false
	}
	c.activeAddresses.Store(&activeAddressSnapshot{
		addresses:  slices.Clone(addresses),
		generation: c.activeAddressGen.Add(1),
	})
	return hadAddresses
}

func (c *Client) notifyAddressesInvalidated(invalidated bool) {
	if invalidated && c.onAddressesInvalidated != nil {
		c.onAddressesInvalidated()
	}
}

// ActiveAddressesSnapshot returns a read-only snapshot of the currently active
// tunnel addresses together with a monotonic ownership generation counter.
func (c *Client) ActiveAddressesSnapshot() ([]netip.Prefix, uint64) {
	snap := c.activeAddresses.Load()
	if snap == nil || len(snap.addresses) == 0 {
		return nil, 0
	}
	return snap.addresses, snap.generation
}

// ActiveAddresses returns a read-only snapshot of the currently active tunnel
// addresses for the live session, or nil when disconnected, suspended, or
// withdrawn.
func (c *Client) ActiveAddresses() []netip.Prefix {
	addresses, _ := c.ActiveAddressesSnapshot()
	return addresses
}

func (c *Client) Started() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.started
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
		suspended := c.suspended
		resetting := c.resetting > 0
		stateUpdated := c.stateUpdated
		if !resetting {
			c.restarting = false
			c.attemptInterrupted = false
		}
		if !suspended && !resetting {
			c.lastError = nil
		}
		c.access.Unlock()
		if suspended || resetting {
			select {
			case <-stateUpdated:
				continue
			case <-c.ctx.Done():
				return
			}
		}
		established, err := c.connect()
		if c.ctx.Err() != nil {
			return
		}
		c.access.Lock()
		interrupted := c.suspended || c.restarting || c.attemptInterrupted
		c.attemptInterrupted = false
		if !interrupted {
			c.lastError = err
		}
		c.notifyStateLocked()
		stateUpdated = c.stateUpdated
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

func (c *Client) connect() (bool, error) {
	c.access.Lock()
	if c.suspended || c.restarting || c.ctx.Err() != nil {
		c.access.Unlock()
		return false, nil
	}
	attemptCtx, cancelAttempt := context.WithCancel(c.ctx)
	c.dialCancel = cancelAttempt
	c.access.Unlock()

	dialCtx, cancelDial := context.WithTimeout(attemptCtx, C.TCPTimeout)
	stream, err := c.httpClient.OpenTunnel(dialCtx, c.request)
	cancelDial()
	cancelAttempt()
	if err == nil && c.beforeRegisterSession != nil {
		c.beforeRegisterSession()
	}

	c.access.Lock()
	c.dialCancel = nil
	if err != nil {
		c.access.Unlock()
		return false, err
	}
	if c.suspended || c.restarting || c.attemptInterrupted || c.ctx.Err() != nil {
		c.access.Unlock()
		stream.Close()
		return false, nil
	}
	_, usingHTTP3 := stream.(transportHTTP.DatagramStream)
	warpMode := c.mode.isWARP()
	warpHTTP2Session := warpMode && !usingHTTP3
	requestMode := !warpMode && len(c.staticAddresses) > 0 && c.addressMode == AddressModeRequest
	pureStaticMode := warpMode || (len(c.staticAddresses) > 0 && !requestMode)
	current := &clientSession{
		client:        c,
		pureStatic:    pureStaticMode,
		requestMode:   requestMode,
		nextRequestID: 3,
	}
	var staticRequests []AssignedAddress
	if requestMode {
		current.requested = make([]addressRequestState, 0, len(c.staticAddresses))
		staticRequests = make([]AssignedAddress, 0, len(c.staticAddresses))
		for _, prefix := range c.staticAddresses {
			var requestID uint64
			isIPv4 := prefix.Addr().Is4()
			if isIPv4 {
				requestID = 1
				current.allowIPv4 = true
			} else {
				requestID = 2
				current.allowIPv6 = true
			}
			current.requested = append(current.requested, addressRequestState{
				configured: prefix,
				isIPv4:     isIPv4,
				primaryID:  requestID,
				pendingID:  requestID,
			})
			staticRequests = append(staticRequests, AssignedAddress{
				RequestID: requestID,
				Prefix:    netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen()),
			})
		}
		current.negotiationStop = make(chan struct{})
		current.negotiationDoneCh = make(chan struct{})
	}
	current.session = newSession(c.ctx, stream, current, c.handler.FrontHeadroom, sessionOptions{
		omitCapsuleContextID:   c.omitCapsuleContextID || warpHTTP2Session,
		ignoreAddressCapsules:  warpMode,
		disableControlCapsules: warpHTTP2Session,
	})
	c.current = current
	c.access.Unlock()

	if requestMode {
		timeout := c.negotiationTimeout
		if timeout <= 0 {
			timeout = staticAddressNegotiationTimeout
		}
		timer := time.NewTimer(timeout)
		go func() {
			defer close(current.negotiationDoneCh)
			defer timer.Stop()
			select {
			case <-current.negotiationStop:
				return
			case <-current.ctx.Done():
				return
			case <-timer.C:
				current.onNegotiationTimeout()
			}
		}()
		defer func() {
			current.stopNegotiationTimer()
			<-current.negotiationDoneCh
		}()
	}

	switch {
	case pureStaticMode:
	case requestMode:
		err = current.writeCapsule(newAddressCapsule(capsuleTypeAddressRequest, staticRequests))
	default:
		err = current.writeCapsule(newAddressCapsule(capsuleTypeAddressRequest, []AssignedAddress{
			{RequestID: 1, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 32)},
			{RequestID: 2, Prefix: netip.PrefixFrom(netip.IPv6Unspecified(), 128)},
		}))
	}
	if err == nil && !requestMode && len(c.advertiseRoutes) > 0 {
		if warpHTTP2Session {
			c.logger.Warn("WARP HTTP/2 does not support advertise_routes; skipping route advertisement for this session")
		} else {
			err = current.writeCapsule(newRouteCapsule(c.advertiseRoutes))
		}
	}
	if err == nil && pureStaticMode {
		err = current.setAddresses(slices.Clone(c.staticAddresses))
	}
	if err != nil {
		current.cancel(err)
	}
	err = current.run()
	c.access.Lock()
	var invalidated bool
	if c.current == current {
		c.current = nil
		invalidated = c.setActiveAddressesLocked(nil)
	}
	suppressHTTP3Fallback := current.shouldSuppressHTTP3Fallback(err)
	if usingHTTP3 && !suppressHTTP3Fallback && !c.suspended && !c.restarting && !c.attemptInterrupted && c.ctx.Err() == nil {
		c.httpClient.ReportTunnelError(err)
	}
	c.access.Unlock()
	c.notifyAddressesInvalidated(invalidated)
	current.access.Lock()
	established := current.established
	current.ready = false
	current.access.Unlock()
	return established, err
}

func (c *Client) activeSession() *clientSession {
	c.access.Lock()
	defer c.access.Unlock()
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
	if current == nil || c.suspended || c.restarting || current.ctx.Err() != nil {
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
		if current != nil && !suspended && !c.restarting && current.ctx.Err() == nil {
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
			return E.New("suspended")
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
	invalidated := c.setActiveAddressesLocked(nil)
	if c.dialCancel != nil {
		c.attemptInterrupted = true
		c.dialCancel()
	}
	if c.current != nil {
		c.attemptInterrupted = true
		c.current.cancel(E.New("suspended"))
	}
	if c.httpClient != nil {
		c.httpClient.SetKeepIdleConnections(false)
	}
	c.notifyStateLocked()
	c.access.Unlock()
	c.notifyAddressesInvalidated(invalidated)
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.suspended {
		return
	}
	c.suspended = false
	c.lastError = nil
	if c.httpClient != nil {
		c.httpClient.SetKeepIdleConnections(true)
	}
	c.notifyStateLocked()
}

func (c *Client) RestartSession() {
	c.access.Lock()
	c.restarting = true
	invalidated := c.setActiveAddressesLocked(nil)
	c.resetting++
	if c.dialCancel != nil {
		c.attemptInterrupted = true
		c.dialCancel()
	}
	if c.current != nil {
		c.attemptInterrupted = true
		c.current.cancel(E.New("network changed"))
	}
	c.lastError = nil
	c.access.Unlock()
	c.notifyAddressesInvalidated(invalidated)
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
	if current.requestMode {
		return c.writeRequestModePacketBuffers(current, packetBuffers, forwarded)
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

func (c *Client) writeRequestModePacketBuffers(current *clientSession, packetBuffers []*buf.Buffer, forwarded bool) error {
	current.access.Lock()
	snap := current.snapshot
	ready := current.ready
	current.access.Unlock()
	if !ready || snap == nil || current.ctx.Err() != nil {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	inet4Address, inet6Address := firstAddresses(snap.configuration.Address)
	var replies []*buf.Buffer
	routedBuffers := packetBuffers[:0]
	for _, packetBuffer := range packetBuffers {
		source, destination, protocol, valid := packetAddresses(packetBuffer.Bytes())
		if !valid {
			packetBuffer.Release()
			continue
		}
		if !snap.allowsFamily(destination) || !snap.allowsFamily(source) {
			packetBuffer.Release()
			continue
		}
		if !snap.allowsPacketAddress(source) {
			packetBuffer.Release()
			continue
		}
		errorType := tun.ICMPErrorNoRoute
		routed := !snap.configuration.RoutesAdvertised || RoutesContain(snap.configuration.Routes, destination, protocol)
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
	sent, err := current.writePacketsFilteredCount(routedBuffers, func(packet []byte) bool {
		if current.ctx.Err() != nil {
			return false
		}
		source, destination, protocol, valid := packetAddresses(packet)
		if !valid {
			return false
		}
		current.access.Lock()
		live := current.ready && current.snapshot != nil && current.snapshot.generation == snap.generation
		current.access.Unlock()
		if !live {
			return false
		}
		if !snap.allowsFamily(destination) || !snap.allowsFamily(source) || !snap.allowsPacketAddress(source) {
			return false
		}
		return !snap.configuration.RoutesAdvertised || RoutesContain(snap.configuration.Routes, destination, protocol)
	})
	if err != nil {
		current.cancel(err)
	} else if sent > 0 {
		current.access.Lock()
		current.recentRejection = false
		current.access.Unlock()
	}
	if len(replies) > 0 {
		return c.handler.WriteInboundBuffers(replies)
	}
	return nil
}

func (s *clientSession) logWarn(args ...any) {
	if s.client != nil && s.client.logger != nil {
		s.client.logger.Warn(args...)
	}
}

func (s *clientSession) allowsConfiguredFamily(address netip.Addr) bool {
	if !s.requestMode {
		return true
	}
	if address.Is4() {
		return s.allowIPv4
	}
	return s.allowIPv6
}

func (s *clientSession) shouldSuppressHTTP3Fallback(err error) bool {
	if !s.requestMode || err == nil {
		return false
	}
	s.access.Lock()
	recentRejection := s.recentRejection
	s.access.Unlock()
	if !recentRejection {
		return false
	}
	return errors.Is(err, io.EOF) || isHTTP3NormalStreamClose(err)
}

func (s *clientSession) stopNegotiationTimer() {
	s.access.Lock()
	if !s.negotiationStopped && s.negotiationStop != nil {
		s.negotiationStopped = true
		close(s.negotiationStop)
	}
	s.access.Unlock()
}

func (s *clientSession) onNegotiationTimeout() {
	s.controlAccess.Lock()
	defer s.controlAccess.Unlock()

	s.access.Lock()
	if s.phase != negotiationCollecting || s.ctx.Err() != nil {
		s.access.Unlock()
		return
	}
	var (
		pending  []string
		assigned []netip.Prefix
	)
	for _, req := range s.requested {
		if req.pendingID != 0 {
			pending = append(pending, req.configured.Addr().String())
		}
		assigned = append(assigned, req.candidates...)
	}
	if len(assigned) == 0 {
		s.phase = negotiationFailed
		s.access.Unlock()
		s.cancel(E.New("timed out waiting for server confirmation of requested address: ", strings.Join(pending, ", ")))
		return
	}
	s.phase = negotiationApplying
	s.access.Unlock()

	s.logWarn("timed out waiting for server confirmation of requested address (", strings.Join(pending, ", "), "); falling back to server-assigned ", joinPrefixes(assigned))
	if err := s.applyRequestedSnapshotLocked(assigned, true); err != nil {
		s.cancel(err)
	}
}

func filterRoutesForFamilies(routes []AddressRange, allowIPv4 bool, allowIPv6 bool) []AddressRange {
	if allowIPv4 && allowIPv6 {
		return routes
	}
	filtered := make([]AddressRange, 0, len(routes))
	for _, route := range routes {
		if (route.Start.Is4() && allowIPv4) || (route.Start.Is6() && allowIPv6) {
			filtered = append(filtered, route)
		}
	}
	return filtered
}

func convertAssignedPrefix(serverPrefix netip.Prefix, configured []netip.Prefix) (netip.Prefix, bool) {
	if serverPrefix.IsSingleIP() {
		addr := serverPrefix.Addr()
		for _, cfg := range configured {
			if cfg.Addr() == addr {
				return cfg, true
			}
		}
		return serverPrefix, false
	}
	return netip.PrefixFrom(serverPrefix.Addr().Next(), serverPrefix.Bits()), false
}

func convertDynamicPrefix(serverPrefix netip.Prefix) netip.Prefix {
	localAddress := serverPrefix.Addr()
	if !serverPrefix.IsSingleIP() {
		localAddress = localAddress.Next()
	}
	return netip.PrefixFrom(localAddress, serverPrefix.Bits())
}

func isValidUsablePrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() {
		return false
	}
	if prefix.IsSingleIP() && prefix.Addr().IsUnspecified() {
		return false
	}
	return true
}

func joinPrefixes(prefixes []netip.Prefix) string {
	parts := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		parts[i] = prefix.String()
	}
	return strings.Join(parts, ", ")
}

func appendUniquePrefix(dst []netip.Prefix, prefix netip.Prefix) []netip.Prefix {
	if slices.Contains(dst, prefix) {
		return dst
	}
	return append(dst, prefix)
}

func sortPrefixesCanonical(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) <= 1 {
		return prefixes
	}
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			out = append(out, prefix)
		}
	}
	for _, prefix := range prefixes {
		if !prefix.Addr().Is4() {
			out = append(out, prefix)
		}
	}
	return out
}

func (s *clientSession) handleRequestedAddressAssign(addresses []AssignedAddress) error {
	s.controlAccess.Lock()
	s.access.Lock()
	phase := s.phase
	if phase == negotiationFailed {
		s.access.Unlock()
		s.controlAccess.Unlock()
		return context.Cause(s.ctx)
	}
	if phase == negotiationLive {
		s.access.Unlock()
		err := s.handleLiveRequestedAddressAssignLocked(addresses)
		s.controlAccess.Unlock()
		return err
	}

	knownIDs := make(map[uint64]int, len(s.requested)*2)
	pendingByID := make(map[uint64]int, len(s.requested))
	for i, req := range s.requested {
		knownIDs[req.primaryID] = i
		if req.pendingID != 0 {
			knownIDs[req.pendingID] = i
			pendingByID[req.pendingID] = i
		}
	}

	seenIDPrefix := make(map[uint64]netip.Prefix, len(addresses))
	var (
		hasNonZeroID bool
		id0V4        []netip.Prefix
		id0V6        []netip.Prefix
		pendingReply = make(map[int]netip.Prefix, len(s.requested))
		pendingRej   = make(map[int]bool, len(s.requested))
	)
	for _, entry := range addresses {
		if entry.RequestID != 0 {
			hasNonZeroID = true
			if _, known := knownIDs[entry.RequestID]; known {
				if prev, dup := seenIDPrefix[entry.RequestID]; dup && prev != entry.Prefix {
					s.phase = negotiationFailed
					s.ready = false
					s.access.Unlock()
					s.controlAccess.Unlock()
					s.stopNegotiationTimer()
					err := E.New("contradictory ADDRESS_ASSIGN for request id ", entry.RequestID, ": ", prev, " vs ", entry.Prefix)
					s.cancel(err)
					return err
				}
				seenIDPrefix[entry.RequestID] = entry.Prefix
			}
			if idx, isPending := pendingByID[entry.RequestID]; isPending {
				req := s.requested[idx]
				if isValidUsablePrefix(entry.Prefix) && entry.Prefix.Addr().Is4() == req.isIPv4 {
					pendingReply[idx] = entry.Prefix
				} else {
					pendingRej[idx] = true
				}
				continue
			}
			continue
		}
		if !isValidUsablePrefix(entry.Prefix) || !s.allowsConfiguredFamily(entry.Prefix.Addr()) {
			continue
		}
		if entry.Prefix.Addr().Is4() {
			id0V4 = appendUniquePrefix(id0V4, entry.Prefix)
		} else {
			id0V6 = appendUniquePrefix(id0V6, entry.Prefix)
		}
	}

	if len(pendingRej) == 0 && len(pendingReply) > 0 {
		s.recentRejection = false
	}

	unsolicitedSnapshot := !hasNonZeroID
	var (
		retryRequests []AssignedAddress
		warnLogs      []string
	)
	for i := range s.requested {
		req := &s.requested[i]
		familyName := "IPv6"
		id0Candidates := id0V6
		if req.isIPv4 {
			familyName = "IPv4"
			id0Candidates = id0V4
		}
		if replyPrefix, hasReply := pendingReply[i]; hasReply {
			req.candidates = []netip.Prefix{replyPrefix}
			req.primaryAnswered = true
			req.pendingID = 0
			req.rejectedAll = false
			if !replyPrefix.IsSingleIP() || replyPrefix.Addr() != req.configured.Addr() {
				warnLogs = append(warnLogs, "server assigned "+replyPrefix.String()+" instead of requested "+req.configured.Addr().String())
			}
			continue
		}
		if pendingRej[i] {
			s.recentRejection = true
			if !req.primaryAnswered {
				req.primaryAnswered = true
				req.primaryRejected = true
			}
			if len(id0Candidates) > 0 {
				req.candidates = slices.Clone(id0Candidates)
			}
			if len(req.candidates) > 0 {
				req.pendingID = 0
				req.rejectedAll = false
				warnLogs = append(warnLogs, "server rejected requested address "+req.configured.Addr().String()+"; falling back to server-assigned "+joinPrefixes(req.candidates))
			} else if !req.fallbackSent {
				retryID := s.nextRequestID
				s.nextRequestID++
				req.pendingID = retryID
				req.fallbackSent = true
				unspecified := netip.PrefixFrom(netip.IPv6Unspecified(), 128)
				if req.isIPv4 {
					unspecified = netip.PrefixFrom(netip.IPv4Unspecified(), 32)
				}
				retryRequests = append(retryRequests, AssignedAddress{
					RequestID: retryID,
					Prefix:    unspecified,
				})
				warnLogs = append(warnLogs, "server rejected requested address "+req.configured.Addr().String()+" with no fallback assignment; retrying "+familyName+" with wildcard request")
			} else {
				req.pendingID = 0
				req.rejectedAll = true
				warnLogs = append(warnLogs, "server rejected wildcard fallback address request for "+familyName+" (requested "+req.configured.Addr().String()+")")
			}
			continue
		}
		if len(id0Candidates) > 0 {
			req.candidates = slices.Clone(id0Candidates)
			req.rejectedAll = false
		} else if unsolicitedSnapshot {
			req.candidates = nil
		}
	}

	if len(retryRequests) > 0 {
		s.access.Unlock()
		s.controlAccess.Unlock()
		for _, msg := range warnLogs {
			s.logWarn(msg)
		}
		return s.writeCapsule(newAddressCapsule(capsuleTypeAddressRequest, retryRequests))
	}

	allSettled := true
	var (
		assigned        []netip.Prefix
		missingFamilies []string
	)
	for _, req := range s.requested {
		if req.pendingID != 0 {
			allSettled = false
			break
		}
		if len(req.candidates) == 0 {
			if req.isIPv4 {
				missingFamilies = append(missingFamilies, "IPv4")
			} else {
				missingFamilies = append(missingFamilies, "IPv6")
			}
		} else {
			assigned = append(assigned, req.candidates...)
		}
	}

	if !allSettled {
		s.access.Unlock()
		s.controlAccess.Unlock()
		for _, msg := range warnLogs {
			s.logWarn(msg)
		}
		return nil
	}

	if len(assigned) == 0 {
		s.phase = negotiationFailed
		s.ready = false
		s.access.Unlock()
		s.controlAccess.Unlock()
		s.stopNegotiationTimer()
		for _, msg := range warnLogs {
			s.logWarn(msg)
		}
		err := E.New("server rejected requested addresses and provided no usable fallback address")
		s.cancel(err)
		return err
	}

	s.phase = negotiationApplying
	s.access.Unlock()

	for _, msg := range warnLogs {
		s.logWarn(msg)
	}
	if len(missingFamilies) > 0 {
		s.logWarn("no usable server-assigned address for ", strings.Join(missingFamilies, ", "), "; continuing with ", joinPrefixes(assigned))
	}
	err := s.applyRequestedSnapshotLocked(assigned, true)
	s.controlAccess.Unlock()
	return err
}

func (s *clientSession) handleLiveRequestedAddressAssignLocked(addresses []AssignedAddress) error {
	var assigned []netip.Prefix
	for _, entry := range addresses {
		if entry.RequestID != 0 && entry.Prefix.IsSingleIP() && entry.Prefix.Addr().IsUnspecified() {
			continue
		}
		if !isValidUsablePrefix(entry.Prefix) || !s.allowsConfiguredFamily(entry.Prefix.Addr()) {
			continue
		}
		assigned = appendUniquePrefix(assigned, entry.Prefix)
	}
	assigned = sortPrefixesCanonical(assigned)
	s.access.Lock()
	var prevAssigned []netip.Prefix
	if s.snapshot != nil {
		prevAssigned = s.snapshot.assigned
	}
	s.recentRejection = false
	s.access.Unlock()
	if len(assigned) > 0 && !slices.Equal(prevAssigned, assigned) {
		if len(prevAssigned) == 0 {
			s.logWarn("server reassigned addresses after withdrawal: ", joinPrefixes(assigned))
		} else {
			s.logWarn("server reassigned addresses: ", joinPrefixes(prevAssigned), " -> ", joinPrefixes(assigned))
		}
	}
	return s.applyRequestedSnapshotLocked(assigned, false)
}

func (s *clientSession) applyRequestedSnapshotLocked(assigned []netip.Prefix, isInitial bool) error {
	if len(assigned) == 0 {
		s.client.access.Lock()
		s.access.Lock()
		alreadyWithdrawn := !s.ready && (s.snapshot == nil || len(s.snapshot.assigned) == 0)
		if alreadyWithdrawn {
			s.access.Unlock()
			s.client.access.Unlock()
			return nil
		}
		s.generation++
		s.snapshot = &clientAddressSnapshot{generation: s.generation}
		s.ready = false
		var invalidated bool
		if s.client.current == s {
			invalidated = s.client.setActiveAddressesLocked(nil)
		}
		needWithdrawRoutes := s.routesEverSent && len(s.advertisedRoutes) > 0
		if needWithdrawRoutes {
			s.advertisedRoutes = nil
		}
		s.client.notifyStateLocked()
		s.access.Unlock()
		s.client.access.Unlock()
		s.client.notifyAddressesInvalidated(invalidated)

		s.logWarn("server withdrew all assigned addresses; waiting for reassignment")
		if needWithdrawRoutes {
			return s.writeCapsule(newRouteCapsule(nil))
		}
		return nil
	}

	assigned = sortPrefixesCanonical(assigned)
	localAddresses := make([]netip.Prefix, 0, len(assigned))
	var activeIPv4, activeIPv6 bool
	for _, serverPrefix := range assigned {
		localPrefix, _ := convertAssignedPrefix(serverPrefix, s.client.staticAddresses)
		localAddresses = append(localAddresses, localPrefix)
		if serverPrefix.Addr().Is4() {
			activeIPv4 = true
		} else {
			activeIPv6 = true
		}
	}

	desiredAdv := filterRoutesForFamilies(s.client.advertiseRoutes, activeIPv4, activeIPv6)
	var needSendAdv bool
	s.client.access.Lock()
	s.access.Lock()
	effectiveRoutes := filterRoutesForFamilies(s.pendingRoutes, activeIPv4, activeIPv6)
	routesAdvertised := s.routesAdvertised
	if len(desiredAdv) > 0 {
		needSendAdv = !s.routesEverSent || !slices.Equal(s.advertisedRoutes, desiredAdv)
	} else {
		needSendAdv = s.routesEverSent && len(s.advertisedRoutes) > 0
	}
	if s.ready && s.snapshot != nil &&
		!needSendAdv &&
		slices.Equal(s.snapshot.assigned, assigned) &&
		slices.Equal(s.snapshot.configuration.Address, localAddresses) &&
		s.snapshot.configuration.RoutesAdvertised == routesAdvertised &&
		slices.Equal(s.snapshot.configuration.Routes, effectiveRoutes) {
		s.access.Unlock()
		s.client.access.Unlock()
		return nil
	}
	addrChanged := s.snapshot == nil ||
		!slices.Equal(s.snapshot.assigned, assigned) ||
		!slices.Equal(s.snapshot.configuration.Address, localAddresses)
	var invalidated bool
	if addrChanged {
		s.generation++
		s.ready = false
		s.snapshot = &clientAddressSnapshot{generation: s.generation}
		if s.client.current == s {
			invalidated = s.client.setActiveAddressesLocked(nil)
		}
		s.client.notifyStateLocked()
	}
	newConfig := Configuration{
		Address:          slices.Clone(localAddresses),
		Routes:           slices.Clone(effectiveRoutes),
		RoutesAdvertised: routesAdvertised,
	}
	s.access.Unlock()
	s.client.access.Unlock()
	s.client.notifyAddressesInvalidated(invalidated)

	if s.ctx.Err() != nil {
		if isInitial {
			s.access.Lock()
			s.phase = negotiationFailed
			s.access.Unlock()
			s.stopNegotiationTimer()
		}
		return context.Cause(s.ctx)
	}
	err := s.client.handler.UpdateConfiguration(newConfig)
	if err != nil {
		if isInitial {
			s.access.Lock()
			s.phase = negotiationFailed
			s.access.Unlock()
			s.stopNegotiationTimer()
		}
		return E.Cause(err, "update configuration")
	}

	if needSendAdv {
		if err = s.writeCapsule(newRouteCapsule(desiredAdv)); err != nil {
			if isInitial {
				s.access.Lock()
				s.phase = negotiationFailed
				s.access.Unlock()
				s.stopNegotiationTimer()
			}
			return err
		}
	}

	s.client.access.Lock()
	active := s.client.current == s && !s.client.closed && !s.client.suspended && !s.client.restarting && s.ctx.Err() == nil && s.client.ctx.Err() == nil
	if active {
		s.access.Lock()
		if needSendAdv {
			s.routesEverSent = true
			s.advertisedRoutes = slices.Clone(desiredAdv)
		}
		s.generation++
		s.snapshot = &clientAddressSnapshot{
			configuration: newConfig,
			assigned:      slices.Clone(assigned),
			advertised:    slices.Clone(s.advertisedRoutes),
			activeIPv4:    activeIPv4,
			activeIPv6:    activeIPv6,
			generation:    s.generation,
		}
		s.phase = negotiationLive
		s.ready = true
		s.established = true
		if !isInitial {
			s.recentRejection = false
		}
		s.access.Unlock()
		s.client.setActiveAddressesLocked(newConfig.Address)
		s.client.everReady = true
		s.client.lastError = nil
		s.client.notifyStateLocked()
	}
	s.client.access.Unlock()

	if isInitial {
		s.stopNegotiationTimer()
	}
	return nil
}

func (s *clientSession) handleAddressAssign(addresses []AssignedAddress) error {
	if s.pureStatic {
		return nil
	}
	if s.requestMode {
		return s.handleRequestedAddressAssign(addresses)
	}
	var assigned []netip.Prefix
	for _, address := range addresses {
		if address.RequestID != 0 && address.Prefix.Addr().IsUnspecified() && address.Prefix.IsSingleIP() {
			continue
		}
		assigned = append(assigned, convertDynamicPrefix(address.Prefix))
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
	if s.requestMode {
		filtered := filterRoutesForFamilies(routes, s.allowIPv4, s.allowIPv6)
		s.controlAccess.Lock()
		defer s.controlAccess.Unlock()
		s.access.Lock()
		if s.routesAdvertised && slices.Equal(s.pendingRoutes, filtered) {
			s.access.Unlock()
			return nil
		}
		s.pendingRoutes = slices.Clone(filtered)
		s.routesAdvertised = true
		if s.phase != negotiationLive || s.snapshot == nil || len(s.snapshot.assigned) == 0 {
			s.access.Unlock()
			return nil
		}
		assigned := slices.Clone(s.snapshot.assigned)
		s.access.Unlock()
		return s.applyRequestedSnapshotLocked(assigned, false)
	}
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
		s.access.Lock()
		s.ready = false
		s.access.Unlock()
		var invalidated bool
		if s.client.current == s {
			invalidated = s.client.setActiveAddressesLocked(nil)
		}
		s.client.notifyStateLocked()
		s.client.access.Unlock()
		s.client.notifyAddressesInvalidated(invalidated)
		return nil
	}
	if s.ctx.Err() != nil {
		return context.Cause(s.ctx)
	}
	s.client.access.Lock()
	var invalidated bool
	if s.client.current == s && !slices.Equal(s.client.ActiveAddresses(), configuration.Address) {
		s.access.Lock()
		s.ready = false
		s.access.Unlock()
		invalidated = s.client.setActiveAddressesLocked(nil)
		s.client.notifyStateLocked()
	}
	s.client.access.Unlock()
	s.client.notifyAddressesInvalidated(invalidated)
	err := s.client.handler.UpdateConfiguration(configuration)
	if err != nil {
		return E.Cause(err, "update configuration")
	}
	s.client.access.Lock()
	active := s.client.current == s && !s.client.closed && !s.client.suspended && !s.client.restarting && s.ctx.Err() == nil && s.client.ctx.Err() == nil
	if active {
		s.access.Lock()
		s.ready = true
		s.established = true
		s.access.Unlock()
		s.client.setActiveAddressesLocked(configuration.Address)
		s.client.everReady = true
		s.client.lastError = nil
		s.client.notifyStateLocked()
	}
	s.client.access.Unlock()
	return nil
}

func (s *clientSession) handleAddressRequest(addresses []AssignedAddress) error {
	if s.client != nil && s.client.mode.isWARP() {
		return nil
	}
	rejections := make([]AssignedAddress, 0, len(addresses))
	for _, address := range addresses {
		rejections = append(rejections, rejectedAddress(address.RequestID, address.Prefix.Addr().Is6()))
	}
	return s.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, rejections))
}

func (s *clientSession) handlePacket(buffer *buf.Buffer) {
	_, destination, _, valid := packetAddresses(buffer.Bytes())
	if !valid {
		buffer.Release()
		return
	}
	if s.requestMode {
		s.access.Lock()
		snap := s.snapshot
		ready := s.ready
		s.access.Unlock()
		if !ready || snap == nil || s.ctx.Err() != nil {
			buffer.Release()
			return
		}
		if !snap.allowsFamily(destination) {
			buffer.Release()
			return
		}
		if !snap.allowsPacketAddress(destination) {
			inet4Address, inet6Address := firstAddresses(snap.configuration.Address)
			reply, built := buildICMPError(buffer.Bytes(), tun.ICMPErrorNoRoute, inet4Address, inet6Address, 0, transportHTTP.CapsuleHeadroom)
			buffer.Release()
			if built {
				_ = s.writePackets([]*buf.Buffer{reply})
			}
			return
		}
		s.access.Lock()
		stillCurrent := s.ready && s.snapshot != nil && s.snapshot.generation == snap.generation && s.ctx.Err() == nil
		if stillCurrent {
			s.recentRejection = false
		}
		s.access.Unlock()
		if !stillCurrent {
			buffer.Release()
			return
		}
		err := s.client.handler.WaitWriteInboundBuffers([]*buf.Buffer{buffer})
		if err != nil {
			s.client.logger.Debug(E.Cause(err, "write packet to device"))
		}
		return
	}
	s.access.Lock()
	configuration := s.configuration
	s.access.Unlock()
	destinationAllowed := prefixesContain(configuration.Address, destination) || (!s.disableControlCapsules && rangesContain(s.client.advertiseRoutes, destination))
	if !destinationAllowed {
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
	var inet4Address, inet6Address netip.Addr
	if s.requestMode {
		source, destination, _, valid := packetAddresses(buffer.Bytes())
		s.access.Lock()
		snap := s.snapshot
		ready := s.ready
		s.access.Unlock()
		if !valid || !ready || snap == nil || s.ctx.Err() != nil || !snap.allowsFamily(source) || !snap.allowsFamily(destination) || !snap.allowsPacketAddress(source) {
			buffer.Release()
			return
		}
		inet4Address, inet6Address = firstAddresses(snap.configuration.Address)
	} else {
		s.access.Lock()
		inet4Address, inet6Address = firstAddresses(s.configuration.Address)
		s.access.Unlock()
	}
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
