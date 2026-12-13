package masque

import (
	"context"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"go4.org/netipx"
)

type ServerHandler interface {
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error
	FrontHeadroom() int
	NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue
}

type ServerOptions struct {
	Context         context.Context
	Logger          logger.ContextLogger
	Path            string
	Address         []netip.Prefix
	UserAddresses   map[string][]netip.Addr
	AdvertiseRoutes []netip.Prefix
	Resolve         func(ctx context.Context, domain string) ([]netip.Addr, error)
	Handler         ServerHandler
}

type userReservation struct {
	inet4 netip.Addr
	inet6 netip.Addr
}

func (r userReservation) forFamily(is4 bool) (netip.Addr, bool) {
	if is4 {
		return r.inet4, r.inet4.IsValid()
	}
	return r.inet6, r.inet6.IsValid()
}

type Server struct {
	ctx              context.Context
	logger           logger.ContextLogger
	template         *Template
	pools            []*addressPool
	inet4Address     netip.Addr
	inet6Address     netip.Addr
	userReservations map[string]userReservation
	reservedOwners   map[netip.Addr]string
	advertiseRoutes  *netipx.IPSet
	resolve          func(ctx context.Context, domain string) ([]netip.Addr, error)
	handler          ServerHandler
	access           sync.RWMutex
	closed           bool
	addresses        map[netip.Addr]*serverSession
	advertisements   []*serverSession
}

type serverSession struct {
	*session
	queue            *tun.OutboundQueue
	replyQueue       *tun.OutboundQueue
	server           *Server
	ctx              context.Context
	source           M.Socksaddr
	user             string
	baseRoutes       *netipx.IPSet
	scopeProtocol    uint8
	addresses        []netip.Addr
	advertisedRoutes []AddressRange
	peerRoutes       []AddressRange
}

func NewServer(options ServerOptions) (*Server, error) {
	template, err := ParseTemplate(options.Path)
	if err != nil {
		return nil, err
	}
	if len(options.Address) == 0 {
		return nil, E.New("missing address")
	}
	server := &Server{
		ctx:              options.Context,
		logger:           options.Logger,
		template:         template,
		userReservations: make(map[string]userReservation),
		reservedOwners:   make(map[netip.Addr]string),
		resolve:          options.Resolve,
		handler:          options.Handler,
		addresses:        make(map[netip.Addr]*serverSession),
	}
	var builder netipx.IPSetBuilder
	for _, address := range options.Address {
		builder.AddPrefix(address.Masked())
		if address.Addr().Is4() {
			if server.inet4Address.IsValid() {
				return nil, E.New("multiple IPv4 addresses are not supported")
			}
			server.inet4Address = address.Addr()
		} else {
			if server.inet6Address.IsValid() {
				return nil, E.New("multiple IPv6 addresses are not supported")
			}
			server.inet6Address = address.Addr()
		}
		pool := newAddressPool(address)
		if !pool.hasUsableAddress() {
			return nil, E.New("address ", address, " leaves no addresses to assign")
		}
		server.pools = append(server.pools, pool)
	}
	for _, username := range slices.Sorted(maps.Keys(options.UserAddresses)) {
		addresses := options.UserAddresses[username]
		if len(addresses) == 0 {
			continue
		}
		if username == "" {
			return nil, E.New("masque user with reserved address requires a non-empty username")
		}
		var reservation userReservation
		for _, address := range addresses {
			if !address.IsValid() || address.IsUnspecified() || address.Zone() != "" || address.Is4In6() {
				return nil, E.New("invalid reserved address ", address, " for user ", username)
			}
			var pool *addressPool
			for _, candidate := range server.pools {
				if candidate.prefix.Addr().Is4() == address.Is4() {
					pool = candidate
					break
				}
			}
			if pool == nil {
				if address.Is4() {
					return nil, E.New("reserved IPv4 address ", address, " for user ", username, " requires an IPv4 pool")
				}
				return nil, E.New("reserved IPv6 address ", address, " for user ", username, " requires an IPv6 pool")
			}
			if address.Is4() {
				if reservation.inet4.IsValid() {
					return nil, E.New("user ", username, " has multiple reserved IPv4 addresses")
				}
				reservation.inet4 = address
			} else {
				if reservation.inet6.IsValid() {
					return nil, E.New("user ", username, " has multiple reserved IPv6 addresses")
				}
				reservation.inet6 = address
			}
			if !pool.prefix.Contains(address) {
				return nil, E.New("reserved address ", address, " for user ", username, " is outside pool ", pool.prefix)
			}
			if err := pool.reserve(address, username); err != nil {
				return nil, err
			}
			server.reservedOwners[address] = username
		}
		server.userReservations[username] = reservation
	}
	if len(options.AdvertiseRoutes) == 0 {
		builder.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		builder.AddPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	for _, route := range options.AdvertiseRoutes {
		builder.AddPrefix(route)
	}
	server.advertiseRoutes, err = builder.IPSet()
	if err != nil {
		return nil, E.Cause(err, "build advertised routes")
	}
	return server, nil
}

func (s *Server) NewTunnelRequest(ctx context.Context, request transportHTTP.TunnelRequest) {
	scope, matched, err := s.template.Match(request.Request().URL)
	if !matched {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": unexpected path: ", request.Request().URL.Path)
		request.Reject(http.StatusNotFound, nil)
		return
	}
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source()))
		request.Reject(http.StatusBadRequest, nil)
		return
	}
	s.access.RLock()
	closed := s.closed
	s.access.RUnlock()
	if closed {
		request.Reject(http.StatusServiceUnavailable, nil)
		return
	}
	var builder netipx.IPSetBuilder
	switch {
	case scope.Domain != "":
		addresses, resolveErr := s.resolve(ctx, scope.Domain)
		if resolveErr != nil {
			s.logger.ErrorContext(ctx, E.Cause(resolveErr, "process connection from ", request.Source(), ": resolve ", scope.Domain))
			request.Reject(http.StatusBadGateway, http.Header{"Proxy-Status": []string{"sing-box; error=dns_error"}})
			return
		}
		for _, address := range addresses {
			builder.Add(address)
		}
		builder.Intersect(s.advertiseRoutes)
	case scope.Prefix.IsValid():
		builder.AddPrefix(scope.Prefix)
		builder.Intersect(s.advertiseRoutes)
	default:
		builder.AddSet(s.advertiseRoutes)
	}
	baseRoutes, err := builder.IPSet()
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source(), ": build base routes"))
		request.Reject(http.StatusInternalServerError, nil)
		return
	}
	current := &serverSession{
		server:        s,
		ctx:           ctx,
		source:        request.Source(),
		baseRoutes:    baseRoutes,
		scopeProtocol: scope.Protocol,
	}
	current.user, _ = auth.UserFromContext[string](ctx)
	defer s.releaseSession(current)
	var reservation userReservation
	if current.user != "" {
		reservation = s.userReservations[current.user]
	}
	for _, pool := range s.pools {
		reservedAddress, hasReserved := reservation.forFamily(pool.prefix.Addr().Is4())
		if !hasReserved {
			continue
		}
		if !pool.allocateReserved(reservedAddress, current.user, current) {
			s.logger.ErrorContext(ctx, "[", current.user, "] process connection from ", request.Source(), ": reserved address ", reservedAddress, " is already in use")
			request.Reject(http.StatusServiceUnavailable, nil)
			return
		}
		current.addresses = append(current.addresses, reservedAddress)
	}
	for _, pool := range s.pools {
		if _, hasReserved := reservation.forFamily(pool.prefix.Addr().Is4()); hasReserved {
			continue
		}
		address, allocated := pool.allocate(current)
		if !allocated {
			continue
		}
		current.addresses = append(current.addresses, address)
	}
	if len(current.addresses) == 0 {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": address pool exhausted")
		request.Reject(http.StatusServiceUnavailable, nil)
		return
	}
	if len(current.addresses) > 1 {
		ordered := make([]netip.Addr, 0, len(current.addresses))
		for _, pool := range s.pools {
			for _, address := range current.addresses {
				if pool.prefix.Contains(address) {
					ordered = append(ordered, address)
					break
				}
			}
		}
		current.addresses = ordered
	}
	current.advertisedRoutes, err = buildAdvertisedRoutes(baseRoutes, current.addresses, scope.Protocol)
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source(), ": build routes"))
		request.Reject(http.StatusInternalServerError, nil)
		return
	}
	if len(current.advertisedRoutes) == 0 {
		s.logger.ErrorContext(ctx, "process connection from ", request.Source(), ": requested target is not routable")
		request.Reject(http.StatusForbidden, nil)
		return
	}
	stream, err := request.Accept()
	if err != nil {
		s.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", request.Source()))
		return
	}
	current.session = newSession(s.ctx, stream, current, s.receivedPacketHeadroom)
	current.queue = s.handler.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
		err := current.writePacketsFiltered(packetBuffers, func(packet []byte) bool {
			source, destination, protocol, valid := packetAddresses(packet)
			return valid && s.route(source, destination, protocol) == current
		})
		if err != nil {
			current.cancel(err)
		}
	})
	current.replyQueue = s.handler.NewOutboundQueue(func(packetBuffers []*buf.Buffer) {
		err := current.writePackets(packetBuffers)
		if err != nil {
			current.cancel(err)
		}
	})
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		current.cancel(net.ErrClosed)
		current.stopClose()
		stream.Close()
		return
	}
	for _, address := range current.addresses {
		s.addresses[address] = current
	}
	initialAssigned := current.assignedAddressesSnapshotLocked()
	initialRoutes := current.advertisedRoutes
	initialAddresses := slices.Clone(current.addresses)
	s.access.Unlock()
	assignedAddresses := strings.Join(common.Map(initialAddresses, netip.Addr.String), " ")
	if current.user != "" {
		s.logger.InfoContext(ctx, "[", current.user, "] inbound tunnel from ", request.Source(), " assigned ", assignedAddresses)
	} else {
		s.logger.InfoContext(ctx, "inbound tunnel from ", request.Source(), " assigned ", assignedAddresses)
	}
	err = current.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, initialAssigned))
	if err == nil {
		err = current.writeCapsule(newRouteCapsule(initialRoutes))
	}
	if err != nil {
		current.cancel(err)
		current.stopClose()
		stream.Close()
	} else {
		err = current.run()
	}
	if err != nil && !E.IsClosedOrCanceled(err) {
		s.logger.ErrorContext(ctx, E.Cause(err, "tunnel from ", request.Source(), " closed"))
	} else {
		s.logger.DebugContext(ctx, "tunnel from ", request.Source(), " closed")
	}
}

func buildAdvertisedRoutes(baseRoutes *netipx.IPSet, addresses []netip.Addr, protocol uint8) ([]AddressRange, error) {
	var familyBuilder netipx.IPSetBuilder
	for _, address := range addresses {
		if address.Is4() {
			familyBuilder.AddPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		} else {
			familyBuilder.AddPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0))
		}
	}
	families, err := familyBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	var routeBuilder netipx.IPSetBuilder
	if baseRoutes != nil {
		routeBuilder.AddSet(baseRoutes)
	}
	routeBuilder.Intersect(families)
	routeSet, err := routeBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	return common.Map(routeSet.Ranges(), func(it netipx.IPRange) AddressRange {
		return AddressRange{Start: it.From(), End: it.To(), Protocol: protocol}
	}), nil
}

func (s *Server) lockPools() {
	for _, pool := range s.pools {
		pool.access.Lock()
	}
}

func (s *Server) unlockPools() {
	for i := len(s.pools) - 1; i >= 0; i-- {
		s.pools[i].access.Unlock()
	}
}

func (s *Server) releaseSession(current *serverSession) {
	s.access.Lock()
	s.lockPools()
	for _, address := range current.addresses {
		if s.addresses[address] == current {
			delete(s.addresses, address)
		}
		for _, pool := range s.pools {
			if pool.prefix.Contains(address) {
				pool.releaseLocked(address, current)
			}
		}
	}
	s.advertisements = slices.DeleteFunc(s.advertisements, func(it *serverSession) bool {
		return it == current
	})
	queue := current.queue
	replyQueue := current.replyQueue
	s.unlockPools()
	s.access.Unlock()
	if queue != nil {
		queue.Close()
	}
	if replyQueue != nil {
		replyQueue.Close()
	}
}

func (s *Server) isReservedAddress(address netip.Addr) bool {
	_, reserved := s.reservedOwners[address]
	return reserved
}

func (s *Server) lookupLocked(destination netip.Addr, protocol uint8) *serverSession {
	current, loaded := s.addresses[destination]
	if loaded {
		return current
	}
	if destination == s.inet4Address || destination == s.inet6Address || s.isReservedAddress(destination) {
		return nil
	}
	for _, advertisement := range slices.Backward(s.advertisements) {
		if RoutesContain(advertisement.peerRoutes, destination, protocol) {
			return advertisement
		}
	}
	return nil
}

func (s *Server) lookup(destination netip.Addr, protocol uint8) *serverSession {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.lookupLocked(destination, protocol)
}

func (s *Server) routeLocked(source netip.Addr, destination netip.Addr, protocol uint8) *serverSession {
	target := s.lookupLocked(destination, protocol)
	if target == nil || !target.acceptsLocked(source, protocol) {
		return nil
	}
	return target
}

func (s *Server) route(source netip.Addr, destination netip.Addr, protocol uint8) *serverSession {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.routeLocked(source, destination, protocol)
}

func (s *Server) RouteOutbound(packet []byte) *tun.OutboundQueue {
	source, destination, protocol, valid := packetAddresses(packet)
	if !valid {
		return nil
	}
	target := s.route(source, destination, protocol)
	if target == nil {
		return nil
	}
	return target.queue
}

func (s *Server) Contains(address netip.Addr) bool {
	s.access.RLock()
	defer s.access.RUnlock()
	_, loaded := s.addresses[address]
	if loaded {
		return true
	}
	if address == s.inet4Address || address == s.inet6Address || s.isReservedAddress(address) {
		return false
	}
	return slices.ContainsFunc(s.advertisements, func(it *serverSession) bool {
		return rangesContain(it.peerRoutes, address)
	})
}

func (s *Server) ContainsRoute(address netip.Addr, protocol uint8) bool {
	return s.lookup(address, protocol) != nil
}

func (s *Server) WritePacketBuffers(packetBuffers []*buf.Buffer, forwarded bool) error {
	var (
		replies       []*buf.Buffer
		currentTarget *serverSession
	)
	currentBatch := make([]*buf.Buffer, 0, len(packetBuffers))
	for _, packetBuffer := range packetBuffers {
		source, destination, protocol, valid := packetAddresses(packetBuffer.Bytes())
		if !valid {
			packetBuffer.Release()
			continue
		}
		errorType := tun.ICMPErrorNoRoute
		target := s.route(source, destination, protocol)
		if target != nil && forwarded && !decrementHopLimit(packetBuffer.Bytes()) {
			target = nil
			errorType = tun.ICMPErrorHopLimitExceeded
		}
		if target == nil {
			reply, built := buildICMPError(packetBuffer.Bytes(), errorType, s.inet4Address, s.inet6Address, 0, s.handler.FrontHeadroom())
			if built {
				replies = append(replies, reply)
			}
			packetBuffer.Release()
			continue
		}
		if len(currentBatch) > 0 && target != currentTarget {
			currentTarget.queue.WriteBuffers(currentBatch)
			currentBatch = currentBatch[:0]
		}
		currentTarget = target
		currentBatch = append(currentBatch, packetBuffer)
	}
	if len(currentBatch) > 0 {
		currentTarget.queue.WriteBuffers(currentBatch)
	}
	if len(replies) > 0 {
		return s.handler.WriteInboundBuffers(replies)
	}
	return nil
}

func (s *Server) receivedPacketHeadroom() int {
	return max(PacketHeadroom, s.handler.FrontHeadroom())
}

func (s *Server) Close() error {
	s.access.Lock()
	s.closed = true
	sessions := make([]*serverSession, 0, len(s.addresses))
	for _, current := range s.addresses {
		if !slices.Contains(sessions, current) {
			sessions = append(sessions, current)
		}
	}
	s.access.Unlock()
	for _, current := range sessions {
		current.cancel(net.ErrClosed)
	}
	return nil
}

func (s *serverSession) acceptsLocked(source netip.Addr, protocol uint8) bool {
	return isControlProtocol(protocol) || RoutesContain(s.advertisedRoutes, source, protocol)
}

func (s *serverSession) allowsSourceLocked(source netip.Addr) bool {
	if owner, loaded := s.server.addresses[source]; loaded {
		return owner == s
	}
	if source == s.server.inet4Address || source == s.server.inet6Address || s.server.isReservedAddress(source) {
		return false
	}
	return rangesContain(s.peerRoutes, source)
}

func (s *serverSession) assignedAddressesSnapshotLocked() []AssignedAddress {
	assigned := make([]AssignedAddress, 0, len(s.addresses))
	for _, address := range s.addresses {
		assigned = append(assigned, AssignedAddress{Prefix: netip.PrefixFrom(address, address.BitLen())})
	}
	return assigned
}

type addressChangeLog struct {
	oldAddr netip.Addr
	newAddr netip.Addr
}

type addressRejectionLog struct {
	requestID uint64
	prefix    netip.Prefix
	reason    string
}

func (s *serverSession) applyAddressRequests(requests []AssignedAddress) ([]AssignedAddress, []AddressRange, bool, []addressChangeLog, []addressRejectionLog) {
	s.server.access.Lock()
	s.server.lockPools()
	defer func() {
		s.server.unlockPools()
		s.server.access.Unlock()
	}()

	var reservation userReservation
	if s.user != "" {
		reservation = s.server.userReservations[s.user]
	}

	poolAddrs := make([]netip.Addr, len(s.server.pools))
	for _, addr := range s.addresses {
		for i, pool := range s.server.pools {
			if pool.prefix.Addr().Is4() == addr.Is4() {
				poolAddrs[i] = addr
				break
			}
		}
	}

	matchedRequestID := make([]uint64, len(s.server.pools))
	var (
		rejections     []AssignedAddress
		changes        []addressChangeLog
		rejectionLogs  []addressRejectionLog
		familyAdded    bool
		addressesDirty bool
	)

	reject := func(req AssignedAddress, reason string) {
		rejections = append(rejections, rejectedAddress(req.RequestID, req.Prefix.Addr().Is6()))
		rejectionLogs = append(rejectionLogs, addressRejectionLog{
			requestID: req.RequestID,
			prefix:    req.Prefix,
			reason:    reason,
		})
	}

	for _, request := range requests {
		if !request.Prefix.IsValid() || !request.Prefix.IsSingleIP() {
			reject(request, "non-host prefix is not supported")
			continue
		}
		requestedAddr := request.Prefix.Addr()
		if requestedAddr.Is4In6() {
			reject(request, "IPv4-mapped IPv6 address is not supported")
			continue
		}
		poolIdx := -1
		for i, pool := range s.server.pools {
			if pool.prefix.Addr().Is4() == requestedAddr.Is4() {
				poolIdx = i
				break
			}
		}
		if poolIdx == -1 {
			reject(request, "no configured pool for address family")
			continue
		}
		if matchedRequestID[poolIdx] != 0 {
			reject(request, "address family already answered in request")
			continue
		}
		if requestedAddr.IsUnspecified() {
			if poolAddrs[poolIdx].IsValid() {
				matchedRequestID[poolIdx] = request.RequestID
				continue
			}
			reject(request, "no address assigned for address family")
			continue
		}
		if poolAddrs[poolIdx] == requestedAddr {
			matchedRequestID[poolIdx] = request.RequestID
			continue
		}
		if reservedAddr, hasReserved := reservation.forFamily(requestedAddr.Is4()); hasReserved {
			reject(request, "user has server-reserved address "+reservedAddr.String())
			continue
		}
		ok, reason := s.server.pools[poolIdx].allocateSpecificLocked(requestedAddr, s)
		if !ok {
			reject(request, reason)
			continue
		}
		oldAddr := poolAddrs[poolIdx]
		if oldAddr.IsValid() {
			s.server.pools[poolIdx].releaseLocked(oldAddr, s)
			if s.server.addresses[oldAddr] == s {
				delete(s.server.addresses, oldAddr)
			}
		} else {
			familyAdded = true
		}
		s.server.addresses[requestedAddr] = s
		poolAddrs[poolIdx] = requestedAddr
		matchedRequestID[poolIdx] = request.RequestID
		addressesDirty = true
		changes = append(changes, addressChangeLog{oldAddr: oldAddr, newAddr: requestedAddr})
	}

	assigned := make([]AssignedAddress, 0, len(s.server.pools)+len(rejections))
	var updatedAddresses []netip.Addr
	if addressesDirty {
		updatedAddresses = make([]netip.Addr, 0, len(s.server.pools))
	}
	for i, addr := range poolAddrs {
		if !addr.IsValid() {
			continue
		}
		assigned = append(assigned, AssignedAddress{
			RequestID: matchedRequestID[i],
			Prefix:    netip.PrefixFrom(addr, addr.BitLen()),
		})
		if addressesDirty {
			updatedAddresses = append(updatedAddresses, addr)
		}
	}
	assigned = append(assigned, rejections...)

	if addressesDirty {
		s.addresses = updatedAddresses
	}
	var (
		updatedRoutes []AddressRange
		routesUpdated bool
	)
	if familyAdded {
		if built, err := buildAdvertisedRoutes(s.baseRoutes, s.addresses, s.scopeProtocol); err == nil && !slices.Equal(s.advertisedRoutes, built) {
			s.advertisedRoutes = built
			updatedRoutes = built
			routesUpdated = true
		}
	}
	return assigned, updatedRoutes, routesUpdated, changes, rejectionLogs
}

func (s *serverSession) peerIdentity() string {
	if s.user != "" {
		return "[" + s.user + "] "
	}
	return "[anonymous] "
}

func (s *serverSession) handleAddressAssign(addresses []AssignedAddress) error {
	return nil
}

func (s *serverSession) handleAddressRequest(addresses []AssignedAddress) error {
	assigned, updatedRoutes, routesUpdated, changes, rejections := s.applyAddressRequests(addresses)
	for _, change := range changes {
		if change.oldAddr.IsValid() {
			s.server.logger.InfoContext(s.ctx, s.peerIdentity(), "tunnel from ", s.source, " switched address ", change.oldAddr, " -> ", change.newAddr)
		} else {
			s.server.logger.InfoContext(s.ctx, s.peerIdentity(), "tunnel from ", s.source, " assigned requested address ", change.newAddr)
		}
	}
	for _, rejection := range rejections {
		if rejection.prefix.IsValid() && rejection.prefix.Addr().IsUnspecified() && rejection.reason == "no configured pool for address family" {
			s.server.logger.DebugContext(s.ctx, s.peerIdentity(), "tunnel from ", s.source, " rejected address request id=", rejection.requestID, " prefix=", rejection.prefix, ": ", rejection.reason)
		} else {
			s.server.logger.WarnContext(s.ctx, s.peerIdentity(), "tunnel from ", s.source, " rejected address request id=", rejection.requestID, " prefix=", rejection.prefix, ": ", rejection.reason)
		}
	}
	err := s.writeCapsule(newAddressCapsule(capsuleTypeAddressAssign, assigned))
	if err == nil && routesUpdated {
		err = s.writeCapsule(newRouteCapsule(updatedRoutes))
	}
	return err
}

func (s *serverSession) handleRouteAdvertisement(routes []AddressRange) error {
	s.server.access.Lock()
	s.peerRoutes = routes
	s.server.advertisements = slices.DeleteFunc(s.server.advertisements, func(it *serverSession) bool {
		return it == s
	})
	if len(routes) > 0 {
		s.server.advertisements = append(s.server.advertisements, s)
	}
	s.server.access.Unlock()
	s.server.logger.InfoContext(s.ctx, "peer advertised ", len(routes), " routes")
	return nil
}

func (s *serverSession) handlePacket(buffer *buf.Buffer) {
	source, destination, protocol, valid := packetAddresses(buffer.Bytes())
	if !valid {
		buffer.Release()
		return
	}
	errorType := tun.ICMPErrorNoRoute
	var (
		targetQueue *tun.OutboundQueue
		writeDevice bool
		dropPacket  bool
	)
	s.server.access.RLock()
	switch {
	case !s.allowsSourceLocked(source):
		errorType = tun.ICMPErrorSourcePolicy
	case destination.IsLinkLocalUnicast() || destination.IsLinkLocalMulticast() || destination.IsInterfaceLocalMulticast():
		dropPacket = true
	case !RoutesContain(s.advertisedRoutes, destination, protocol):
	default:
		target := s.server.lookupLocked(destination, protocol)
		if target == nil && destination != s.server.inet4Address && destination != s.server.inet6Address && slices.ContainsFunc(s.server.pools, func(pool *addressPool) bool {
			return pool.prefix.Contains(destination)
		}) {
			errorType = tun.ICMPErrorAddressUnreachable
			break
		}
		if target == nil {
			writeDevice = true
			break
		}
		if !target.acceptsLocked(source, protocol) {
			break
		}
		targetQueue = target.queue
	}
	s.server.access.RUnlock()
	if dropPacket {
		buffer.Release()
		return
	}
	if writeDevice {
		err := s.server.handler.WaitWriteInboundBuffers([]*buf.Buffer{buffer})
		if err != nil {
			s.server.logger.DebugContext(s.ctx, E.Cause(err, "write packet to device"))
		}
		return
	}
	if targetQueue != nil {
		if !decrementHopLimit(buffer.Bytes()) {
			errorType = tun.ICMPErrorHopLimitExceeded
		} else {
			targetQueue.WriteBuffers([]*buf.Buffer{buffer})
			return
		}
	}
	reply, built := buildICMPError(buffer.Bytes(), errorType, s.server.inet4Address, s.server.inet6Address, 0, transportHTTP.CapsuleHeadroom)
	buffer.Release()
	if built {
		s.replyQueue.WriteBuffers([]*buf.Buffer{reply})
	}
}

func (s *serverSession) handlePacketTooBig(buffer *buf.Buffer, mtu int) {
	reply, built := buildICMPError(buffer.Bytes(), tun.ICMPErrorPacketTooBig, s.server.inet4Address, s.server.inet6Address, mtu, s.server.receivedPacketHeadroom())
	buffer.Release()
	if !built {
		return
	}
	_, destination, protocol, _ := packetAddresses(reply.Bytes())
	target := s.server.lookup(destination, protocol)
	if target != nil {
		target.queue.WriteBuffers([]*buf.Buffer{reply})
		return
	}
	err := s.server.handler.WriteInboundBuffers([]*buf.Buffer{reply})
	if err != nil {
		s.server.logger.DebugContext(s.ctx, E.Cause(err, "write packet to device"))
	}
}
