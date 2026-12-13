package route

import (
	"container/list"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/udpio"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

const maxSniffPacketBuffers = 16

var defaultPacketSniffers = []sniff.PacketSniffer{
	sniff.DomainNameQuery,
	sniff.QUICClientHello,
	sniff.STUNMessage,
	sniff.WireGuard,
	sniff.TailscaleDisco,
	sniff.UTP,
	sniff.UDPTracker,
	sniff.DTLSRecord,
	sniff.NTP,
	// Fall back to the short-header heuristic after more specific sniffers.
	sniff.QUICShortHeader,
}

// Deprecated: use RouteConnectionEx instead.
func (r *Router) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	done := make(chan any)
	r.RouteConnectionEx(ctx, conn, metadata, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-r.ctx.Done():
	}
	return nil
}

func (r *Router) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	err := r.routeConnection(ctx, conn, metadata, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if E.IsClosedOrCanceled(err) || R.IsRejected(err) {
			r.logger.DebugContext(ctx, "connection closed: ", err)
		} else {
			r.logger.ErrorContext(ctx, err)
		}
	}
}

func (r *Router) routeConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {
	//nolint:staticcheck
	if metadata.InboundDetour != "" {
		if metadata.LastInbound == metadata.InboundDetour {
			return E.New("routing loop on detour: ", metadata.InboundDetour)
		}
		detour, loaded := r.inbound.Get(metadata.InboundDetour)
		if !loaded {
			return E.New("inbound detour not found: ", metadata.InboundDetour)
		}
		injectable, isInjectable := detour.(adapter.TCPInjectableInbound)
		if !isInjectable {
			return E.New("inbound detour is not TCP injectable: ", metadata.InboundDetour)
		}
		metadata.LastInbound = metadata.Inbound
		metadata.Inbound = metadata.InboundDetour
		metadata.InboundDetour = ""
		injectable.NewConnection(ctx, conn, metadata, onClose)
		return nil
	}
	metadata.Network = N.NetworkTCP
	packetDestination := metadata.Destination
	handoffKey := newPreMatchLocalHandoffKey(metadata.Inbound, metadata.User, metadata.Network, metadata.Source, packetDestination, 0)
	peekedResolveRecords, peekedHandoffID := r.peekValidResolveRecords(handoffKey)
	switch metadata.Destination.Fqdn {
	case mux.Destination.Fqdn:
		return E.New("global multiplex is deprecated since sing-box v1.7.0, enable multiplex in Inbound fields instead.")
	case vmess.MuxDestination.Fqdn:
		return E.New("global multiplex (v2ray legacy) not supported since sing-box v1.7.0.")
	case uot.MagicAddress:
		return E.New("global UoT not supported since sing-box v1.7.0.")
	case uot.LegacyMagicAddress:
		return E.New("global UoT (legacy) not supported since sing-box v1.7.0.")
	}
	if metadata.InboundType == C.TypeTun && metadata.Protocol == C.ProtocolDNS {
		N.CloseOnHandshakeFailure(conn, onClose, r.hijackDNSStream(ctx, conn, metadata))
		return nil
	}
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewConn(conn)
	}
	selectedRule, _, buffers, _, _, reusedResolve, err := r.matchRuleWithResolveRecords(ctx, &metadata, conn, nil, peekedResolveRecords)
	if err != nil {
		buf.ReleaseMulti(buffers)
		return err
	}
	var selectedOutbound adapter.Outbound
	if selectedRule != nil {
		switch action := selectedRule.Action().(type) {
		case *R.RuleActionRoute:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				buf.ReleaseMulti(buffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionBypass:
			if action.Outbound == "" {
				break
			}
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				buf.ReleaseMulti(buffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionReject:
			buf.ReleaseMulti(buffers)
			if action.Method == C.RuleActionRejectMethodReply {
				return E.New("reject method `reply` is not supported for TCP connections")
			}
			return action.Error(ctx)
		case *R.RuleActionHijackDNS:
			for _, buffer := range slices.Backward(buffers) {
				conn = bufio.NewCachedConn(conn, buffer)
			}
			N.CloseOnHandshakeFailure(conn, onClose, r.hijackDNSStream(ctx, conn, metadata))
			return nil
		}
	}
	if selectedRule == nil {
		selectedOutbound = r.outbound.Default()
	}
	expectedHandoffID := uint64(0)
	if reusedResolve {
		expectedHandoffID = peekedHandoffID
	}
	chain, handoffEntry, matchedHandoff, staleLocalHandoff := r.consumePreMatchLocalHandoff(&metadata, handoffKey, expectedHandoffID, selectedOutbound)
	if matchedHandoff {
		if localEp, isLocalEp := adapter.ResolveLocalAddressEndpoint(chain[len(chain)-1]); isLocalEp {
			ctx = endpoint.WithExpectedLocalTarget(ctx, localEp, handoffEntry.address, handoffEntry.addressGeneration)
		}
	} else {
		if reusedResolve || staleLocalHandoff {
			buf.ReleaseMulti(buffers)
			return adapter.WrapLocalServiceError(E.New("local endpoint address is no longer active"))
		}
		chain, err = resolveOutbound(selectedOutbound, &metadata)
		if err != nil {
			buf.ReleaseMulti(buffers)
			return err
		}
	}
	for _, buffer := range slices.Backward(buffers) {
		conn = bufio.NewCachedConn(conn, buffer)
	}
	if selectedRule != nil {
		metadata.RouteRule = selectedRule.String()
	}
	metadata.RouteOutbound = selectedOutbound.Tag()
	metadata.OutboundChain = chain
	for _, tracker := range r.trackers {
		conn = tracker.RoutedConnection(ctx, conn, metadata, selectedRule, selectedOutbound)
	}
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	if !interrupt.IsResourceDownloadFromContext(ctx) {
		onClose = registerInterrupt(chain, conn, onClose)
	}
	outbound := chain[len(chain)-1]
	if outboundHandler, isHandler := outbound.(adapter.ConnectionHandler); isHandler {
		outboundHandler.NewConnection(ctx, conn, metadata, onClose)
	} else {
		r.connection.NewConnection(ctx, outbound, conn, metadata, onClose)
	}
	return nil
}

// Pass applies to a direct route target or the selected member of one selector,
// matching the pass outbound's routing semantics without consuming dynamic selection.
func isPassOutbound(manager adapter.OutboundManager, tag string) bool {
	if tag == "" {
		return false
	}
	outbound, loaded := manager.Outbound(tag)
	if !loaded || outbound == nil {
		return false
	}
	if outbound.Type() == C.TypeSelector {
		group, ok := outbound.(adapter.OutboundGroup)
		if !ok {
			return false
		}
		outbound = group.Selected(N.NetworkTCP)
	}
	return outbound != nil && outbound.Type() == C.TypePass
}

func resolveOutbound(outbound adapter.Outbound, metadata *adapter.InboundContext) ([]adapter.Outbound, error) {
	network := metadata.Network
	chain := []adapter.Outbound{outbound}
	for {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			break
		}
		if connectionGroup, ok := group.(adapter.ConnectionOutboundGroup); ok {
			selectionMetadata := selectionMetadataForGroup(metadata)
			outbound = connectionGroup.SelectConnection(&selectionMetadata)
		} else {
			outbound = group.Selected(network)
		}
		if outbound == nil {
			return nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", group.Tag())
		}
		chain = append(chain, outbound)
	}
	if !common.Contains(outbound.Network(), network) {
		return nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", outbound.Tag())
	}
	finalizeResolvedAddresses(metadata, outbound)
	return chain, nil
}

func selectionMetadataForGroup(metadata *adapter.InboundContext) adapter.InboundContext {
	selectionMetadata := *metadata
	if selectionMetadata.DestinationAddressesRouteOnly {
		if !restoreDialDestinationAddresses(&selectionMetadata) {
			selectionMetadata.ClearResolvedAddresses()
		}
	}
	return selectionMetadata
}

func outboundRequiresIP(outbound adapter.Outbound, metadata *adapter.InboundContext) bool {
	if ipOnly, isIPOnly := outbound.(adapter.IPOnlyOutbound); isIPOnly {
		return ipOnly.IPOnly(metadata)
	}
	return false
}

func resolvedIPVersion(addresses []netip.Addr) uint8 {
	var version uint8
	for _, addr := range addresses {
		addr = addr.Unmap()
		if !addr.IsValid() {
			return 0
		}
		var current uint8
		if addr.Is4() {
			current = 4
		} else if addr.Is6() {
			current = 6
		} else {
			return 0
		}
		if version == 0 {
			version = current
		} else if version != current {
			return 0
		}
	}
	return version
}

func normalizeResolvedAddresses(addresses []netip.Addr) []netip.Addr {
	for i, addr := range addresses {
		if addr.Is4In6() {
			normalized := make([]netip.Addr, len(addresses))
			copy(normalized, addresses[:i])
			for ; i < len(addresses); i++ {
				normalized[i] = addresses[i].Unmap()
			}
			return normalized
		}
	}
	return addresses
}

func applyResolvedAddresses(metadata *adapter.InboundContext, addresses []netip.Addr, routeOnly bool) {
	addresses = normalizeResolvedAddresses(addresses)
	if routeOnly {
		if !metadata.DestinationAddressesRouteOnly {
			metadata.DialDestinationAddresses = metadata.DestinationAddresses
		}
	} else {
		metadata.DialDestinationAddresses = nil
	}
	metadata.DestinationAddresses = addresses
	metadata.DestinationAddressesRouteOnly = routeOnly
	metadata.IPVersion = resolvedIPVersion(addresses)
}

func restoreDialDestinationAddresses(metadata *adapter.InboundContext) bool {
	if !metadata.DestinationAddressesRouteOnly || len(metadata.DialDestinationAddresses) == 0 {
		return false
	}
	metadata.DestinationAddresses = metadata.DialDestinationAddresses
	metadata.DialDestinationAddresses = nil
	metadata.DestinationAddressesRouteOnly = false
	metadata.IPVersion = resolvedIPVersion(metadata.DestinationAddresses)
	return true
}

func finalizeResolvedAddresses(metadata *adapter.InboundContext, outbound adapter.Outbound) {
	if !metadata.DestinationAddressesRouteOnly {
		metadata.DialDestinationAddresses = nil
		return
	}
	if restoreDialDestinationAddresses(metadata) {
		return
	}
	metadata.DialDestinationAddresses = nil
	metadata.DestinationAddressesRouteOnly = false
	if !outboundRequiresIP(outbound, metadata) {
		metadata.DestinationAddresses = nil
		if metadata.Destination.IsIP() {
			metadata.IPVersion = resolvedIPVersion([]netip.Addr{metadata.Destination.Addr})
		} else {
			metadata.IPVersion = 0
		}
	}
}

func registerInterrupt(chain []adapter.Outbound, closer io.Closer, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	var removers []func()
	for _, outbound := range chain {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			continue
		}
		removers = append(removers, group.AttachConnection(closer))
	}
	if len(removers) == 0 {
		return onClose
	}
	return N.AppendClose(onClose, func(it error) {
		for _, remove := range removers {
			remove()
		}
	})
}

func (r *Router) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	done := make(chan any)
	r.RoutePacketConnectionEx(ctx, conn, metadata, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-r.ctx.Done():
	}
	return nil
}

func (r *Router) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	conn, err := r.routePacketConnection(ctx, conn, metadata, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if E.IsClosedOrCanceled(err) || R.IsRejected(err) {
			r.logger.DebugContext(ctx, "connection closed: ", err)
		} else {
			r.logger.ErrorContext(ctx, err)
		}
	}
}

func (r *Router) routePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) (N.PacketConn, error) {
	//nolint:staticcheck
	if metadata.InboundDetour != "" {
		if metadata.LastInbound == metadata.InboundDetour {
			return conn, E.New("routing loop on detour: ", metadata.InboundDetour)
		}
		detour, loaded := r.inbound.Get(metadata.InboundDetour)
		if !loaded {
			return conn, E.New("inbound detour not found: ", metadata.InboundDetour)
		}
		injectable, isInjectable := detour.(adapter.UDPInjectableInbound)
		if !isInjectable {
			return conn, E.New("inbound detour is not UDP injectable: ", metadata.InboundDetour)
		}
		metadata.LastInbound = metadata.Inbound
		metadata.Inbound = metadata.InboundDetour
		metadata.InboundDetour = ""
		injectable.NewPacketConnection(ctx, conn, metadata, onClose)
		return conn, nil
	}
	// TODO: move to UoT
	metadata.Network = N.NetworkUDP
	packetDestination := metadata.Destination
	handoffKey := newPreMatchLocalHandoffKey(metadata.Inbound, metadata.User, metadata.Network, metadata.Source, packetDestination, 0)
	peekedResolveRecords, peekedHandoffID := r.peekValidResolveRecords(handoffKey)

	if metadata.InboundType == C.TypeTun && metadata.Protocol == C.ProtocolDNS {
		r.hijackDNSPacket(ctx, conn, nil, metadata, onClose)
		return conn, nil
	}
	origConn := conn
	selectedRule, _, _, packetBuffers, conn, reusedResolve, err := r.matchRuleWithResolveRecords(ctx, &metadata, nil, conn, peekedResolveRecords)
	if err != nil {
		N.ReleaseMultiPacketBuffer(packetBuffers)
		return conn, err
	}
	if replaceable, isReplaceable := conn.(N.ReaderWithUpstream); isReplaceable && replaceable.ReaderReplaceable() {
		conn = origConn
	}
	var selectedOutbound adapter.Outbound
	var selectReturn bool
	if selectedRule != nil {
		switch action := selectedRule.Action().(type) {
		case *R.RuleActionRoute:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				N.ReleaseMultiPacketBuffer(packetBuffers)
				return conn, E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionBypass:
			if action.Outbound == "" {
				break
			}
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				N.ReleaseMultiPacketBuffer(packetBuffers)
				return conn, E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionReject:
			N.ReleaseMultiPacketBuffer(packetBuffers)
			if action.Method == C.RuleActionRejectMethodReply {
				return conn, E.New("reject method `reply` is not supported for UDP connections")
			}
			return conn, action.Error(ctx)
		case *R.RuleActionHijackDNS:
			r.hijackDNSPacket(ctx, conn, packetBuffers, metadata, onClose)
			return conn, nil
		}
	}
	if selectedRule == nil || selectReturn {
		selectedOutbound = r.outbound.Default()
	}
	expectedHandoffID := uint64(0)
	if reusedResolve {
		expectedHandoffID = peekedHandoffID
	}
	chain, handoffEntry, matchedHandoff, staleLocalHandoff := r.consumePreMatchLocalHandoff(&metadata, handoffKey, expectedHandoffID, selectedOutbound)
	if matchedHandoff {
		if localEp, isLocalEp := adapter.ResolveLocalAddressEndpoint(chain[len(chain)-1]); isLocalEp {
			ctx = endpoint.WithExpectedLocalTarget(ctx, localEp, handoffEntry.address, handoffEntry.addressGeneration)
		}
	} else {
		if reusedResolve || staleLocalHandoff {
			N.ReleaseMultiPacketBuffer(packetBuffers)
			return conn, adapter.WrapLocalServiceError(E.New("local endpoint address is no longer active"))
		}
		chain, err = resolveOutbound(selectedOutbound, &metadata)
		if err != nil {
			N.ReleaseMultiPacketBuffer(packetBuffers)
			return conn, err
		}
	}
	for _, buffer := range slices.Backward(packetBuffers) {
		conn = bufio.NewCachedPacketConn(conn, buffer.Buffer, buffer.Destination)
		N.PutPacketBuffer(buffer)
	}
	if selectedRule != nil {
		metadata.RouteRule = selectedRule.String()
	}
	metadata.RouteOutbound = selectedOutbound.Tag()
	metadata.OutboundChain = chain
	for _, tracker := range r.trackers {
		conn = tracker.RoutedPacketConnection(ctx, conn, metadata, selectedRule, selectedOutbound)
	}
	outbound := chain[len(chain)-1]
	if metadata.FakeIP || metadata.DestOverride {
		targetLocked := matchedHandoff
		if !targetLocked {
			if localEp, isLocalEp := adapter.ResolveLocalAddressEndpoint(outbound); isLocalEp {
				if metadata.UDPConnect {
					targetLocked = true
				} else if metadata.Destination.IsIP() && localEp.LocalAddresses().Contains(metadata.Destination.Addr) && adapter.AllowsLocalSelfAccess(localEp, metadata.Network, metadata.Destination.AddrPort()) {
					targetLocked = true
				}
			}
		}
		var isFakeIP func(netip.Addr) bool
		if metadata.FakeIP && r.dnsTransport != nil {
			if fakeIP := r.dnsTransport.FakeIP(); fakeIP != nil && fakeIP.Store() != nil {
				isFakeIP = fakeIP.Store().Contains
			}
		}
		conn = newFakeIPNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination, targetLocked, isFakeIP)
	}
	onClose = r.wrapQUICSniffIdleCache(metadata, onClose)
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	if !interrupt.IsResourceDownloadFromContext(ctx) {
		onClose = registerInterrupt(chain, conn, onClose)
	}
	if outboundHandler, isHandler := outbound.(adapter.PacketConnectionHandler); isHandler {
		outboundHandler.NewPacketConnection(ctx, conn, metadata, onClose)
	} else {
		r.connection.NewPacketConnection(ctx, outbound, conn, metadata, onClose)
	}
	return conn, nil
}

func (r *Router) wrapQUICSniffIdleCache(metadata adapter.InboundContext, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	if metadata.Protocol != C.ProtocolQUIC || metadata.SniffHost == "" {
		return onClose
	}
	inbound := metadata.Inbound
	user := metadata.User
	source := metadata.Source
	destination := metadata.SniffDestination
	if !destination.IsValid() {
		destination = metadata.Destination
		if metadata.DestOverride && metadata.OriginDestination.IsValid() {
			destination = metadata.OriginDestination
		}
	}
	sniffHost := metadata.SniffHost
	return func(err error) {
		r.refreshQUICSniff(inbound, user, source, destination, sniffHost)
		if onClose != nil {
			onClose(err)
		}
	}
}

func (r *Router) PreMatch(metadata adapter.InboundContext, firstPacket []byte) adapter.PreMatchResult {
	return r.preMatch(metadata, firstPacket, true)
}

func (r *Router) preMatch(originalMetadata adapter.InboundContext, firstPacket []byte, allowResolveCache bool) adapter.PreMatchResult {
	ctx := log.ContextWithNewID(r.ctx)
	metadata := originalMetadata
	metadata.PreMatch = true
	continueResult := adapter.PreMatchResult{Action: adapter.PreMatchContinue}
	packetDestination := metadata.Destination
	icmpID := uint16(0)
	if metadata.Network == N.NetworkICMP {
		icmpID = metadata.ICMPEchoID
	}
	handoffKey := newPreMatchLocalHandoffKey(metadata.Inbound, metadata.User, metadata.Network, metadata.Source, packetDestination, icmpID)
	var (
		existingResolveRecords []preMatchLocalResolveRecord
		existingHandoffID      uint64
		reusedResolve          bool
	)
	if allowResolveCache {
		existingResolveRecords, existingHandoffID = r.peekValidResolveRecords(handoffKey)
	}
	var resolveRecords []preMatchLocalResolveRecord
	routeOverrodeDomain := false
	err := r.prepareMatchMetadata(ctx, &metadata)
	if err != nil {
		return continueResult
	}
	for currentRuleIndex, currentRule := range r.rules {
		if currentRule.Disabled() {
			continue
		}
		metadata.ResetRuleCache()
		if !currentRule.Match(&metadata) {
			continue
		}
		ruleDescription := currentRule.String()
		if ruleDescription != "" {
			r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] ", currentRule, " => ", currentRule.Action())
		} else {
			r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] => ", currentRule.Action())
		}
		switch action := currentRule.Action().(type) {
		case *R.RuleActionSniff:
			if metadata.Network == N.NetworkICMP {
				continue
			}
			if metadata.Network != N.NetworkUDP || len(firstPacket) == 0 {
				return continueResult
			}
			if sniff.Skip(&metadata) || metadata.Protocol != "" {
				continue
			}
			if len(action.PacketSniffers) == 0 && len(action.StreamSniffers) > 0 {
				continue
			}
			if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil {
				continue
			}
			packetSniffers := action.PacketSniffers
			if len(packetSniffers) == 0 {
				packetSniffers = defaultPacketSniffers
			}
			sniffErr := sniff.PeekPacket(ctx, &metadata, firstPacket, packetSniffers...)
			metadata.SnifferNames = action.SnifferNames
			metadata.SniffError = sniffErr
			if sniffErr != nil {
				if errors.Is(sniffErr, sniff.ErrNeedMoreData) {
					return continueResult
				}
				continue
			}
			r.processQUICSniff(ctx, &metadata)
			if metadata.SniffHost != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost, ", client: ", metadata.Client)
			} else if metadata.SniffHost != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost)
			} else if metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", client: ", metadata.Client)
			} else {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol)
			}
		case *R.RuleActionSniffOverrideDestination:
			if metadata.SniffHost != "" {
				r.actionSniffOverrideDestination(ctx, &metadata, nil, nil, true)
			}
		case *R.RuleActionRouteOptions:
			if action.OverrideAddress.IsValid() {
				routeOverrodeDomain = action.OverrideAddress.IsDomain()
			}
			applyRouteOptionsOverride(&metadata, action)
		case *R.RuleActionRoute:
			if isPassOutbound(r.outbound, action.Outbound) {
				continue
			}
			if action.OverrideAddress.IsValid() {
				routeOverrodeDomain = action.OverrideAddress.IsDomain()
			}
			applyRouteOptionsOverride(&metadata, &action.RuleActionRouteOptions)
			result, retry := r.preMatchFlowWithRecords(ctx, &metadata, packetDestination, icmpID, currentRule, action.Outbound, resolveRecords, existingHandoffID, reusedResolve, allowResolveCache, routeOverrodeDomain)
			if retry {
				return r.preMatch(originalMetadata, firstPacket, false)
			}
			return result
		case *R.RuleActionBypass:
			if action.OverrideAddress.IsValid() {
				routeOverrodeDomain = action.OverrideAddress.IsDomain()
			}
			applyRouteOptionsOverride(&metadata, &action.RuleActionRouteOptions)
			if action.Outbound == "" {
				if metadata.Destination.IsDomain() || metadata.Destination != packetDestination {
					return continueResult
				}
				return adapter.PreMatchResult{Action: adapter.PreMatchBypass}
			}
			if metadata.Destination.IsDomain() || metadata.Destination != packetDestination {
				result, retry := r.preMatchFlowWithRecords(ctx, &metadata, packetDestination, icmpID, currentRule, action.Outbound, resolveRecords, existingHandoffID, reusedResolve, allowResolveCache, routeOverrodeDomain)
				if retry {
					return r.preMatch(originalMetadata, firstPacket, false)
				}
				return result
			}
			result, retry := r.preMatchFlowWithRecords(ctx, &metadata, packetDestination, icmpID, currentRule, action.Outbound, resolveRecords, existingHandoffID, reusedResolve, allowResolveCache, routeOverrodeDomain)
			if retry {
				return r.preMatch(originalMetadata, firstPacket, false)
			}
			if result.Action == adapter.PreMatchLocal || result.Action == adapter.PreMatchDrop || result.Action == adapter.PreMatchReject {
				return result
			}
			if result.Action != adapter.PreMatchFlow {
				return adapter.PreMatchResult{Action: adapter.PreMatchBypass}
			}
			result.Action = adapter.PreMatchBypass
			return result
		case *R.RuleActionReject:
			rejectErr := action.Error(r.ctx)
			if rejectErr == nil && metadata.Network == N.NetworkICMP {
				return continueResult
			}
			if errors.Is(rejectErr, R.ErrDrop) {
				return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
			}
			return adapter.PreMatchResult{Action: adapter.PreMatchReject}
		case *R.RuleActionHijackDNS:
			if metadata.Network != N.NetworkUDP {
				return continueResult
			}
			return adapter.PreMatchResult{Action: adapter.PreMatchHijackDNS}
		case *R.RuleActionResolve:
			if reused, record := applyCachedResolve(&metadata, currentRuleIndex, action, existingResolveRecords); reused {
				reusedResolve = true
				resolveRecords = append(resolveRecords, record)
				continue
			}
			domainBeforeResolve := metadata.Destination.Fqdn
			resolveErr := r.actionResolve(adapter.WithContext(ctx, &metadata), &metadata, action)
			if resolveErr != nil {
				r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] ", currentRule, " => ", action, ": ", resolveErr)
				return adapter.PreMatchResult{Action: adapter.PreMatchReject}
			}
			if metadata.Destination.IsDomain() && domainBeforeResolve != "" {
				resolveRecords = append(resolveRecords, preMatchLocalResolveRecord{
					ruleIndex: currentRuleIndex,
					domain:    domainBeforeResolve,
					routeOnly: action.RouteOnly,
					addresses: slices.Clone(metadata.DestinationAddresses),
				})
			}
		default:
			return continueResult
		}
	}
	result, retry := r.preMatchFlowWithRecords(ctx, &metadata, packetDestination, icmpID, nil, "", resolveRecords, existingHandoffID, reusedResolve, allowResolveCache, routeOverrodeDomain)
	if retry {
		return r.preMatch(originalMetadata, firstPacket, false)
	}
	return result
}

const (
	preMatchLocalHandoffTTL        = 5 * time.Second
	preMatchLocalHandoffMaxEntries = 4096
)

type preMatchLocalHandoffKey struct {
	inbound     string
	user        string
	network     string
	source      M.Socksaddr
	destination M.Socksaddr
	icmpID      uint16
}

type preMatchLocalResolveRecord struct {
	ruleIndex int
	domain    string
	routeOnly bool
	addresses []netip.Addr
}

type preMatchLocalHandoffEntry struct {
	id                  uint64
	selectedOutboundTag string
	resolvedChain       []adapter.Outbound
	network             string
	domain              string
	address             netip.Addr
	port                uint16
	addressGeneration   uint64
	resolveRecords      []preMatchLocalResolveRecord
	expiresAt           time.Time
}

type preMatchLocalHandoffListItem struct {
	key   preMatchLocalHandoffKey
	entry preMatchLocalHandoffEntry
}

type preMatchLocalHandoffCache struct {
	access  sync.Mutex
	nextID  atomic.Uint64
	entries map[preMatchLocalHandoffKey]*list.Element
	order   *list.List
}

func normalizeHandoffAddr(addr M.Socksaddr) M.Socksaddr {
	if addr.IsIP() {
		return M.SocksaddrFrom(addr.Addr.Unmap(), addr.Port)
	}
	return addr
}

func newPreMatchLocalHandoffKey(inbound string, user string, network string, source M.Socksaddr, destination M.Socksaddr, icmpID uint16) preMatchLocalHandoffKey {
	return preMatchLocalHandoffKey{
		inbound:     inbound,
		user:        user,
		network:     network,
		source:      normalizeHandoffAddr(source),
		destination: normalizeHandoffAddr(destination),
		icmpID:      icmpID,
	}
}

func (c *preMatchLocalHandoffCache) evictExpiredLocked(now time.Time) {
	if c.order == nil {
		return
	}
	for elem := c.order.Front(); elem != nil; {
		next := elem.Next()
		item := elem.Value.(*preMatchLocalHandoffListItem)
		if !now.After(item.entry.expiresAt) {
			break
		}
		c.order.Remove(elem)
		delete(c.entries, item.key)
		elem = next
	}
}

func (c *preMatchLocalHandoffCache) record(key preMatchLocalHandoffKey, entry preMatchLocalHandoffEntry) uint64 {
	c.access.Lock()
	now := time.Now()
	entry.id = c.nextID.Add(1)
	entry.expiresAt = now.Add(preMatchLocalHandoffTTL)
	if c.entries == nil {
		c.entries = make(map[preMatchLocalHandoffKey]*list.Element)
		c.order = list.New()
	}
	if existing, ok := c.entries[key]; ok {
		item := existing.Value.(*preMatchLocalHandoffListItem)
		item.entry = entry
		c.order.MoveToBack(existing)
		c.access.Unlock()
		return entry.id
	}
	if len(c.entries) >= preMatchLocalHandoffMaxEntries {
		c.evictExpiredLocked(now)
		for len(c.entries) >= preMatchLocalHandoffMaxEntries {
			front := c.order.Front()
			if front == nil {
				break
			}
			item := front.Value.(*preMatchLocalHandoffListItem)
			c.order.Remove(front)
			delete(c.entries, item.key)
		}
	}
	elem := c.order.PushBack(&preMatchLocalHandoffListItem{
		key:   key,
		entry: entry,
	})
	c.entries[key] = elem
	c.access.Unlock()
	return entry.id
}

func (c *preMatchLocalHandoffCache) refreshIfMatch(key preMatchLocalHandoffKey, id uint64) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.entries == nil {
		return false
	}
	elem, ok := c.entries[key]
	if !ok {
		return false
	}
	item := elem.Value.(*preMatchLocalHandoffListItem)
	if item.entry.id != id {
		return false
	}
	now := time.Now()
	if now.After(item.entry.expiresAt) {
		c.order.Remove(elem)
		delete(c.entries, key)
		return false
	}
	item.entry.expiresAt = now.Add(preMatchLocalHandoffTTL)
	c.order.MoveToBack(elem)
	return true
}

func (c *preMatchLocalHandoffCache) isAliveIfMatch(key preMatchLocalHandoffKey, id uint64) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.entries == nil {
		return false
	}
	elem, ok := c.entries[key]
	if !ok {
		return false
	}
	item := elem.Value.(*preMatchLocalHandoffListItem)
	if item.entry.id != id {
		return false
	}
	if time.Now().After(item.entry.expiresAt) {
		c.order.Remove(elem)
		delete(c.entries, key)
		return false
	}
	return true
}

func (c *preMatchLocalHandoffCache) peek(key preMatchLocalHandoffKey) (preMatchLocalHandoffEntry, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.entries == nil {
		return preMatchLocalHandoffEntry{}, false
	}
	elem, ok := c.entries[key]
	if !ok {
		return preMatchLocalHandoffEntry{}, false
	}
	item := elem.Value.(*preMatchLocalHandoffListItem)
	if time.Now().After(item.entry.expiresAt) {
		c.order.Remove(elem)
		delete(c.entries, key)
		return preMatchLocalHandoffEntry{}, false
	}
	return item.entry, true
}

func (c *preMatchLocalHandoffCache) deleteIfMatch(key preMatchLocalHandoffKey, id uint64) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.entries == nil {
		return
	}
	elem, ok := c.entries[key]
	if !ok {
		return
	}
	item := elem.Value.(*preMatchLocalHandoffListItem)
	if item.entry.id != id {
		return
	}
	c.order.Remove(elem)
	delete(c.entries, key)
}

func (c *preMatchLocalHandoffCache) takeIfMatch(key preMatchLocalHandoffKey, expectedID uint64) (preMatchLocalHandoffEntry, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.entries == nil {
		return preMatchLocalHandoffEntry{}, false
	}
	elem, ok := c.entries[key]
	if !ok {
		return preMatchLocalHandoffEntry{}, false
	}
	item := elem.Value.(*preMatchLocalHandoffListItem)
	if expectedID != 0 && item.entry.id != expectedID {
		return preMatchLocalHandoffEntry{}, false
	}
	c.order.Remove(elem)
	delete(c.entries, key)
	if time.Now().After(item.entry.expiresAt) {
		return preMatchLocalHandoffEntry{}, false
	}
	return item.entry, true
}

func applyCachedResolve(metadata *adapter.InboundContext, ruleIndex int, action *R.RuleActionResolve, records []preMatchLocalResolveRecord) (bool, preMatchLocalResolveRecord) {
	if !metadata.Destination.IsDomain() || len(records) == 0 {
		return false, preMatchLocalResolveRecord{}
	}
	for _, record := range records {
		if record.ruleIndex != ruleIndex || record.routeOnly != action.RouteOnly || record.domain != metadata.Destination.Fqdn {
			continue
		}
		applyResolvedAddresses(metadata, slices.Clone(record.addresses), action.RouteOnly)
		return true, record
	}
	return false, preMatchLocalResolveRecord{}
}

func handoffLeafStillOwns(entry preMatchLocalHandoffEntry) (adapter.Outbound, bool) {
	if len(entry.resolvedChain) == 0 || !entry.address.IsValid() {
		return nil, false
	}
	leaf := entry.resolvedChain[len(entry.resolvedChain)-1]
	localEndpoint, isLocalEndpoint := adapter.ResolveLocalAddressEndpoint(leaf)
	if !isLocalEndpoint {
		return nil, false
	}
	current := localEndpoint.LocalAddresses()
	if !current.Contains(entry.address) || current.Generation != entry.addressGeneration || !adapter.AllowsLocalSelfAccess(localEndpoint, entry.network, netip.AddrPortFrom(entry.address, entry.port)) {
		return nil, false
	}
	return leaf, true
}

func handoffEntryMatchesTarget(entry preMatchLocalHandoffEntry, metadata *adapter.InboundContext, selectedOutbound adapter.Outbound) bool {
	if selectedOutbound == nil || entry.selectedOutboundTag != selectedOutbound.Tag() {
		return false
	}
	for i := 0; i < len(entry.resolvedChain)-1; i++ {
		group, isGroup := entry.resolvedChain[i].(adapter.OutboundGroup)
		if !isGroup {
			continue
		}
		if _, isConnectionGroup := entry.resolvedChain[i].(adapter.ConnectionOutboundGroup); isConnectionGroup {
			continue
		}
		if group.Selected(metadata.Network) != entry.resolvedChain[i+1] {
			return false
		}
	}
	if metadata.Destination.IsDomain() {
		return entry.domain == metadata.Destination.Fqdn
	}
	return entry.domain == "" && metadata.Destination.IsIP() && metadata.Destination.Addr.Unmap() == entry.address
}

func (r *Router) peekValidResolveRecords(key preMatchLocalHandoffKey) ([]preMatchLocalResolveRecord, uint64) {
	entry, ok := r.preMatchLocalHandoff.peek(key)
	if !ok {
		return nil, 0
	}
	if len(entry.resolveRecords) == 0 {
		return nil, 0
	}
	if _, owns := handoffLeafStillOwns(entry); !owns {
		// Only evict stale domain handoffs so stale IP-literal handoffs
		// stay intact for fail-closed handling in repeated PreMatch and L4.
		if entry.domain != "" {
			r.preMatchLocalHandoff.deleteIfMatch(key, entry.id)
		}
		return nil, 0
	}
	return entry.resolveRecords, entry.id
}

func (r *Router) recordPreMatchLocal(metadata *adapter.InboundContext, packetDestination M.Socksaddr, icmpID uint16, selectedOutboundTag string, chain []adapter.Outbound, address netip.Addr, generation uint64, resolveRecords []preMatchLocalResolveRecord) {
	r.preMatchLocalHandoff.record(
		newPreMatchLocalHandoffKey(metadata.Inbound, metadata.User, metadata.Network, metadata.Source, packetDestination, icmpID),
		preMatchLocalHandoffEntry{
			selectedOutboundTag: selectedOutboundTag,
			resolvedChain:       slices.Clone(chain),
			network:             metadata.Network,
			domain:              metadata.Destination.Fqdn,
			address:             address.Unmap(),
			port:                metadata.Destination.Port,
			addressGeneration:   generation,
			resolveRecords:      slices.Clone(resolveRecords),
		},
	)
}

func (r *Router) consumePreMatchLocalHandoff(metadata *adapter.InboundContext, key preMatchLocalHandoffKey, expectedID uint64, selectedOutbound adapter.Outbound) (chain []adapter.Outbound, entry preMatchLocalHandoffEntry, matched bool, staleLocal bool) {
	entry, ok := r.preMatchLocalHandoff.takeIfMatch(key, expectedID)
	if !ok {
		return nil, preMatchLocalHandoffEntry{}, false, false
	}
	if !handoffEntryMatchesTarget(entry, metadata, selectedOutbound) {
		return nil, preMatchLocalHandoffEntry{}, false, false
	}
	if _, owns := handoffLeafStillOwns(entry); !owns {
		return nil, preMatchLocalHandoffEntry{}, false, entry.domain == ""
	}
	if metadata.Destination.IsDomain() {
		applyResolvedAddresses(metadata, []netip.Addr{entry.address}, false)
	}
	return slices.Clone(entry.resolvedChain), entry, true, false
}

func selectSameFamilyAddress(addresses []netip.Addr, packetDestination M.Socksaddr) netip.Addr {
	packetIs4 := packetDestination.Addr.Unmap().Is4()
	for _, address := range addresses {
		addr := address.Unmap()
		if addr.IsValid() && addr.Is4() == packetIs4 {
			return addr
		}
	}
	return netip.Addr{}
}

func applyRouteOptionsOverride(metadata *adapter.InboundContext, routeOptions *R.RuleActionRouteOptions) {
	if routeOptions.OverrideAddress.IsValid() {
		metadata.ClearResolvedAddresses()
		overrideAddr := routeOptions.OverrideAddress.Addr
		if routeOptions.OverrideAddress.IsIP() {
			overrideAddr = overrideAddr.Unmap()
			metadata.IPVersion = resolvedIPVersion([]netip.Addr{overrideAddr})
		} else {
			metadata.IPVersion = 0
		}
		metadata.Destination = M.Socksaddr{
			Addr: overrideAddr,
			Port: metadata.Destination.Port,
			Fqdn: routeOptions.OverrideAddress.Fqdn,
		}
	}
	if routeOptions.OverridePort > 0 {
		metadata.Destination = M.Socksaddr{
			Addr: metadata.Destination.Addr,
			Port: routeOptions.OverridePort,
			Fqdn: metadata.Destination.Fqdn,
		}
	}
	if routeOptions.UDPTimeout > 0 {
		metadata.UDPTimeout = routeOptions.UDPTimeout
	}
}

func (r *Router) preMatchFlow(ctx context.Context, metadata *adapter.InboundContext, packetDestination M.Socksaddr, matchedRule adapter.Rule, outboundTag string) adapter.PreMatchResult {
	result, _ := r.preMatchFlowWithRecords(ctx, metadata, packetDestination, metadata.ICMPEchoID, matchedRule, outboundTag, nil, 0, false, true, false)
	return result
}

func (r *Router) preMatchFlowWithRecords(ctx context.Context, metadata *adapter.InboundContext, packetDestination M.Socksaddr, icmpID uint16, matchedRule adapter.Rule, outboundTag string, resolveRecords []preMatchLocalResolveRecord, expectedHandoffID uint64, reusedResolve bool, allowHandoffCache bool, routeOverrodeDomain bool) (adapter.PreMatchResult, bool) {
	continueResult := adapter.PreMatchResult{Action: adapter.PreMatchContinue}
	var topOutbound adapter.Outbound
	if outboundTag == "" {
		topOutbound = r.outbound.Default()
	} else {
		var loaded bool
		topOutbound, loaded = r.outbound.Outbound(outboundTag)
		if !loaded {
			return continueResult, false
		}
	}
	if topOutbound == nil {
		return continueResult, false
	}
	handoffKey := newPreMatchLocalHandoffKey(metadata.Inbound, metadata.User, metadata.Network, metadata.Source, packetDestination, icmpID)
	if allowHandoffCache {
		if existing, ok := r.preMatchLocalHandoff.peek(handoffKey); ok {
			if !reusedResolve || existing.id == expectedHandoffID {
				if handoffEntryMatchesTarget(existing, metadata, topOutbound) {
					if leaf, owns := handoffLeafStillOwns(existing); owns {
						// Reuse the prior L3 PreMatchLocal verdict (e.g. Linux AutoRedirect
						// NFQUEUE -> TUN ForwardDispatcher -> gVisor ICMPForwarder) without
						// re-querying DNS or re-consuming dynamic group state. ICMP keeps a
						// fixed non-extending absolute TTL; TCP/UDP refreshes until L4 takes it.
						if metadata.Network == N.NetworkICMP {
							if r.preMatchLocalHandoff.isAliveIfMatch(handoffKey, existing.id) {
								return adapter.PreMatchResult{
									Action:   adapter.PreMatchLocal,
									Outbound: leaf,
								}, false
							}
						} else if r.preMatchLocalHandoff.refreshIfMatch(handoffKey, existing.id) {
							return adapter.PreMatchResult{
								Action:   adapter.PreMatchLocal,
								Outbound: leaf,
							}, false
						}
					} else if existing.domain == "" && r.preMatchLocalHandoff.isAliveIfMatch(handoffKey, existing.id) {
						// Same IP-literal local target and outbound chain, but the endpoint lost
						// ownership (e.g. MASQUE/SSTP withdrawal or reassignment) between
						// repeated L3 PreMatch passes (such as NFQUEUE -> TUN ForwardDispatcher).
						// Fail closed without extending TTL instead of leaking into a remote tunnel.
						if metadata.Network == N.NetworkICMP {
							return adapter.PreMatchResult{Action: adapter.PreMatchDrop}, false
						}
						return adapter.PreMatchResult{Action: adapter.PreMatchReject}, false
					}
				}
			}
		}
	}
	if reusedResolve {
		// Reused cached DNS from a handoff entry that is no longer valid (e.g.,
		// Selector switched away while the old endpoint still owns its IP) or was
		// replaced; evict only that exact token so L4 won't fail on stale resolve.
		r.preMatchLocalHandoff.deleteIfMatch(handoffKey, expectedHandoffID)
		return adapter.PreMatchResult{}, true
	}
	if metadata.DestinationAddressesRouteOnly {
		if !restoreDialDestinationAddresses(metadata) {
			metadata.ClearResolvedAddresses()
			if metadata.Destination.IsIP() {
				metadata.IPVersion = resolvedIPVersion([]netip.Addr{metadata.Destination.Addr})
			} else {
				metadata.IPVersion = 0
			}
		}
	}
	selectionMetadata := selectionMetadataForGroup(metadata)
	allowDomainFlow := metadata.FakeIP || metadata.DestOverride || routeOverrodeDomain
	resolvedByOutbound := false
	var expectedChain []adapter.Outbound
	if metadata.Destination.IsDomain() && allowDomainFlow && len(metadata.DestinationAddresses) == 0 {
		// Peek the candidate outbound without consuming round-robin / fallback /
		// sticky state so DNS lookup runs outside any selection lock and does not
		// advance selection if the resolved target turns out to be local or rejected.
		peekChain, peekAction := r.selectPreMatchOutbound(metadata, &selectionMetadata, packetDestination, topOutbound, 0, false, nil, routeOverrodeDomain)
		if len(peekChain) == 0 {
			return continueResult, false
		}
		if peekAction == adapter.PreMatchFlow {
			peekLeaf := peekChain[len(peekChain)-1]
			if flowLookup, isFlowLookup := peekLeaf.(adapter.FlowOutboundDomainLookup); isFlowLookup {
				resolvedByOutbound = true
				expectedChain = peekChain
				destinationAddresses, resolveErr := flowLookup.LookupFlowDomain(adapter.WithContext(ctx, metadata), metadata.Destination.Fqdn)
				if resolveErr != nil {
					r.logger.WarnContext(ctx, "pre-match: resolve domain destination ", metadata.Destination.Fqdn, " via outbound/", peekLeaf.Type(), "[", peekLeaf.Tag(), "]: ", resolveErr)
					return adapter.PreMatchResult{Action: adapter.PreMatchReject}, false
				}
				applyResolvedAddresses(metadata, destinationAddresses, false)
				r.logger.DebugContext(ctx, "pre-match: resolved domain destination ", metadata.Destination.Fqdn, " to [", strings.Join(F.MapToString(destinationAddresses), " "), "] via outbound/", peekLeaf.Type(), "[", peekLeaf.Tag(), "]")
			} else if flowResolver, isFlowResolver := peekLeaf.(adapter.FlowOutboundDomainResolver); isFlowResolver {
				resolvedByOutbound = true
				expectedChain = peekChain
				destinationAddresses, resolveErr := r.dns.Lookup(adapter.WithContext(ctx, metadata), metadata.Destination.Fqdn, flowResolver.FlowDomainResolveOptions())
				if resolveErr != nil {
					r.logger.WarnContext(ctx, "pre-match: resolve domain destination ", metadata.Destination.Fqdn, " via outbound/", peekLeaf.Type(), "[", peekLeaf.Tag(), "]: ", resolveErr)
					return adapter.PreMatchResult{Action: adapter.PreMatchReject}, false
				}
				applyResolvedAddresses(metadata, destinationAddresses, false)
				r.logger.DebugContext(ctx, "pre-match: resolved domain destination ", metadata.Destination.Fqdn, " to [", strings.Join(F.MapToString(destinationAddresses), " "), "] via outbound/", peekLeaf.Type(), "[", peekLeaf.Tag(), "]")
			}
		}
	}
	chain, flowAction := r.selectPreMatchOutbound(metadata, &selectionMetadata, packetDestination, topOutbound, 0, true, expectedChain, routeOverrodeDomain)
	if len(chain) == 0 {
		// ICMP has no L4 fallback path: returning PreMatchContinue on member drift
		// would let the source TUN stack forge a fake local Echo Reply for a remote host.
		if metadata.Network == N.NetworkICMP && resolvedByOutbound {
			return adapter.PreMatchResult{Action: adapter.PreMatchDrop}, false
		}
		return continueResult, false
	}
	outbound := chain[len(chain)-1]
	if flowAction == adapter.PreMatchReject {
		if metadata.Destination.IsDomain() {
			if len(metadata.DestinationAddresses) == 0 {
				if resolvedByOutbound {
					r.logger.DebugContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to domain destination ", metadata.Destination.Fqdn, ": no resolved addresses")
				} else {
					r.logger.WarnContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to domain destination ", metadata.Destination.Fqdn, ": a resolve action is required before routing to outbound/", outbound.Type(), "[", outbound.Tag(), "]")
				}
			} else {
				r.logger.DebugContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to domain destination ", metadata.Destination.Fqdn, ": no resolved address for this address family")
			}
		}
		return adapter.PreMatchResult{Action: adapter.PreMatchReject, Outbound: outbound}, false
	}
	if metadata.Destination.IsDomain() && len(metadata.DestinationAddresses) > 0 && (flowAction == adapter.PreMatchLocal || flowAction == adapter.PreMatchFlow) {
		if addressFilter, isAddressFilter := outbound.(adapter.FlowOutboundAddressFilter); isAddressFilter {
			filtered, filterErr := addressFilter.FilterFlowDestinationAddresses(metadata.Destination, metadata.DestinationAddresses)
			if filterErr != nil {
				r.logger.DebugContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to domain destination ", metadata.Destination.Fqdn, ": ", filterErr)
				return adapter.PreMatchResult{Action: adapter.PreMatchReject, Outbound: outbound}, false
			}
			applyResolvedAddresses(metadata, filtered, false)
		}
	}
	if flowAction == adapter.PreMatchLocal {
		targetAddress := metadata.Destination.Addr.Unmap()
		if metadata.Destination.IsDomain() {
			targetAddress = selectSameFamilyAddress(metadata.DestinationAddresses, packetDestination)
		}
		r.logger.DebugContext(ctx, "pre-match: local endpoint address ", targetAddress, " on outbound/", outbound.Type(), "[", outbound.Tag(), "]")
		if targetAddress.IsValid() {
			if localEndpoint, isLocalEndpoint := adapter.ResolveLocalAddressEndpoint(outbound); isLocalEndpoint {
				snapshot := localEndpoint.LocalAddresses()
				if !snapshot.Contains(targetAddress) || !adapter.AllowsLocalSelfAccess(localEndpoint, metadata.Network, netip.AddrPortFrom(targetAddress, metadata.Destination.Port)) {
					if metadata.Network == N.NetworkICMP {
						return adapter.PreMatchResult{Action: adapter.PreMatchDrop}, false
					}
					return continueResult, false
				}
				r.recordPreMatchLocal(metadata, packetDestination, icmpID, topOutbound.Tag(), chain, targetAddress, snapshot.Generation, resolveRecords)
			} else {
				r.recordPreMatchLocal(metadata, packetDestination, icmpID, topOutbound.Tag(), chain, targetAddress, 0, resolveRecords)
			}
		}
		return adapter.PreMatchResult{
			Action:   adapter.PreMatchLocal,
			Outbound: outbound,
		}, false
	}
	if flowAction != adapter.PreMatchFlow {
		return adapter.PreMatchResult{Action: flowAction, Outbound: outbound}, false
	}
	result := adapter.PreMatchResult{Action: adapter.PreMatchFlow, Outbound: outbound}
	if metadata.Network == N.NetworkUDP {
		if metadata.UDPTimeout > 0 {
			result.UDPTimeout = metadata.UDPTimeout
		} else {
			protocol := metadata.Protocol
			if protocol == "" {
				protocol = C.PortProtocols[metadata.Destination.Port]
			}
			if protocol != "" {
				result.UDPTimeout = C.ProtocolTimeouts[protocol]
			}
		}
	}
	if metadata.Destination.IsDomain() {
		newDestination := selectSameFamilyAddress(metadata.DestinationAddresses, packetDestination)
		result.Destination = netip.AddrPortFrom(newDestination, metadata.Destination.Port)
	} else if metadata.Destination != packetDestination {
		result.Destination = metadata.Destination.AddrPort()
	}
	metadata.OutboundChain = chain
	metadataCopy := *metadata
	result.NewTracker = func() tun.FlowTracker {
		r.logger.InfoContext(ctx, "pre-match: forward ", metadataCopy.Network, " connection from ", metadataCopy.Source, " to ", metadataCopy.Destination, " via outbound/", outbound.Type(), "[", outbound.Tag(), "]")
		flowTrackers := make([]tun.FlowTracker, 0, len(r.trackers)+4)
		flowTrackers = append(flowTrackers, adapter.NewFlowLogger(ctx, r.logger))
		flowInterrupter := newFlowInterrupter(chain)
		if flowInterrupter != nil {
			flowTrackers = append(flowTrackers, flowInterrupter)
		}
		if holder, ok := outbound.(adapter.OnDemandActivityHolder); ok {
			if release := holder.HoldOnDemandActivity(); release != nil {
				flowTrackers = append(flowTrackers, &flowCloseCallback{onClose: func(error) { release() }})
			}
		}
		if onClose := r.wrapQUICSniffIdleCache(metadataCopy, nil); onClose != nil {
			flowTrackers = append(flowTrackers, &flowCloseCallback{onClose: N.OnceClose(onClose)})
		}
		for _, tracker := range r.trackers {
			flowTracker := tracker.RoutedFlow(ctx, metadataCopy, matchedRule, outbound)
			if flowTracker != nil {
				flowTrackers = append(flowTrackers, flowTracker)
			}
		}
		if len(flowTrackers) == 1 {
			return flowTrackers[0]
		}
		return &multiFlowTracker{trackers: flowTrackers}
	}
	return result, false
}

func (r *Router) selectPreMatchOutbound(metadata *adapter.InboundContext, selectionMetadata *adapter.InboundContext, packetDestination M.Socksaddr, outbound adapter.Outbound, depth int, commit bool, expectedChain []adapter.Outbound, routeOverrodeDomain bool) ([]adapter.Outbound, adapter.PreMatchAction) {
	if outbound == nil || depth > 8 {
		return nil, adapter.PreMatchContinue
	}
	if len(expectedChain) > 0 && (depth >= len(expectedChain) || outbound != expectedChain[depth]) {
		return nil, adapter.PreMatchContinue
	}
	if !commit {
		if peekGroup, isPeekGroup := outbound.(adapter.PreMatchPeekableOutboundGroup); isPeekGroup {
			var selectedChain []adapter.Outbound
			groupMetadata := *selectionMetadata
			selected, action := peekGroup.PeekPreMatchOutbound(&groupMetadata, func(selectedOutbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
				chain, action := r.selectPreMatchOutbound(metadata, selectionMetadata, packetDestination, selectedOutbound, depth+1, false, expectedChain, routeOverrodeDomain)
				if len(chain) == 0 {
					return nil, action
				}
				selectedChain = chain
				return chain[len(chain)-1], action
			})
			if selected == nil || len(selectedChain) == 0 {
				return nil, adapter.PreMatchContinue
			}
			return append([]adapter.Outbound{outbound}, selectedChain...), action
		}
	} else if len(expectedChain) > depth+1 {
		if peekGroup, isPeekGroup := outbound.(adapter.PreMatchPeekableOutboundGroup); isPeekGroup {
			var selectedChain []adapter.Outbound
			groupMetadata := *selectionMetadata
			selected, action := peekGroup.CommitPreMatchOutbound(&groupMetadata, expectedChain[depth+1], func(selectedOutbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
				chain, action := r.selectPreMatchOutbound(metadata, selectionMetadata, packetDestination, selectedOutbound, depth+1, true, expectedChain, routeOverrodeDomain)
				if len(chain) == 0 {
					return nil, action
				}
				selectedChain = chain
				return chain[len(chain)-1], action
			})
			if selected == nil || len(selectedChain) == 0 {
				return nil, adapter.PreMatchContinue
			}
			return append([]adapter.Outbound{outbound}, selectedChain...), action
		}
	}
	if preMatchGroup, isPreMatchGroup := outbound.(adapter.PreMatchOutboundGroup); isPreMatchGroup {
		var selectedChain []adapter.Outbound
		groupMetadata := *selectionMetadata
		selected, action := preMatchGroup.SelectPreMatchOutbound(&groupMetadata, func(selectedOutbound adapter.Outbound) (adapter.Outbound, adapter.PreMatchAction) {
			chain, action := r.selectPreMatchOutbound(metadata, selectionMetadata, packetDestination, selectedOutbound, depth+1, commit, expectedChain, routeOverrodeDomain)
			if len(chain) == 0 {
				return nil, action
			}
			selectedChain = chain
			return chain[len(chain)-1], action
		})
		if selected == nil || len(selectedChain) == 0 {
			return nil, adapter.PreMatchContinue
		}
		return append([]adapter.Outbound{outbound}, selectedChain...), action
	}
	if group, isGroup := outbound.(adapter.OutboundGroup); isGroup {
		chain, action := r.selectPreMatchOutbound(metadata, selectionMetadata, packetDestination, group.Selected(metadata.Network), depth+1, commit, expectedChain, routeOverrodeDomain)
		if len(chain) == 0 {
			return nil, action
		}
		return append([]adapter.Outbound{outbound}, chain...), action
	}
	if !common.Contains(outbound.Network(), metadata.Network) {
		return nil, adapter.PreMatchContinue
	}
	flowOutbound, isFlowOutbound := outbound.(adapter.FlowOutbound)
	if !isFlowOutbound {
		return nil, adapter.PreMatchContinue
	}
	flowAction := flowOutbound.PreMatchFlow(metadata.Network, metadata.Destination.Addr)
	if flowAction == adapter.PreMatchContinue {
		return nil, adapter.PreMatchContinue
	}
	allowDomainFlow := metadata.FakeIP || metadata.DestOverride || routeOverrodeDomain
	if flowAction == adapter.PreMatchFlow && metadata.Destination.IsDomain() {
		if !allowDomainFlow {
			return nil, adapter.PreMatchContinue
		}
		if !commit && len(metadata.DestinationAddresses) == 0 {
			return []adapter.Outbound{outbound}, adapter.PreMatchFlow
		}
		candidateAddresses := metadata.DestinationAddresses
		if addressFilter, isAddressFilter := outbound.(adapter.FlowOutboundAddressFilter); isAddressFilter && len(candidateAddresses) > 0 {
			filtered, filterErr := addressFilter.FilterFlowDestinationAddresses(metadata.Destination, candidateAddresses)
			if filterErr != nil {
				return []adapter.Outbound{outbound}, adapter.PreMatchReject
			}
			candidateAddresses = filtered
		}
		newDestination := selectSameFamilyAddress(candidateAddresses, packetDestination)
		if !newDestination.IsValid() {
			if routeOverrodeDomain && !metadata.FakeIP && !metadata.DestOverride && len(metadata.DestinationAddresses) > 0 && metadata.Network != N.NetworkICMP {
				// Preserve L4 fallback for cross-family TCP/UDP override_address -> domain.
				return nil, adapter.PreMatchContinue
			}
			return []adapter.Outbound{outbound}, adapter.PreMatchReject
		}
		flowAction = flowOutbound.PreMatchFlow(metadata.Network, newDestination)
		if flowAction == adapter.PreMatchContinue {
			return nil, adapter.PreMatchContinue
		}
		if flowAction == adapter.PreMatchFlow {
			if localEndpoint, isLocalEndpoint := adapter.ResolveLocalAddressEndpoint(outbound); isLocalEndpoint &&
				localEndpoint.LocalAddresses().Contains(newDestination) &&
				adapter.AllowsLocalSelfAccess(localEndpoint, metadata.Network, netip.AddrPortFrom(newDestination, metadata.Destination.Port)) {
				return []adapter.Outbound{outbound}, adapter.PreMatchLocal
			}
		}
		return []adapter.Outbound{outbound}, flowAction
	}
	if flowAction == adapter.PreMatchFlow {
		targetAddress := metadata.Destination.Addr
		if localEndpoint, isLocalEndpoint := adapter.ResolveLocalAddressEndpoint(outbound); isLocalEndpoint &&
			targetAddress.IsValid() &&
			localEndpoint.LocalAddresses().Contains(targetAddress) &&
			adapter.AllowsLocalSelfAccess(localEndpoint, metadata.Network, netip.AddrPortFrom(targetAddress, metadata.Destination.Port)) {
			return []adapter.Outbound{outbound}, adapter.PreMatchLocal
		}
	}
	return []adapter.Outbound{outbound}, flowAction
}

func (r *Router) prepareMatchMetadata(ctx context.Context, metadata *adapter.InboundContext) error {
	r.searchProcessInfo(ctx, metadata)
	if r.neighborResolver != nil && metadata.SourceMACAddress == nil && metadata.Source.Addr.IsValid() {
		mac, macFound := r.neighborResolver.LookupMAC(metadata.Source.Addr)
		if macFound {
			metadata.SourceMACAddress = mac
		}
		hostname, hostnameFound := r.neighborResolver.LookupHostname(metadata.Source.Addr)
		if hostnameFound {
			metadata.SourceHostname = hostname
			if macFound {
				r.logger.InfoContext(ctx, "found neighbor: ", mac, ", hostname: ", hostname)
			} else {
				r.logger.InfoContext(ctx, "found neighbor hostname: ", hostname)
			}
		} else if macFound {
			r.logger.InfoContext(ctx, "found neighbor: ", mac)
		}
	}
	if metadata.Destination.Addr.IsValid() && r.dnsTransport.FakeIP() != nil && r.dnsTransport.FakeIP().Store().Contains(metadata.Destination.Addr) {
		domain, loaded := r.dnsTransport.FakeIP().Store().Lookup(metadata.Destination.Addr)
		if !loaded {
			return E.New("missing fakeip record, try enable `experimental.cache_file`")
		}
		if domain != "" {
			metadata.OriginDestination = metadata.Destination
			metadata.Destination = M.Socksaddr{
				Fqdn: domain,
				Port: metadata.Destination.Port,
			}
			metadata.FakeIP = true
			r.logger.DebugContext(ctx, "found fakeip domain: ", domain)
		}
	} else if metadata.Domain == "" {
		domain, loaded := r.dns.LookupReverseMapping(metadata.Destination.Addr)
		if loaded {
			metadata.Domain = domain
			r.logger.DebugContext(ctx, "found reverse mapped domain: ", metadata.Domain)
		}
	}
	if metadata.Destination.IsIPv4() {
		metadata.IPVersion = 4
	} else if metadata.Destination.IsIPv6() {
		metadata.IPVersion = 6
	}
	return nil
}

func (r *Router) matchRule(
	ctx context.Context, metadata *adapter.InboundContext,
	inputConn net.Conn, inputPacketConn N.PacketConn,
) (
	selectedRule adapter.Rule, selectedRuleIndex int,
	buffers []*buf.Buffer, packetBuffers []*N.PacketBuffer,
	outputPacketConn N.PacketConn, fatalErr error,
) {
	selectedRule, selectedRuleIndex, buffers, packetBuffers, outputPacketConn, _, fatalErr = r.matchRuleWithResolveRecords(ctx, metadata, inputConn, inputPacketConn, nil)
	return
}

func (r *Router) matchRuleWithResolveRecords(
	ctx context.Context, metadata *adapter.InboundContext,
	inputConn net.Conn, inputPacketConn N.PacketConn,
	cachedResolves []preMatchLocalResolveRecord,
) (
	selectedRule adapter.Rule, selectedRuleIndex int,
	buffers []*buf.Buffer, packetBuffers []*N.PacketBuffer,
	outputPacketConn N.PacketConn, reusedResolve bool, fatalErr error,
) {
	outputPacketConn = inputPacketConn
	fatalErr = r.prepareMatchMetadata(ctx, metadata)
	if fatalErr != nil {
		return
	}

match:
	for currentRuleIndex, currentRule := range r.rules {
		if currentRule.Disabled() {
			continue
		}
		metadata.ResetRuleCache()
		if !currentRule.Match(metadata) {
			continue
		}
		ruleDescription := currentRule.String()
		if ruleDescription != "" {
			r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] ", currentRule, " => ", currentRule.Action())
		} else {
			r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] => ", currentRule.Action())
		}
		var routeOptions *R.RuleActionRouteOptions
		switch action := currentRule.Action().(type) {
		case *R.RuleActionRoute:
			if isPassOutbound(r.outbound, action.Outbound) {
				continue
			}
			routeOptions = &action.RuleActionRouteOptions
		case *R.RuleActionRouteOptions:
			routeOptions = action
		case *R.RuleActionBypass:
			if action.Outbound != "" {
				routeOptions = &action.RuleActionRouteOptions
			}
		}
		if routeOptions != nil {
			// TODO: add nat
			if (routeOptions.OverrideAddress.IsValid() || routeOptions.OverridePort > 0) && !metadata.RouteOriginalDestination.IsValid() {
				metadata.RouteOriginalDestination = metadata.Destination
			}
			applyRouteOptionsOverride(metadata, routeOptions)
			if routeOptions.NetworkStrategy != nil {
				metadata.NetworkStrategy = routeOptions.NetworkStrategy
			}
			if routeOptions.FallbackDelay != 0 {
				metadata.FallbackDelay = routeOptions.FallbackDelay
			}
			if routeOptions.UDPDisableDomainUnmapping {
				metadata.UDPDisableDomainUnmapping = true
			}
			if routeOptions.UDPConnect {
				metadata.UDPConnect = true
			}
			if routeOptions.UDPTimeout > 0 {
				metadata.UDPTimeout = routeOptions.UDPTimeout
			}
			if routeOptions.TLSFragment != "" {
				metadata.TLSFragment = routeOptions.TLSFragment
				metadata.TLSFragmentFallbackDelay = routeOptions.TLSFragmentFallbackDelay
			}
			if routeOptions.TLSSpoof != "" {
				metadata.TLSSpoof = routeOptions.TLSSpoof
				metadata.TLSSpoofMethod = routeOptions.TLSSpoofMethod
			}
		}
		switch action := currentRule.Action().(type) {
		case *R.RuleActionSniff:
			newBuffer, newPacketBuffers, newPacketConn, newErr := r.actionSniff(ctx, metadata, action, inputConn, inputPacketConn, buffers, packetBuffers)
			if newBuffer != nil {
				buffers = append(buffers, newBuffer)
			} else if len(newPacketBuffers) > 0 {
				packetBuffers = append(packetBuffers, newPacketBuffers...)
			}
			inputPacketConn = newPacketConn
			outputPacketConn = newPacketConn
			if newErr != nil {
				fatalErr = newErr
				return
			}
		case *R.RuleActionSniffOverrideDestination:
			if metadata.SniffHost != "" {
				r.actionSniffOverrideDestination(ctx, metadata, inputConn, inputPacketConn, false)
			}
		case *R.RuleActionResolve:
			if reused, _ := applyCachedResolve(metadata, currentRuleIndex, action, cachedResolves); reused {
				reusedResolve = true
				break
			}
			fatalErr = r.actionResolve(ctx, metadata, action)
			if fatalErr != nil {
				return
			}
		}
		actionType := currentRule.Action().Type()
		if actionType == C.RuleActionTypeRoute ||
			actionType == C.RuleActionTypeReject ||
			actionType == C.RuleActionTypeHijackDNS {
			selectedRule = currentRule
			selectedRuleIndex = currentRuleIndex
			break match
		}
		if actionType == C.RuleActionTypeBypass {
			bypassAction := currentRule.Action().(*R.RuleActionBypass)
			if bypassAction.Outbound == "" {
				continue match
			}
			selectedRule = currentRule
			selectedRuleIndex = currentRuleIndex
			break match
		}
	}
	return
}

func (r *Router) actionSniff(
	ctx context.Context, metadata *adapter.InboundContext, action *R.RuleActionSniff,
	inputConn net.Conn, inputPacketConn N.PacketConn, inputBuffers []*buf.Buffer, inputPacketBuffers []*N.PacketBuffer,
) (buffer *buf.Buffer, packetBuffers []*N.PacketBuffer, outputPacketConn N.PacketConn, fatalErr error) {
	outputPacketConn = inputPacketConn
	if sniff.Skip(metadata) {
		r.logger.DebugContext(ctx, "sniff skipped due to port considered as server-first")
		return
	} else if metadata.Protocol != "" {
		r.logger.DebugContext(ctx, "duplicate sniff skipped")
		return
	}
	if inputConn != nil {
		if len(action.StreamSniffers) == 0 && len(action.PacketSniffers) > 0 {
			return
		} else if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil && !errors.Is(metadata.SniffError, sniff.ErrNeedMoreData) {
			r.logger.DebugContext(ctx, "packet sniff skipped due to previous error: ", metadata.SniffError)
			return
		}
		var streamSniffers []sniff.StreamSniffer
		if len(action.StreamSniffers) > 0 {
			streamSniffers = action.StreamSniffers
		} else {
			streamSniffers = []sniff.StreamSniffer{
				sniff.TLSClientHello,
				sniff.HTTPHost,
				sniff.StreamDomainNameQuery,
				sniff.BitTorrent,
				sniff.SSH,
				sniff.RDP,
			}
		}
		sniffBuffer := buf.NewPacket()
		err := sniff.PeekStream(
			ctx,
			metadata,
			inputConn,
			inputBuffers,
			sniffBuffer,
			action.Timeout,
			streamSniffers...,
		)
		metadata.SnifferNames = action.SnifferNames
		metadata.SniffError = err
		if err == nil {
			if metadata.SniffHost != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost, ", client: ", metadata.Client)
			} else if metadata.SniffHost != "" {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost)
			} else {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol)
			}
		}
		if !sniffBuffer.IsEmpty() {
			buffer = sniffBuffer
		} else {
			sniffBuffer.Release()
		}
	} else if inputPacketConn != nil {
		if len(action.PacketSniffers) == 0 && len(action.StreamSniffers) > 0 {
			return
		} else if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil && !errors.Is(metadata.SniffError, sniff.ErrNeedMoreData) {
			r.logger.DebugContext(ctx, "packet sniff skipped due to previous error: ", metadata.SniffError)
			return
		}
		defer func() {
			metadata.SniffContext = nil
		}()
		quicMoreData := func() bool {
			return slices.Equal(metadata.SnifferNames, action.SnifferNames) && errors.Is(metadata.SniffError, sniff.ErrNeedMoreData)
		}
		var packetSniffers []sniff.PacketSniffer
		if len(action.PacketSniffers) > 0 {
			packetSniffers = action.PacketSniffers
		} else {
			packetSniffers = defaultPacketSniffers
		}
		sniffTimeout := C.ReadPayloadTimeout
		if action.Timeout > 0 {
			sniffTimeout = action.Timeout
		}
		var err error
		for _, packetBuffer := range inputPacketBuffers {
			if quicMoreData() {
				err = sniff.PeekPacket(
					ctx,
					metadata,
					packetBuffer.Buffer.Bytes(),
					sniff.QUICClientHello,
				)
			} else {
				err = sniff.PeekPacket(
					ctx, metadata,
					packetBuffer.Buffer.Bytes(),
					packetSniffers...,
				)
			}
			metadata.SnifferNames = action.SnifferNames
			metadata.SniffError = err
			if errors.Is(err, sniff.ErrNeedMoreData) {
				// TODO: replace with generic message when there are more multi-packet protocols
				r.logger.DebugContext(ctx, "attempt to sniff fragmented QUIC client hello")
				continue
			}
			goto finally
		}
		if cachedReader, isCached := inputPacketConn.(N.CachedPacketReader); isCached {
			for len(inputPacketBuffers)+len(packetBuffers) < maxSniffPacketBuffers {
				packetBuffer := cachedReader.ReadCachedPacket()
				if packetBuffer == nil {
					break
				}
				if packetBuffer.Buffer == nil {
					N.PutPacketBuffer(packetBuffer)
					continue
				}
				if quicMoreData() {
					err = sniff.PeekPacket(
						ctx,
						metadata,
						packetBuffer.Buffer.Bytes(),
						sniff.QUICClientHello,
					)
				} else {
					err = sniff.PeekPacket(
						ctx, metadata,
						packetBuffer.Buffer.Bytes(),
						packetSniffers...,
					)
				}
				packetBuffers = append(packetBuffers, packetBuffer)
				metadata.SnifferNames = action.SnifferNames
				metadata.SniffError = err
				if errors.Is(err, sniff.ErrNeedMoreData) {
					// TODO: replace with generic message when there are more multi-packet protocols
					r.logger.DebugContext(ctx, "attempt to sniff fragmented QUIC client hello")
					continue
				}
				goto finally
			}
		}
		if len(inputPacketBuffers)+len(packetBuffers) < maxSniffPacketBuffers {
			readDeadline := time.Now().Add(sniffTimeout)
			contextReader, isContextReader := inputPacketConn.(udpio.ContextPacketReader)
			if !isContextReader {
				err = inputPacketConn.SetReadDeadline(readDeadline)
				if err != nil {
					if !errors.Is(err, os.ErrInvalid) {
						fatalErr = err
						return
					}
					inputPacketConn = deadline.NewPacketConn(bufio.NewNetPacketConn(inputPacketConn))
					outputPacketConn = inputPacketConn
					err = inputPacketConn.SetReadDeadline(readDeadline)
					if err != nil {
						fatalErr = err
						return
					}
				}
				closeTarget := inputPacketConn
				defer func() {
					_ = closeTarget.SetReadDeadline(time.Time{})
				}()
				stop := context.AfterFunc(ctx, func() {
					_ = closeTarget.Close()
				})
				defer stop()
			}
			for len(inputPacketBuffers)+len(packetBuffers) < maxSniffPacketBuffers {
				var sniffBuffer *buf.Buffer
				var destination M.Socksaddr
				if isContextReader {
					sniffBuffer, destination, err = contextReader.ReadPacketContext(ctx, readDeadline)
				} else {
					sniffBuffer = buf.NewPacket()
					destination, err = inputPacketConn.ReadPacket(sniffBuffer)
					if err != nil {
						sniffBuffer.Release()
						sniffBuffer = nil
					}
				}
				if err != nil {
					if ctx.Err() != nil {
						fatalErr = ctx.Err()
						return
					}
					if !E.IsTimeout(err) {
						fatalErr = err
						return
					}
					goto finally
				}
				if quicMoreData() {
					err = sniff.PeekPacket(
						ctx,
						metadata,
						sniffBuffer.Bytes(),
						sniff.QUICClientHello,
					)
				} else {
					err = sniff.PeekPacket(
						ctx, metadata,
						sniffBuffer.Bytes(),
						packetSniffers...,
					)
				}
				packetBuffer := N.NewPacketBuffer()
				*packetBuffer = N.PacketBuffer{
					Buffer:      sniffBuffer,
					Destination: destination,
				}
				packetBuffers = append(packetBuffers, packetBuffer)
				metadata.SnifferNames = action.SnifferNames
				metadata.SniffError = err
				if errors.Is(err, sniff.ErrNeedMoreData) {
					// TODO: replace with generic message when there are more multi-packet protocols
					r.logger.DebugContext(ctx, "attempt to sniff fragmented QUIC client hello")
					continue
				}
				goto finally
			}
		}
	finally:
		if err == nil {
			r.processQUICSniff(ctx, metadata)
			if metadata.SniffHost != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost, ", client: ", metadata.Client)
			} else if metadata.SniffHost != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.SniffHost)
			} else if metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", client: ", metadata.Client)
			} else {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol)
			}
		}
	}
	return
}

func (r *Router) actionSniffOverrideDestination(ctx context.Context, metadata *adapter.InboundContext, inputConn net.Conn, inputPacketConn N.PacketConn, preMatch bool) {
	if inputConn != nil {
		if !metadata.Destination.IsDomain() && M.IsDomainName(metadata.SniffHost) {
			metadata.ClearResolvedAddresses()
			metadata.Destination = M.Socksaddr{
				Fqdn: metadata.SniffHost,
				Port: metadata.Destination.Port,
			}
			r.logger.DebugContext(ctx, "connection destination is overridden as ", metadata.SniffHost, ":", metadata.Destination.Port)
		}
	} else if inputPacketConn != nil || preMatch {
		if !metadata.Destination.IsDomain() && M.IsDomainName(metadata.SniffHost) {
			metadata.ClearResolvedAddresses()
			metadata.OriginDestination = metadata.Destination
			metadata.Destination = M.Socksaddr{
				Fqdn: metadata.SniffHost,
				Port: metadata.Destination.Port,
			}
			metadata.DestOverride = true
			r.logger.DebugContext(ctx, "packet connection destination is overridden as ", metadata.SniffHost, ":", metadata.Destination.Port)
		}
	}
}

func (r *Router) actionResolve(ctx context.Context, metadata *adapter.InboundContext, action *R.RuleActionResolve) error {
	if metadata.Destination.IsDomain() {
		var transport adapter.DNSTransport
		if action.Server != "" {
			var loaded bool
			transport, loaded = r.dnsTransport.Transport(action.Server)
			if !loaded {
				return E.New("DNS server not found: ", action.Server)
			}
		}
		addresses, err := r.dns.Lookup(adapter.WithContext(ctx, metadata), metadata.Destination.Fqdn, adapter.DNSQueryOptions{
			Transport:              transport,
			Strategy:               action.Strategy,
			DisableCache:           action.DisableCache,
			DisableOptimisticCache: action.DisableOptimisticCache,
			RewriteTTL:             action.RewriteTTL,
			Timeout:                action.Timeout,
			ClientSubnet:           action.ClientSubnet,
		})
		if err != nil {
			return err
		}
		applyResolvedAddresses(metadata, addresses, action.RouteOnly)
		if action.RouteOnly {
			r.logger.DebugContext(ctx, "resolved [", strings.Join(F.MapToString(metadata.DestinationAddresses), " "), "] for route only")
		} else {
			r.logger.DebugContext(ctx, "resolved [", strings.Join(F.MapToString(metadata.DestinationAddresses), " "), "]")
		}
	}
	return nil
}

func (r *Router) Rule(uuid string) (adapter.Rule, bool) {
	rule, exists := r.ruleByUUID[uuid]
	return rule, exists
}
