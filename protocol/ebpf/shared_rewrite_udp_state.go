//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
)

type sharedUDPClientTable struct {
	sessions           udpSessionRegistry[*sharedUDPClientState]
	redirectAccess     sync.Mutex
	redirectReferences map[sharedUDPRedirectReference]uint32
	redirectSessions   map[sharedUDPRedirectReference]sharedUDPClientReference
}

type sharedUDPClientReference struct {
	key   udpSessionKey
	state *sharedUDPClientState
}

type sharedUDPClientState struct {
	access               sync.RWMutex
	connectedBinding     atomic.Pointer[sharedUDPRedirectBinding]
	connected            bool
	connectedDestination netip.AddrPort
	sourceMAC            net.HardwareAddr
	bindings             map[netip.AddrPort]sharedUDPRedirectBinding
	originals            map[netip.Addr]sharedUDPOriginalDestination
	replyAliasCount      uint16
	natOwned             bool
}

type sharedUDPRedirectBinding struct {
	address    netip.Addr
	packetInfo []byte
	connected  bool
	reference  sharedUDPRedirectReference
	sharedFlow *ECommon.SharedPacketRewriteFlowHandle
	replyAlias bool
}

type sharedUDPRedirectReference struct {
	client  netip.AddrPort
	address netip.Addr
}

type sharedUDPRedirectRelease struct {
	reference  sharedUDPRedirectReference
	sharedFlow *ECommon.SharedPacketRewriteFlowHandle
}

type sharedUDPOriginalDestination struct {
	original   ECommon.OriginalDestination
	sharedFlow *ECommon.SharedPacketRewriteFlowHandle
	replyAlias bool
}

const sharedUDPReplyAliasLimit = 64

// count samples shards independently, like the local/TC client table.
func (t *sharedUDPClientTable) count() int {
	return t.sessions.count()
}

func (t *sharedUDPClientTable) load(key udpSessionKey) (*sharedUDPClientState, bool) {
	return t.sessions.load(key)
}

func (t *sharedUDPClientTable) current(key udpSessionKey, expectedState *sharedUDPClientState) bool {
	return t.sessions.current(key, expectedState)
}

func (t *sharedUDPClientTable) loadOrCreate(key udpSessionKey) *sharedUDPClientState {
	return t.sessions.loadOrCreate(key, newSharedUDPClientState)
}

func newSharedUDPClientState() *sharedUDPClientState {
	return &sharedUDPClientState{
		bindings:  make(map[netip.AddrPort]sharedUDPRedirectBinding),
		originals: make(map[netip.Addr]sharedUDPOriginalDestination),
	}
}

// claimNATState starts a fresh generation when the same kernel-flow key is
// reused before the previous NAT close callback has removed its state.
func (t *sharedUDPClientTable) claimNATState(key udpSessionKey) *sharedUDPClientState {
	return t.sessions.claim(key, func() *sharedUDPClientState {
		state := newSharedUDPClientState()
		state.natOwned = true
		return state
	}, func(state *sharedUDPClientState) (*sharedUDPClientState, bool) {
		state.access.Lock()
		owned := state.natOwned
		if !owned {
			state.natOwned = true
			state.access.Unlock()
			return state, false
		}
		newState := &sharedUDPClientState{
			natOwned:             true,
			connected:            state.connected,
			connectedDestination: state.connectedDestination,
			sourceMAC:            append(net.HardwareAddr(nil), state.sourceMAC...),
			bindings:             state.bindings,
			originals:            state.originals,
			replyAliasCount:      state.replyAliasCount,
		}
		newState.connectedBinding.Store(state.connectedBinding.Load())
		state.bindings = make(map[netip.AddrPort]sharedUDPRedirectBinding)
		state.originals = make(map[netip.Addr]sharedUDPOriginalDestination)
		state.replyAliasCount = 0
		state.connectedBinding.Store(nil)
		state.access.Unlock()
		return newState, true
	}, func(state, newState *sharedUDPClientState) {
		t.redirectAccess.Lock()
		for redirectKey, reference := range t.redirectSessions {
			if reference.key == key && reference.state == state {
				t.redirectSessions[redirectKey] = sharedUDPClientReference{key: key, state: newState}
			}
		}
		t.redirectAccess.Unlock()
	})
}

func (t *sharedUDPClientTable) cachedOriginal(client netip.AddrPort, redirectAddress netip.Addr) (sharedUDPOriginalDestination, bool) {
	_, original, _, loaded := t.cachedPacketState(client, redirectAddress)
	return original, loaded
}

func (t *sharedUDPClientTable) cachedPacketState(
	client netip.AddrPort,
	redirectAddress netip.Addr,
) (udpSessionKey, sharedUDPOriginalDestination, bool, bool) {
	reference := sharedUDPRedirectReference{client: client, address: redirectAddress}
	t.redirectAccess.Lock()
	clientReference, loaded := t.redirectSessions[reference]
	t.redirectAccess.Unlock()
	if !loaded {
		return udpSessionKey{}, sharedUDPOriginalDestination{}, false, false
	}
	clientState, loaded := t.load(clientReference.key)
	if !loaded || clientState != clientReference.state {
		return udpSessionKey{}, sharedUDPOriginalDestination{}, false, false
	}
	clientState.access.RLock()
	original, loaded := clientState.originals[redirectAddress]
	if !loaded {
		clientState.access.RUnlock()
		return udpSessionKey{}, sharedUDPOriginalDestination{}, false, false
	}
	binding, bindingLoaded := clientState.bindings[original.original.Destination]
	bindingReady := bindingLoaded &&
		binding.address == redirectAddress &&
		binding.connected == original.original.ConnectedUDP
	clientState.access.RUnlock()
	return clientReference.key, original, bindingReady, true
}

func (t *sharedUDPClientTable) setBinding(
	key udpSessionKey,
	destination netip.AddrPort,
	redirectAddress netip.Addr,
	connected bool,
) []netip.Addr {
	releases, _ := t.setBindingState(
		key,
		redirectAddress,
		sharedUDPRedirectReference{client: key.Source, address: redirectAddress},
		sharedUDPOriginalDestination{
			original: ECommon.OriginalDestination{
				Destination:  destination,
				ConnectedUDP: connected,
			},
		},
	)
	addresses := make([]netip.Addr, 0, len(releases))
	for _, release := range releases {
		addresses = append(addresses, release.reference.address)
	}
	return addresses
}

func (t *sharedUDPClientTable) setSharedBinding(
	key udpSessionKey,
	original ECommon.OriginalDestination,
	redirectAddress netip.Addr,
	flow *ECommon.SharedPacketRewriteFlowHandle,
) ([]sharedUDPRedirectRelease, bool) {
	return t.setBindingState(
		key,
		redirectAddress,
		sharedUDPRedirectReference{client: key.Source, address: redirectAddress},
		sharedUDPOriginalDestination{
			original:   original,
			sharedFlow: flow,
		},
	)
}

func (t *sharedUDPClientTable) setReplyBinding(
	key udpSessionKey,
	expectedState *sharedUDPClientState,
	destination netip.AddrPort,
	redirectAddress netip.Addr,
) ([]netip.Addr, bool) {
	releases, installed := t.setExistingBindingState(
		key,
		expectedState,
		redirectAddress,
		sharedUDPRedirectReference{client: key.Source, address: redirectAddress},
		sharedUDPOriginalDestination{
			original:   ECommon.OriginalDestination{Destination: destination},
			replyAlias: true,
		},
	)
	addresses := make([]netip.Addr, 0, len(releases))
	for _, release := range releases {
		addresses = append(addresses, release.reference.address)
	}
	return addresses, installed
}

func (t *sharedUDPClientTable) setSharedReplyBinding(
	key udpSessionKey,
	expectedState *sharedUDPClientState,
	original ECommon.OriginalDestination,
	redirectAddress netip.Addr,
	flow *ECommon.SharedPacketRewriteFlowHandle,
) ([]sharedUDPRedirectRelease, bool) {
	return t.setExistingBindingState(
		key,
		expectedState,
		redirectAddress,
		sharedUDPRedirectReference{client: key.Source, address: redirectAddress},
		sharedUDPOriginalDestination{original: original, sharedFlow: flow, replyAlias: true},
	)
}

func (t *sharedUDPClientTable) setExistingBindingState(
	key udpSessionKey,
	expectedState *sharedUDPClientState,
	redirectAddress netip.Addr,
	reference sharedUDPRedirectReference,
	original sharedUDPOriginalDestination,
) ([]sharedUDPRedirectRelease, bool) {
	var released []sharedUDPRedirectRelease
	var installed bool
	current := t.sessions.withCurrent(key, expectedState, func() bool {
		released, installed = t.setClientBinding(key, expectedState, redirectAddress, reference, original)
		return true
	})
	if !current {
		return nil, false
	}
	return released, installed
}

func (t *sharedUDPClientTable) setBindingState(
	key udpSessionKey,
	redirectAddress netip.Addr,
	reference sharedUDPRedirectReference,
	original sharedUDPOriginalDestination,
) ([]sharedUDPRedirectRelease, bool) {
	var released []sharedUDPRedirectRelease
	var installed bool
	t.sessions.apply(key, newSharedUDPClientState, func(clientState *sharedUDPClientState) {
		released, installed = t.setClientBinding(key, clientState, redirectAddress, reference, original)
	})
	return released, installed
}

func (t *sharedUDPClientTable) setClientBinding(
	key udpSessionKey,
	clientState *sharedUDPClientState,
	redirectAddress netip.Addr,
	reference sharedUDPRedirectReference,
	original sharedUDPOriginalDestination,
) ([]sharedUDPRedirectRelease, bool) {
	destination := original.original.Destination
	connected := original.original.ConnectedUDP
	clientState.access.RLock()
	current, loaded := clientState.bindings[destination]
	clientState.access.RUnlock()
	if loaded && current.address == redirectAddress && current.connected == connected &&
		current.replyAlias == original.replyAlias {
		return nil, false
	}

	clientState.access.Lock()
	defer clientState.access.Unlock()
	current, loaded = clientState.bindings[destination]
	if loaded && current.address == redirectAddress && current.connected == connected &&
		current.replyAlias == original.replyAlias {
		return nil, false
	}
	if original.replyAlias && (!loaded || !current.replyAlias) && clientState.replyAliasCount >= sharedUDPReplyAliasLimit {
		return nil, false
	}
	clientState.originals[redirectAddress] = original
	if len(original.original.SourceMAC) != 0 {
		clientState.sourceMAC = append(clientState.sourceMAC[:0], original.original.SourceMAC...)
	}
	binding := sharedUDPRedirectBinding{
		address:    redirectAddress,
		packetInfo: sourcePacketInfo(redirectAddress),
		connected:  connected,
		reference:  reference,
		sharedFlow: original.sharedFlow,
		replyAlias: original.replyAlias,
	}
	clientState.bindings[destination] = binding
	if original.replyAlias && (!loaded || !current.replyAlias) {
		clientState.replyAliasCount++
	} else if !original.replyAlias && loaded && current.replyAlias {
		clientState.replyAliasCount--
	}
	if clientState.connected && clientState.connectedDestination == destination {
		connectedBinding := binding
		clientState.connectedBinding.Store(&connectedBinding)
	}
	oldAddressUnused := false
	if loaded && current.address != redirectAddress {
		oldAddressUnused = clientState.deleteUnusedOriginalLocked(current.address)
	}

	t.redirectAccess.Lock()
	defer t.redirectAccess.Unlock()
	if t.redirectSessions == nil {
		t.redirectSessions = make(map[sharedUDPRedirectReference]sharedUDPClientReference)
	}
	t.redirectSessions[reference] = sharedUDPClientReference{key: key, state: clientState}
	if oldAddressUnused {
		oldReference := sharedUDPRedirectReference{client: key.Source, address: current.address}
		if old := t.redirectSessions[oldReference]; old.key == key && old.state == clientState {
			delete(t.redirectSessions, oldReference)
		}
	}
	if !connected {
		t.retainRedirectLocked(reference)
	}
	if loaded && !current.connected && t.releaseRedirectLocked(current.reference) {
		return []sharedUDPRedirectRelease{{
			reference:  current.reference,
			sharedFlow: current.sharedFlow,
		}}, true
	}
	return nil, true
}

func (s *sharedUDPClientState) deleteUnusedOriginalLocked(address netip.Addr) bool {
	for _, binding := range s.bindings {
		if binding.address == address {
			return false
		}
	}
	delete(s.originals, address)
	return true
}

func (t *sharedUDPClientTable) delete(key udpSessionKey, expectedState *sharedUDPClientState) []netip.Addr {
	releases := t.deleteClient(key, expectedState)
	addresses := make([]netip.Addr, 0, len(releases))
	for _, release := range releases {
		addresses = append(addresses, release.reference.address)
	}
	return addresses
}

func (t *sharedUDPClientTable) deleteShared(key udpSessionKey, expectedState *sharedUDPClientState) []sharedUDPRedirectRelease {
	return t.deleteClient(key, expectedState)
}

func (t *sharedUDPClientTable) deleteClient(key udpSessionKey, expectedState *sharedUDPClientState) []sharedUDPRedirectRelease {
	var released []sharedUDPRedirectRelease
	t.sessions.remove(key, expectedState, func() {
		released = t.retireClient(key, expectedState)
	})
	return released
}

func (t *sharedUDPClientTable) retireClient(key udpSessionKey, expectedState *sharedUDPClientState) []sharedUDPRedirectRelease {
	expectedState.access.Lock()
	defer expectedState.access.Unlock()
	t.redirectAccess.Lock()
	defer t.redirectAccess.Unlock()
	for address := range expectedState.originals {
		reference := sharedUDPRedirectReference{client: key.Source, address: address}
		if current := t.redirectSessions[reference]; current.key == key && current.state == expectedState {
			delete(t.redirectSessions, reference)
		}
	}
	var released []sharedUDPRedirectRelease
	for _, binding := range expectedState.bindings {
		if !binding.connected && t.releaseRedirectLocked(binding.reference) {
			released = append(released, sharedUDPRedirectRelease{
				reference:  binding.reference,
				sharedFlow: binding.sharedFlow,
			})
		}
	}
	clear(expectedState.bindings)
	clear(expectedState.originals)
	expectedState.replyAliasCount = 0
	expectedState.connectedBinding.Store(nil)
	return released
}

func (t *sharedUDPClientTable) retainRedirectLocked(reference sharedUDPRedirectReference) {
	if t.redirectReferences == nil {
		t.redirectReferences = make(map[sharedUDPRedirectReference]uint32)
	}
	t.redirectReferences[reference]++
}

func (t *sharedUDPClientTable) releaseRedirectLocked(reference sharedUDPRedirectReference) bool {
	references := t.redirectReferences[reference]
	if references > 1 {
		t.redirectReferences[reference] = references - 1
		return false
	}
	if references == 1 {
		delete(t.redirectReferences, reference)
		return true
	}
	return false
}

func (s *sharedUDPClientState) redirectBinding(destination netip.AddrPort) (sharedUDPRedirectBinding, bool) {
	if binding := s.connectedBinding.Load(); binding != nil {
		return *binding, true
	}
	s.access.RLock()
	if s.connected {
		destination = s.connectedDestination
	}
	binding, loaded := s.bindings[destination]
	s.access.RUnlock()
	return binding, loaded
}

func (s *sharedUDPClientState) replyTemplate(destination netip.AddrPort, shared bool) (sharedUDPRedirectBinding, bool) {
	s.access.RLock()
	defer s.access.RUnlock()
	if s.replyAliasCount >= sharedUDPReplyAliasLimit {
		return sharedUDPRedirectBinding{}, false
	}
	for _, binding := range s.bindings {
		if binding.address.Is4() == destination.Addr().Is4() && (!shared || binding.sharedFlow != nil) {
			return binding, true
		}
	}
	return sharedUDPRedirectBinding{}, false
}

func (s *sharedUDPClientState) sourceMACAddress() net.HardwareAddr {
	s.access.RLock()
	defer s.access.RUnlock()
	return append(net.HardwareAddr(nil), s.sourceMAC...)
}

func (s *sharedUDPClientState) setConnected(connected bool, destination netip.AddrPort) {
	s.access.Lock()
	s.connected = connected
	if connected {
		s.connectedDestination = destination
		if binding, loaded := s.bindings[destination]; loaded {
			connectedBinding := binding
			s.connectedBinding.Store(&connectedBinding)
		} else {
			s.connectedBinding.Store(nil)
		}
	} else {
		s.connectedDestination = netip.AddrPort{}
		s.connectedBinding.Store(nil)
	}
	s.access.Unlock()
}

func (s *sharedUDPClientState) isConnected() bool {
	s.access.RLock()
	connected := s.connected
	s.access.RUnlock()
	return connected
}
