//go:build with_ebpf && (linux || android)

package ebpf

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var errTCUDPSessionClosed = E.New("TC UDP session is closed")

const (
	udpClientShardCount = udpSessionShardCount
	udpReplyAliasLimit  = 64
)

type udpClientTable struct {
	sessions         udpSessionRegistry[*udpClientState]
	redirectAccess   sync.RWMutex
	redirectSessions map[udpRedirectSessionKey]udpClientReference
}

type udpClientReference struct {
	key   udpSessionKey
	state *udpClientState
}

type udpRedirectSessionKey struct {
	client  netip.AddrPort
	address netip.Addr
}

type udpSessionScope uint8

const (
	udpSessionScopeLocalCgroup udpSessionScope = iota + 1
	udpSessionScopeLocalTC
	udpSessionScopeSharedTC
	udpSessionScopeSharedRewrite
)

// udpSessionKey keeps kernel identities which are stronger than the source
// address in the userspace association key. Source alone is ambiguous for
// SO_REUSEPORT sockets and when the same downstream address appears on more
// than one ingress interface.
type udpSessionKey struct {
	Source         netip.AddrPort
	Scope          udpSessionScope
	SocketCookie   uint64
	InterfaceIndex uint32
}

type udpNATContextKey struct{}

func udpSessionKeyFromContext(ctx context.Context) (udpSessionKey, bool) {
	key, loaded := ctx.Value(udpNATContextKey{}).(udpSessionKey)
	return key, loaded
}

type udpClientState struct {
	access          sync.RWMutex
	sourceMAC       net.HardwareAddr
	socketCookie    uint64
	bindings        inlineMap[netip.AddrPort, udpRedirectBinding]
	replyAliasCount uint16
	closed          bool
	natOwned        bool
	cgroupDataPlane bool
	cgroupOriginals inlineMap[netip.Addr, commonEBPF.OriginalDestination]
}

type udpRedirectBinding struct {
	replyAlias                    bool
	redirectAddress               netip.Addr
	packetInfo                    []byte
	connected                     bool
	tcAssignmentKeyInterfaceIndex uint32
	tcAssignmentKeyValid          bool
	tcAssignment                  commonEBPF.TCAssignment
	tcReturn                      commonEBPF.TCReturnHandle
}

type tcAssignmentCleanup struct {
	destination       netip.AddrPort
	keyInterfaceIndex uint32
	assignment        commonEBPF.TCAssignment
}

type udpSessionCleanup struct {
	cgroupRedirects []netip.Addr
	tcAssignments   []tcAssignmentCleanup
	tcReturns       []commonEBPF.TCReturnHandle
}

func (t *udpClientTable) load(key udpSessionKey) (*udpClientState, bool) {
	return t.sessions.load(key)
}

func (t *udpClientTable) loadOrCreate(key udpSessionKey) *udpClientState {
	return t.sessions.loadOrCreate(key, newUDPClientState)
}

func newUDPClientState() *udpClientState {
	return new(udpClientState)
}

func (t *udpClientTable) cachedCgroupOriginal(client netip.AddrPort, redirectAddress netip.Addr) (udpSessionKey, commonEBPF.OriginalDestination, bool) {
	lookupKey := udpRedirectSessionKey{client: client, address: redirectAddress}
	t.redirectAccess.RLock()
	reference, loaded := t.redirectSessions[lookupKey]
	t.redirectAccess.RUnlock()
	if !loaded {
		return udpSessionKey{}, commonEBPF.OriginalDestination{}, false
	}
	state, loaded := t.load(reference.key)
	if !loaded || state != reference.state {
		return udpSessionKey{}, commonEBPF.OriginalDestination{}, false
	}
	state.access.RLock()
	original, loaded := state.cgroupOriginals.get(redirectAddress)
	state.access.RUnlock()
	return reference.key, original, loaded
}

func (t *udpClientTable) setCgroupBinding(key udpSessionKey, original commonEBPF.OriginalDestination, redirectAddress netip.Addr) {
	state := t.loadOrCreate(key)
	state.access.Lock()
	state.cgroupOriginals.set(redirectAddress, original)
	state.socketCookie = original.SocketCookie
	state.cgroupDataPlane = true
	state.bindings.set(original.Destination, udpRedirectBinding{
		redirectAddress: redirectAddress,
		packetInfo:      sourcePacketInfo(redirectAddress),
		connected:       original.ConnectedUDP,
	})
	state.access.Unlock()
	t.redirectAccess.Lock()
	if t.redirectSessions == nil {
		t.redirectSessions = make(map[udpRedirectSessionKey]udpClientReference)
	}
	t.redirectSessions[udpRedirectSessionKey{client: key.Source, address: redirectAddress}] = udpClientReference{key: key, state: state}
	t.redirectAccess.Unlock()
}

func (t *udpClientTable) setCgroupReplyBinding(key udpSessionKey, expected *udpClientState, destination netip.AddrPort, redirectAddress netip.Addr) bool {
	return t.sessions.withCurrent(key, expected, func() bool {
		expected.access.Lock()
		defer expected.access.Unlock()
		if expected.closed || expected.replyAliasCount >= udpReplyAliasLimit {
			return false
		}
		expected.cgroupOriginals.set(redirectAddress, commonEBPF.OriginalDestination{Destination: destination})
		expected.cgroupDataPlane = true
		expected.bindings.set(destination, udpRedirectBinding{
			replyAlias:      true,
			redirectAddress: redirectAddress,
			packetInfo:      sourcePacketInfo(redirectAddress),
		})
		expected.replyAliasCount++
		t.redirectAccess.Lock()
		if t.redirectSessions == nil {
			t.redirectSessions = make(map[udpRedirectSessionKey]udpClientReference)
		}
		t.redirectSessions[udpRedirectSessionKey{client: key.Source, address: redirectAddress}] = udpClientReference{key: key, state: expected}
		t.redirectAccess.Unlock()
		return true
	})
}

func (t *udpClientTable) clientShard(key udpSessionKey) *udpSessionShard[*udpClientState] {
	return t.sessions.shard(key)
}

// claimNATState gives a new NAT connection an independent state generation.
// Cache eviction and handler close are asynchronous relative to the next
// packet, so reusing the previous pointer would let old cleanup erase the new
// session's bindings. The old pointer remains addressable by its cleanup,
// while the shard now points at the new generation.
func (t *udpClientTable) claimNATState(key udpSessionKey) *udpClientState {
	return t.sessions.claim(key, func() *udpClientState {
		state := newUDPClientState()
		state.natOwned = true
		return state
	}, func(state *udpClientState) (*udpClientState, bool) {
		state.access.Lock()
		owned := state.natOwned && !state.closed
		if !owned {
			state.natOwned = true
			state.access.Unlock()
			return state, false
		}
		newState := &udpClientState{
			natOwned:        true,
			sourceMAC:       append(net.HardwareAddr(nil), state.sourceMAC...),
			socketCookie:    state.socketCookie,
			bindings:        state.bindings,
			replyAliasCount: state.replyAliasCount,
			cgroupDataPlane: state.cgroupDataPlane,
			cgroupOriginals: state.cgroupOriginals,
		}
		state.closed = true
		state.bindings.clear()
		state.cgroupOriginals.clear()
		state.replyAliasCount = 0
		state.access.Unlock()
		return newState, true
	}, func(state, newState *udpClientState) {
		t.redirectAccess.Lock()
		for redirectKey, reference := range t.redirectSessions {
			if reference.key == key && reference.state == state {
				t.redirectSessions[redirectKey] = udpClientReference{key: key, state: newState}
			}
		}
		t.redirectAccess.Unlock()
	})
}

// shardIndexForAddrPort distributes addr:port pairs across shardCount (a
// power of two) shards by hashing every address byte together with the
// port, not the port alone. A port-only key collapses onto a single shard
// whenever many distinct addresses happen to share one port -- exactly the
// common case for both callers of this function: UDP destinations
// overwhelmingly cluster on a handful of well-known ports (443, 53, ...)
// while varying in address, and independent client hosts can coincidentally
// reuse the same ephemeral source port for unrelated connections.
//
// This is a statistical improvement over the port-only key for realistic,
// naturally-varying traffic (see the package's shard-distribution tests),
// not a guarantee of even placement for every possible input set: FNV-1a is
// not a cryptographic hash, so a party able to choose destination addresses
// specifically to collide under it could still concentrate them onto one
// shard. This function only changes how inputs are distributed across
// shards. Reply socket capacity is global, independent of shard distribution.
func shardIndexForAddrPort(addrPort netip.AddrPort, shardCount int) int {
	const offset64 = 14695981039346656037
	const prime64 = 1099511628211
	hash := uint64(offset64)
	for _, b := range addrPort.Addr().As16() {
		hash ^= uint64(b)
		hash *= prime64
	}
	port := addrPort.Port()
	hash ^= uint64(port)
	hash *= prime64
	hash ^= uint64(port >> 8)
	hash *= prime64
	return int(hash & uint64(shardCount-1))
}

// count reports the number of tracked UDP clients, for diagnostics. It locks
// each shard in turn rather than all at once, so this is a point-in-time
// estimate under concurrent traffic, not a value consistent with any single
// instant -- adequate for a diagnostics counter, not for anything that would
// act on the exact number.
func (t *udpClientTable) count() int {
	return t.sessions.count()
}

func (t *udpClientTable) setDirectBinding(
	key udpSessionKey,
	destination netip.AddrPort,
	sourceMAC net.HardwareAddr,
	socketCookie uint64,
) {
	state := t.loadOrCreate(key)
	state.access.Lock()
	defer state.access.Unlock()
	if len(sourceMAC) > 0 {
		state.sourceMAC = append(state.sourceMAC[:0], sourceMAC...)
	}
	state.socketCookie = socketCookie
	state.bindings.set(destination, udpRedirectBinding{})
}

// Match the current publication, including its owner and network generation.
// A kernel activity refresh changes only LastSeenNS. The route may already
// have been released when the tuple is reused, so always check the live state.
func (b *udpRedirectBinding) matchesTCAssignment(index uint32, assignment commonEBPF.TCAssignment) bool {
	if b.replyAlias || !b.tcAssignmentKeyValid || b.tcAssignmentKeyInterfaceIndex != index {
		return false
	}
	current := b.tcAssignment
	current.LastSeenNS, assignment.LastSeenNS = 0, 0
	return current == assignment
}

// Serialize binding replacement with close, NAT ownership transfer and reply
// alias creation. Interleaved flows reuse their existing pin without taking
// a second table lock or publishing the same binding again.
func (s *udpClientState) bindTCAssignment(
	backend *commonEBPF.TCBackend,
	client, destination netip.AddrPort,
	index uint32,
	assignment commonEBPF.TCAssignment,
) error {
	s.access.RLock()
	previous, found := s.bindings.get(destination)
	hit := !s.closed && found && previous.tcReturn.IsValid() && previous.matchesTCAssignment(index, assignment)
	if hit && assignment.Path == commonEBPF.TCPathShared && assignment.SourceMACValid != 0 {
		hit = bytes.Equal(s.sourceMAC, assignment.SourceMAC[:])
	}
	s.access.RUnlock()
	if hit {
		return nil
	}
	return s.replaceTCAssignment(backend, client, destination, index, assignment)
}

func (t *udpClientTable) bindTCAssignment(
	key udpSessionKey,
	backend *commonEBPF.TCBackend,
	client, destination netip.AddrPort,
	index uint32,
	assignment commonEBPF.TCAssignment,
) error {
	for range 2 {
		state := t.loadOrCreate(key)
		err := state.bindTCAssignment(backend, client, destination, index, assignment)
		if err == nil {
			return nil
		}
		if errors.Is(err, errTCUDPSessionClosed) {
			continue
		}
		t.deleteIfUnownedEmpty(key, state)
		return err
	}
	return errTCUDPSessionClosed
}

func (t *udpClientTable) deleteIfUnownedEmpty(key udpSessionKey, expected *udpClientState) {
	shard := t.clientShard(key)
	shard.access.Lock()
	defer shard.access.Unlock()
	if shard.sessions[key] != expected {
		return
	}
	expected.access.Lock()
	defer expected.access.Unlock()
	if expected.natOwned || expected.closed || expected.bindings.len() != 0 || expected.cgroupOriginals.len() != 0 {
		return
	}
	expected.closed = true
	delete(shard.sessions, key)
}

func (s *udpClientState) replaceTCAssignment(
	backend *commonEBPF.TCBackend,
	client, destination netip.AddrPort,
	index uint32,
	assignment commonEBPF.TCAssignment,
) error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return errTCUDPSessionClosed
	}
	previous, _ := s.bindings.get(destination)
	if previous.tcReturn.IsValid() && previous.matchesTCAssignment(index, assignment) {
		if assignment.Path == commonEBPF.TCPathShared && assignment.SourceMACValid != 0 {
			s.sourceMAC = append(s.sourceMAC[:0], assignment.SourceMAC[:]...)
		}
		return nil
	}
	// A delayed batch must not overwrite a newer publication. Generations
	// are opaque, so only resolve conflicts against the authoritative map.
	if previous.tcAssignmentKeyValid {
		current, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, client, destination, index, false)
		if err != nil {
			return err
		}
		current.LastSeenNS = assignment.LastSeenNS
		if current != assignment {
			return commonEBPF.ErrTCAssignmentStale
		}
	}
	handle, err := backend.AcquireReturnRoute(commonEBPF.ProtocolUDP, client, destination)
	if err != nil {
		return err
	}
	// Acquire first. A republished assignment may still use the same route.
	previous.tcReturn.Release()
	if previous.replyAlias {
		s.replyAliasCount--
	}
	if assignment.Path == commonEBPF.TCPathShared && assignment.SourceMACValid != 0 {
		s.sourceMAC = append(s.sourceMAC[:0], assignment.SourceMAC[:]...)
	}
	s.socketCookie = assignment.SocketCookie
	s.bindings.set(destination, udpRedirectBinding{
		tcReturn:                      handle,
		tcAssignmentKeyInterfaceIndex: index,
		tcAssignmentKeyValid:          true,
		tcAssignment:                  assignment,
	})
	return nil
}

func (t *udpClientTable) setDirectReplyBinding(
	key udpSessionKey,
	expected *udpClientState,
	destination netip.AddrPort,
) bool {
	return t.sessions.withCurrent(key, expected, func() bool {
		expected.access.Lock()
		defer expected.access.Unlock()
		if expected.closed {
			return false
		}
		if _, loaded := expected.bindings.get(destination); loaded {
			return true
		}
		if expected.replyAliasCount >= udpReplyAliasLimit {
			return false
		}
		expected.bindings.set(destination, udpRedirectBinding{replyAlias: true})
		expected.replyAliasCount++
		return true
	})
}

func (t *udpClientTable) delete(key udpSessionKey, expected *udpClientState) []netip.Addr {
	return t.deleteWithCleanup(key, expected).cgroupRedirects
}

func (t *udpClientTable) deleteWithCleanup(key udpSessionKey, expected *udpClientState) udpSessionCleanup {
	var cleanup udpSessionCleanup
	t.sessions.remove(key, expected, func() {
		cleanup = t.retireState(key, expected)
	})
	return cleanup
}

func (t *udpClientTable) retireState(key udpSessionKey, expected *udpClientState) udpSessionCleanup {
	expected.access.Lock()
	redirects := make([]netip.Addr, 0, expected.cgroupOriginals.len())
	for address := range expected.cgroupOriginals.all() {
		redirects = append(redirects, address)
	}
	assignments := make([]tcAssignmentCleanup, 0, expected.bindings.len())
	var returns []commonEBPF.TCReturnHandle
	for destination, binding := range expected.bindings.all() {
		if binding.tcReturn.IsValid() {
			returns = append(returns, binding.tcReturn)
		}
		if binding.tcAssignmentKeyValid {
			assignments = append(assignments, tcAssignmentCleanup{
				destination:       destination,
				keyInterfaceIndex: binding.tcAssignmentKeyInterfaceIndex,
				assignment:        binding.tcAssignment,
			})
		}
	}
	expected.closed = true
	expected.bindings.clear()
	expected.cgroupOriginals.clear()
	expected.cgroupDataPlane = false
	expected.replyAliasCount = 0
	expected.access.Unlock()
	t.redirectAccess.Lock()
	for _, address := range redirects {
		lookupKey := udpRedirectSessionKey{client: key.Source, address: address}
		if reference := t.redirectSessions[lookupKey]; reference.key == key && reference.state == expected {
			delete(t.redirectSessions, lookupKey)
		}
	}
	t.redirectAccess.Unlock()
	return udpSessionCleanup{cgroupRedirects: redirects, tcAssignments: assignments, tcReturns: returns}
}

func (s *udpClientState) retainTCReplyReturn(backend *commonEBPF.TCBackend, destination netip.AddrPort) error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return E.New("TC UDP session is closed")
	}
	binding, loaded := s.bindings.get(destination)
	if !loaded {
		return E.New("TC UDP reply binding is missing")
	}
	if binding.tcReturn.IsValid() {
		return nil
	}
	for originalDestination, original := range s.bindings.all() {
		if originalDestination.Addr().Is4() != destination.Addr().Is4() || !original.tcReturn.IsValid() {
			continue
		}
		handle, err := backend.AcquireReplyRoute(original.tcReturn, destination)
		if err != nil {
			return err
		}
		binding.tcReturn = handle
		s.bindings.set(destination, binding)
		return nil
	}
	return E.New("TC UDP reply has no retained return route")
}

func (s *udpClientState) isCgroupDataPlane() bool {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.cgroupDataPlane
}

func sourcePacketInfo(address netip.Addr) []byte {
	if address.Is4() {
		return (&ipv4.ControlMessage{Src: net.IP(address.AsSlice())}).Marshal()
	}
	return (&ipv6.ControlMessage{Src: net.IP(address.AsSlice())}).Marshal()
}

func (s *udpClientState) redirectBinding(destination netip.AddrPort) (udpRedirectBinding, bool) {
	s.access.RLock()
	binding, loaded := s.bindings.get(destination)
	s.access.RUnlock()
	return binding, loaded
}

func (s *udpClientState) hasAddressFamily(ipv4 bool) bool {
	s.access.RLock()
	defer s.access.RUnlock()
	if s.replyAliasCount >= udpReplyAliasLimit {
		return false
	}
	for destination := range s.bindings.all() {
		if destination.Addr().Is4() == ipv4 {
			return true
		}
	}
	return false
}

func (s *udpClientState) sourceMACAddress() net.HardwareAddr {
	s.access.RLock()
	defer s.access.RUnlock()
	return append(net.HardwareAddr(nil), s.sourceMAC...)
}

func (s *udpClientState) processSocketCookie() uint64 {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.socketCookie
}
