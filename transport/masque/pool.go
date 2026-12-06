package masque

import (
	"net/netip"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

type addressPool struct {
	access       sync.Mutex
	prefix       netip.Prefix
	self         netip.Addr
	last         netip.Addr
	next         netip.Addr
	userReserved map[netip.Addr]string
	allocated    map[netip.Addr]*serverSession
}

func newAddressPool(address netip.Prefix) *addressPool {
	prefix := address.Masked()
	return &addressPool{
		prefix:       prefix,
		self:         address.Addr(),
		last:         netipx.PrefixLastIP(prefix),
		next:         prefix.Addr(),
		userReserved: make(map[netip.Addr]string),
		allocated:    make(map[netip.Addr]*serverSession),
	}
}

func (p *addressPool) usable(address netip.Addr) bool {
	if !p.prefix.Contains(address) {
		return false
	}
	if address == p.self || address == p.prefix.Addr() {
		return false
	}
	return !address.Is4() || address != p.last
}

func (p *addressPool) hasUsableAddress() bool {
	candidate := p.prefix.Addr()
	for {
		if p.usable(candidate) {
			return true
		}
		if candidate == p.last {
			return false
		}
		candidate = candidate.Next()
	}
}

func (p *addressPool) reserve(address netip.Addr, username string) error {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.usable(address) {
		return E.New("reserved address ", address, " for user ", username, " is not assignable in pool ", p.prefix)
	}
	if existingUser, exists := p.userReserved[address]; exists {
		return E.New("reserved address ", address, " for user ", username, " conflicts with user ", existingUser)
	}
	p.userReserved[address] = username
	return nil
}

func (p *addressPool) allocate(owner *serverSession) (netip.Addr, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	start := p.next
	for {
		candidate := p.next
		if candidate == p.last {
			p.next = p.prefix.Addr()
		} else {
			p.next = candidate.Next()
		}
		_, inUse := p.allocated[candidate]
		_, reservedForUser := p.userReserved[candidate]
		if !inUse && !reservedForUser && p.usable(candidate) {
			p.allocated[candidate] = owner
			return candidate, true
		}
		if p.next == start {
			return netip.Addr{}, false
		}
	}
}

func (p *addressPool) allocateReserved(address netip.Addr, username string, owner *serverSession) bool {
	p.access.Lock()
	defer p.access.Unlock()
	if p.userReserved[address] != username {
		return false
	}
	if _, inUse := p.allocated[address]; inUse {
		return false
	}
	p.allocated[address] = owner
	return true
}

func (p *addressPool) allocateSpecificLocked(address netip.Addr, owner *serverSession) (bool, string) {
	if !p.prefix.Contains(address) {
		return false, "outside pool " + p.prefix.String()
	}
	if !p.usable(address) {
		return false, "not assignable in pool " + p.prefix.String()
	}
	if existingUser, reserved := p.userReserved[address]; reserved {
		return false, "reserved for user " + existingUser
	}
	if existingOwner, inUse := p.allocated[address]; inUse && existingOwner != owner {
		return false, "already in use"
	}
	p.allocated[address] = owner
	return true, ""
}

func (p *addressPool) releaseLocked(address netip.Addr, owner *serverSession) {
	if p.allocated[address] == owner {
		delete(p.allocated, address)
	}
}

func (p *addressPool) release(address netip.Addr, owner *serverSession) {
	p.access.Lock()
	defer p.access.Unlock()
	p.releaseLocked(address, owner)
}
