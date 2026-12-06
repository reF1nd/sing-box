package masque

import (
	"net/netip"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
)

type addressPool struct {
	access    sync.Mutex
	prefix    netip.Prefix
	usable    *netipx.IPSet
	shared    addressCursor
	users     map[string]*addressCursor
	userSets  map[string]*netipx.IPSet
	reserved  *netipx.IPSet
	allocated map[netip.Addr]*serverSession
}

type addressCursor struct {
	ranges []netipx.IPRange
	index  int
	next   netip.Addr
}

func newAddressPool(address netip.Prefix, userPools map[string][]netip.Prefix, reserved *netipx.IPSet) (*addressPool, error) {
	prefix := address.Masked()
	var builder netipx.IPSetBuilder
	builder.AddPrefix(prefix)
	builder.Remove(address.Addr())
	builder.Remove(prefix.Addr())
	if address.Addr().Is4() {
		builder.Remove(netipx.PrefixLastIP(prefix))
	}
	usable, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	if len(usable.Ranges()) == 0 {
		return nil, E.New("address ", address, " leaves no addresses to assign")
	}
	pool := &addressPool{
		prefix:    prefix,
		usable:    usable,
		users:     make(map[string]*addressCursor),
		userSets:  make(map[string]*netipx.IPSet),
		reserved:  reserved,
		allocated: make(map[netip.Addr]*serverSession),
	}
	for username, prefixes := range userPools {
		var userBuilder netipx.IPSetBuilder
		for _, userPrefix := range prefixes {
			if userPrefix.Addr().Is4() != address.Addr().Is4() {
				continue
			}
			if !usable.OverlapsPrefix(userPrefix) {
				return nil, E.New("address pool ", userPrefix, " for user ", username, " has no usable addresses")
			}
			userBuilder.AddPrefix(userPrefix)
		}
		userBuilder.Intersect(usable)
		userSet, _ := userBuilder.IPSet()
		if ranges := userSet.Ranges(); len(ranges) > 0 {
			pool.users[username] = &addressCursor{ranges: ranges}
			pool.userSets[username] = userSet
		}
	}
	builder.RemoveSet(reserved)
	shared, _ := builder.IPSet()
	pool.shared.ranges = shared.Ranges()
	return pool, nil
}

func (p *addressPool) allocate(username string, owner *serverSession) (netip.Addr, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	cursor := p.users[username]
	if cursor == nil {
		cursor = &p.shared
	}
	if len(cursor.ranges) == 0 {
		return netip.Addr{}, false
	}
	if !cursor.next.IsValid() {
		cursor.next = cursor.ranges[0].From()
	}
	start := cursor.next
	for {
		candidate := cursor.next
		if candidate == cursor.ranges[cursor.index].To() {
			cursor.index = (cursor.index + 1) % len(cursor.ranges)
			cursor.next = cursor.ranges[cursor.index].From()
		} else {
			cursor.next = candidate.Next()
		}
		if _, inUse := p.allocated[candidate]; !inUse {
			p.allocated[candidate] = owner
			return candidate, true
		}
		if cursor.next == start {
			return netip.Addr{}, false
		}
	}
}

func (p *addressPool) allocateSpecificLocked(address netip.Addr, username string, owner *serverSession) (bool, string) {
	if !p.prefix.Contains(address) {
		return false, "outside pool " + p.prefix.String()
	}
	if !p.usable.Contains(address) {
		return false, "not assignable in pool " + p.prefix.String()
	}
	if userSet, hasUserPool := p.userSets[username]; hasUserPool {
		if !userSet.Contains(address) {
			return false, "outside user address pool"
		}
	} else if p.reserved != nil && p.reserved.Contains(address) {
		return false, "reserved for another user"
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
