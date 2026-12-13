package endpoint

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/adapter"
)

// IsValidLocalAddress reports whether addr is a concrete tunnel IP address
// eligible for endpoint self-access short-circuiting.
func IsValidLocalAddress(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return false
	}
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return false
	}
	return true
}

// BuildLocalAddresses constructs a deduplicated read-only local address
// snapshot from prefix definitions, using only each prefix's own IP address.
func BuildLocalAddresses(prefixes []netip.Prefix, system bool) adapter.EndpointLocalAddresses {
	return BuildLocalAddressesWithGeneration(prefixes, system, 1)
}

// BuildLocalAddressesWithGeneration constructs a deduplicated read-only local
// address snapshot stamped with an ownership generation counter.
func BuildLocalAddressesWithGeneration(prefixes []netip.Prefix, system bool, generation uint64) adapter.EndpointLocalAddresses {
	if len(prefixes) == 0 {
		return adapter.EndpointLocalAddresses{System: system}
	}
	addresses := make([]netip.Addr, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		addr := prefix.Addr()
		if !IsValidLocalAddress(addr) {
			continue
		}
		addr = addr.Unmap()
		if !slices.Contains(addresses, addr) {
			addresses = append(addresses, addr)
		}
	}
	if len(addresses) == 0 {
		return adapter.EndpointLocalAddresses{System: system}
	}
	return adapter.EndpointLocalAddresses{
		Addresses:  addresses,
		System:     system,
		Generation: generation,
	}
}

// BuildLocalAddressesFromAddrs constructs a deduplicated read-only local
// address snapshot from raw IP addresses.
func BuildLocalAddressesFromAddrs(addrs []netip.Addr, system bool) adapter.EndpointLocalAddresses {
	return BuildLocalAddressesFromAddrsWithGeneration(addrs, system, 1)
}

// BuildLocalAddressesFromAddrsWithGeneration constructs a deduplicated
// read-only local address snapshot stamped with an ownership generation counter.
func BuildLocalAddressesFromAddrsWithGeneration(addrs []netip.Addr, system bool, generation uint64) adapter.EndpointLocalAddresses {
	if len(addrs) == 0 {
		return adapter.EndpointLocalAddresses{System: system}
	}
	addresses := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if !IsValidLocalAddress(addr) {
			continue
		}
		addr = addr.Unmap()
		if !slices.Contains(addresses, addr) {
			addresses = append(addresses, addr)
		}
	}
	if len(addresses) == 0 {
		return adapter.EndpointLocalAddresses{System: system}
	}
	return adapter.EndpointLocalAddresses{
		Addresses:  addresses,
		System:     system,
		Generation: generation,
	}
}

func LoopbackAddressFor(address netip.Addr) netip.Addr {
	if address.Unmap().Is4() {
		return netip.AddrFrom4([4]uint8{127, 0, 0, 1})
	}
	return netip.IPv6Loopback()
}
