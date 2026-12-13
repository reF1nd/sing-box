package adapter

import (
	"context"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type Endpoint interface {
	Lifecycle
	Type() string
	Tag() string
	Outbound
	IsEndpoint()
}

// EndpointLocalAddresses is a read-only snapshot of an endpoint's active local
// tunnel IP addresses.
type EndpointLocalAddresses struct {
	Addresses  []netip.Addr
	System     bool
	Generation uint64
}

func (a EndpointLocalAddresses) Contains(address netip.Addr) bool {
	if len(a.Addresses) == 0 || !address.IsValid() || address.Zone() != "" {
		return false
	}
	return slices.Contains(a.Addresses, address.Unmap())
}

// LocalAddressEndpoint is an optional interface implemented by endpoints that
// own local tunnel IP addresses and support local self-access short-circuiting.
type LocalAddressEndpoint interface {
	Endpoint
	LocalAddresses() EndpointLocalAddresses
}

// LocalAddressTargetFilter is an optional interface implemented by
// LocalAddressEndpoint implementations that serve an internal service on
// specific local address/port tuples (for example, NetBird's DNS forwarder)
// that must remain on the endpoint's own stack rather than being
// short-circuited to host loopback.
type LocalAddressTargetFilter interface {
	AllowsLocalSelfAccess(network string, destination netip.AddrPort) bool
}

// AllowsLocalSelfAccess reports whether destination on ep is eligible for
// host-local self-access short-circuiting.
func AllowsLocalSelfAccess(ep LocalAddressEndpoint, network string, destination netip.AddrPort) bool {
	if ep == nil || !destination.IsValid() {
		return false
	}
	if filter, ok := ep.(LocalAddressTargetFilter); ok {
		return filter.AllowsLocalSelfAccess(network, destination)
	}
	return true
}

// LocalAddressOwner is an optional interface implemented by derived outbounds
// (such as WireGuard peer, Tailscale exit-node, or NetBird exit-node outbounds)
// that share local tunnel IP ownership with a base LocalAddressEndpoint without
// implementing Endpoint or L3 tun.Port themselves.
type LocalAddressOwner interface {
	LocalAddressEndpoint() LocalAddressEndpoint
}

// ResolveLocalAddressEndpoint returns the owning LocalAddressEndpoint for
// either a primary endpoint or a derived outbound sharing its local addresses.
func ResolveLocalAddressEndpoint(outbound any) (LocalAddressEndpoint, bool) {
	if ep, ok := outbound.(LocalAddressEndpoint); ok {
		return ep, true
	}
	if owner, ok := outbound.(LocalAddressOwner); ok {
		if ep := owner.LocalAddressEndpoint(); ep != nil {
			return ep, true
		}
	}
	return nil, false
}

type OnDemandEndpoint interface {
	Endpoint
	OnDemand() bool
	SetKeepIdleConnections(keep bool)
}

// OnDemandActivityHolder is an optional interface implemented by on-demand
// endpoints to protect multi-step operations (such as URLTest warmup + probe)
// and tracked L3 flows from concurrent idle suspension.
type OnDemandActivityHolder interface {
	AcquireOnDemandActivity(ctx context.Context) (release func(), err error)
	HoldOnDemandActivity() (release func())
}

type EndpointRegistry interface {
	option.EndpointOptionsRegistry
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) (Endpoint, error)
}

type EndpointManager interface {
	Lifecycle
	StartEndpoint(endpoint Endpoint) error
	Endpoints() []Endpoint
	Get(tag string) (Endpoint, bool)
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) error
}

// DynamicEndpointManager supports provider-owned components without allowing
// duplicate tags in the static configuration.
type DynamicEndpointManager interface {
	EndpointManager
	Replace(ctx context.Context, router Router, logger log.ContextLogger, tag string, componentType string, options any) error
	Remove(tag string) error
}
