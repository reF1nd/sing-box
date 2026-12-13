package adapter

import (
	"context"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type Endpoint interface {
	Outbound
	Lifecycle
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

type EndpointRegistry interface {
	option.EndpointOptionsRegistry
	Create(ctx context.Context, router Router, logger log.ContextLogger, tag string, endpointType string, options any) (Endpoint, error)
}
