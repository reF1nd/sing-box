package adapter

import (
	"context"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type Endpoint interface {
	Outbound
	Lifecycle
	IsEndpoint()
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
