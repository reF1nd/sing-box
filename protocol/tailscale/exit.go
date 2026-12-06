//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

var _ adapter.ParameterizedOutbound = (*Endpoint)(nil)

func (t *Endpoint) DeriveOutbound(parameters json.RawMessage) (adapter.Outbound, error) {
	return device.NewExitNodeOutbound(t.ctx, t, parameters, t.innerDNSQueryOptions, t.client.NewExitNodeDialer, func(ctx context.Context) error {
		return t.waitReady(ctx, M.Socksaddr{}, false)
	})
}

func (t *Endpoint) newExitNodeStack(addresses []netip.Prefix, write func([]*buf.Buffer)) (tailscale.ExitNodeStack, error) {
	options := t.deviceOptions
	options.Handler = nil
	options.Configuration.Address = addresses
	options.MemoryPressure = oomkiller.MemoryPressure(t.ctx)
	return device.NewPeerStack(t.device, options, write)
}
