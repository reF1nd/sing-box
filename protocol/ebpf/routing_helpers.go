//go:build with_ebpf && (linux || android)

package ebpf

import (
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// routeMetadata sets the common delivery fields while preserving listener
// metadata. Each path supplies its own process owner, source MAC and UDP state.
func (i *Inbound) routeMetadata(metadata adapter.InboundContext, source, destination M.Socksaddr) adapter.InboundContext {
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	metadata.Source = source
	metadata.Destination = destination
	return metadata
}
