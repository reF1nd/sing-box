//go:build with_ebpf && (linux || android)

package listener

import (
	"context"
	"net"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

type ebpfSelfBypassRegistryProvider interface {
	EBPFSelfBypassRegistry() commonEBPF.SocketRegistry
}

func registerEBPFSelfBypassUDP(ctx context.Context, conn *net.UDPConn) (func(), error) {
	if ctx == nil || conn == nil {
		return nil, nil
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	provider, ok := networkManager.(ebpfSelfBypassRegistryProvider)
	if !ok {
		return nil, nil
	}
	registry := provider.EBPFSelfBypassRegistry()
	if registry == nil {
		return nil, nil
	}
	if _, err := commonEBPF.RegisterListener(registry, conn); err != nil {
		return nil, err
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil, nil
	}
	return commonEBPF.SocketCleanup(registry, rawConn), nil
}
