//go:build !with_ebpf || (!linux && !android)

package listener

import (
	"context"
	"net"
)

func registerEBPFSelfBypassUDP(_ context.Context, _ *net.UDPConn) (func(), error) {
	return nil, nil
}
