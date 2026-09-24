//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/udpgso"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

func tailcatUDPDialerOptions(udpGSO *bool) *option.DialerOptions {
	if udpGSO == nil {
		return nil
	}
	return &option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{
			UDPGSO: udpGSO,
		},
	}
}

func newEnvironment(ctx context.Context, logger logger.ContextLogger, derpDialer N.Dialer, queryOptions adapter.DNSQueryOptions, wireGuardOptions *option.DialerOptions) (tailscale.Environment, error) {
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	if platformInterface != nil && platformInterface.UsePlatformNetworkInterfaces() {
		err := networkManager.UpdateInterfaces()
		if err != nil {
			return tailscale.Environment{}, err
		}
	}
	directDialer, err := dialer.NewDefault(ctx, option.DialerOptions{})
	if err != nil {
		return tailscale.Environment{}, err
	}
	if derpDialer == nil {
		derpDialer = directDialer
	}
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	udpDialer := directDialer
	var udpDetour N.Dialer
	if wireGuardOptions != nil {
		if wireGuardOptions.Detour.Tag == "" {
			udpDialer, err = dialer.NewDefault(ctx, *wireGuardOptions)
		} else {
			udpDetour, err = dialer.NewWithOptions(dialer.Options{
				Context: ctx,
				Options: *wireGuardOptions,
			})
			if err == nil && udpgso.Disabled(wireGuardOptions.UDPGSO) {
				udpDetour = &gsoDisabledDialer{Dialer: udpDetour}
			}
		}
		if err != nil {
			return tailscale.Environment{}, E.Cause(err, "create WireGuard dialer")
		}
	}
	return tailscale.Environment{
		Logger:       logger,
		DERPDialer:   derpDialer,
		DirectDialer: directDialer,
		Lookup: func(ctx context.Context, domain string) ([]netip.Addr, error) {
			return dnsRouter.Lookup(ctx, domain, queryOptions)
		},
		TLSConfig: &tls.Config{
			RootCAs: adapter.RootPoolFromContext(ctx),
			Time:    ntp.TimeFuncFromContext(ctx),
		},
		ListenPacket: func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
			return udpDialer.ListenUDP(ctx, logger, network, address)
		},
		UDPListener:     udpDialer,
		UDPDetour:       udpDetour,
		InterfaceFinder: networkManager.InterfaceFinder(),
	}, nil
}

type loggingDialer struct {
	N.Dialer
	logger logger.ContextLogger
}

func (d *loggingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		d.logger.InfoContext(ctx, "output connection to ", destination)
	case N.NetworkUDP:
		d.logger.InfoContext(ctx, "output packet connection to ", destination)
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

type gsoDisabledDialer struct {
	N.Dialer
}

func (d *gsoDisabledDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return wrapGSODisabledPacketConn(conn), nil
}

func (d *gsoDisabledDialer) Upstream() any {
	return d.Dialer
}

func (d *gsoDisabledDialer) DisableGSO() bool {
	return true
}

func wrapGSODisabledPacketConn(conn net.PacketConn) net.PacketConn {
	wrapped := &gsoDisabledPacketConn{NetPacketConn: bufio.NewPacketConn(conn)}
	if rawConn := findReplaceableSyscallConn(wrapped.NetPacketConn); rawConn != nil {
		return &gsoDisabledSyscallPacketConn{
			gsoDisabledPacketConn: wrapped,
			rawConn:               rawConn,
		}
	}
	return wrapped
}

func findReplaceableSyscallConn(curr any) syscall.RawConn {
	for curr != nil {
		if sc, ok := curr.(syscall.Conn); ok {
			if rawConn, err := sc.SyscallConn(); err == nil && rawConn != nil {
				return rawConn
			}
		}
		u, ok := curr.(N.WriterWithUpstream)
		if !ok || !u.WriterReplaceable() {
			return nil
		}
		if wu, ok := curr.(N.WithUpstreamWriter); ok {
			if upstream := wu.UpstreamWriter(); upstream != nil {
				curr = upstream
				continue
			}
		}
		if cu, ok := curr.(common.WithUpstream); ok {
			curr = cu.Upstream()
			continue
		}
		return nil
	}
	return nil
}

type gsoDisabledPacketConn struct {
	N.NetPacketConn
}

func (c *gsoDisabledPacketConn) DisableGSO() bool {
	return true
}

func (c *gsoDisabledPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *gsoDisabledPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *gsoDisabledPacketConn) WriterReplaceable() bool {
	return false
}

type gsoDisabledSyscallPacketConn struct {
	*gsoDisabledPacketConn
	rawConn syscall.RawConn
}

func (c *gsoDisabledSyscallPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (d *loggingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.logger.InfoContext(ctx, "output packet connection")
	return d.Dialer.ListenPacket(ctx, destination)
}
