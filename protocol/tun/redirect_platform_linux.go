//go:build linux

package tun

import (
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

type platformAutoRedirect struct {
	inbound        *Inbound
	redirectServer *tun.RedirectServer
	sessionAccess  sync.Mutex
	session        adapter.AutoRedirectSession
}

func newPlatformAutoRedirect(inbound *Inbound) (tun.AutoRedirect, error) {
	return &platformAutoRedirect{inbound: inbound}, nil
}

func (r *platformAutoRedirect) Start() error {
	handler := (*autoRedirectHandler)(r.inbound)
	listenAddress := netip.IPv4Unspecified()
	if len(r.inbound.tunOptions.Inet6Address) > 0 {
		listenAddress = netip.IPv6Unspecified()
	}
	redirectServer := tun.NewRedirectServer(
		r.inbound.ctx,
		handler,
		r.inbound.logger,
		listenAddress,
		&r.inbound.tunOptions,
		r.inbound.networkManager.InterfaceFinder(),
	)
	if listenAddress.Is6() {
		redirectServer.SetExternalTransparent()
	}
	// Android isolates loopback traffic between users. The root service must
	// create the listener so cloned/work-profile apps can reach it; passing an
	// app-owned socket to root to configure it does not change its identity.
	fd, err := r.inbound.platformInterface.CreateAutoRedirectListener(listenAddress.Is6())
	if err != nil {
		return E.Cause(err, "create redirect listener")
	}
	listener, err := autoRedirectListenerFromFD(fd)
	if err != nil {
		return E.Cause(err, "adopt redirect listener")
	}
	err = redirectServer.StartWithListener(listener)
	if err != nil {
		return E.Cause(err, "start redirect server")
	}
	session, err := r.inbound.platformInterface.CreateAutoRedirect(adapter.AutoRedirectOptions{
		TunOptions:                     &r.inbound.tunOptions,
		TableName:                      "sing-box",
		RedirectPort:                   redirectServer.Port(),
		RedirectListenerFileDescriptor: redirectServer.ListenerFileDescriptor,
		RedirectPacketFileDescriptor:   redirectServer.PacketFileDescriptor,
		RouteAddressSetFileDescriptor:  r.routeAddressSetFileDescriptor,
		Handler:                        handler,
	})
	if err != nil {
		_ = redirectServer.Close()
		return err
	}
	r.redirectServer = redirectServer
	r.sessionAccess.Lock()
	r.session = session
	r.sessionAccess.Unlock()
	return nil
}

// autoRedirectListenerFromFD consumes fd on both success and failure.
func autoRedirectListenerFromFD(fd int) (*net.TCPListener, error) {
	file := os.NewFile(uintptr(fd), "redirect-listener")
	if file == nil {
		return nil, os.ErrInvalid
	}
	defer file.Close()
	// FileListener duplicates fd; the temporary file must still be closed.
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	tcpListener, loaded := listener.(*net.TCPListener)
	if !loaded {
		_ = listener.Close()
		return nil, E.New("redirect listener is not TCP")
	}
	return tcpListener, nil
}

func (r *platformAutoRedirect) routeAddressSetFileDescriptor() (int, error) {
	include, exclude := r.inbound.routeAddressSetPrefixes()
	var pipeFds [2]int
	err := unix.Pipe2(pipeFds[:], unix.O_CLOEXEC)
	if err != nil {
		return 0, E.Cause(err, "create route address set pipe")
	}
	writer := os.NewFile(uintptr(pipeFds[1]), "route-address-set")
	go func() {
		writeErr := srs.WriteRouteAddressSet(writer, include, exclude)
		if writeErr != nil {
			r.inbound.logger.Error("write route address set: ", writeErr)
		}
		_ = writer.Close()
	}()
	return pipeFds[0], nil
}

func (r *platformAutoRedirect) UpdateRouteAddressSet() error {
	r.sessionAccess.Lock()
	session := r.session
	r.sessionAccess.Unlock()
	if session == nil {
		return nil
	}
	return session.UpdateRouteAddressSet()
}

func (r *platformAutoRedirect) Close() error {
	r.sessionAccess.Lock()
	session := r.session
	r.sessionAccess.Unlock()
	return common.Close(common.PtrOrNil(r.redirectServer), session)
}
