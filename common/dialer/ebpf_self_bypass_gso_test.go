//go:build with_ebpf && (linux || android)

package dialer

import (
	"context"
	"net"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type gsoSelfBypassRegistry struct {
	needsReg   bool
	needsUnreg bool
	cookie     uint64

	registers           int
	cookieReads         int
	unregisters         int
	unregisteredCookies []uint64
	onUnregister        func(cookie uint64)
}

func (r *gsoSelfBypassRegistry) NeedsUserspaceRegistration() bool { return r.needsReg }
func (r *gsoSelfBypassRegistry) NeedsUserspaceUnregister() bool   { return r.needsUnreg }

func (r *gsoSelfBypassRegistry) RegisterSocket(rawConn syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	r.registers++
	if !r.needsReg {
		return commonEBPF.SocketRegistration{}, nil
	}
	return commonEBPF.SocketRegistration{Cookie: r.cookie}, nil
}

func (r *gsoSelfBypassRegistry) SocketCookie(rawConn syscall.RawConn) (uint64, error) {
	r.cookieReads++
	return r.cookie, nil
}

func (r *gsoSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.unregisters++
	r.unregisteredCookies = append(r.unregisteredCookies, cookie)
	if r.onUnregister != nil {
		r.onUnregister(cookie)
	}
	return nil
}

type gsoSelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry EBPFSelfBypassRegistry
}

func (m *gsoSelfBypassNetworkManager) EBPFSelfBypassRegistry() EBPFSelfBypassRegistry {
	return m.registry
}

func TestSelfBypassGSOPolicyAndCleanup(t *testing.T) {
	const testCookie uint64 = 0x51a7b2c3d4e5f601
	for _, disabled := range []bool{false, true} {
		for _, packet := range []bool{false, true} {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = socket.Close() })
			origRaw, err := socket.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}

			fdAliveOnUnregister := false
			registry := &gsoSelfBypassRegistry{
				needsReg:   true,
				needsUnreg: true,
				cookie:     testCookie,
				onUnregister: func(cookie uint64) {
					ctrlErr := origRaw.Control(func(fd uintptr) {
						fdAliveOnUnregister = fd != ^uintptr(0)
					})
					if ctrlErr != nil {
						fdAliveOnUnregister = false
					}
				},
			}
			dialer := &DefaultDialer{
				networkManager: &gsoSelfBypassNetworkManager{registry: registry},
				disableGSO:     disabled,
			}

			var conn interface {
				Close() error
			}
			if packet {
				conn, err = dialer.trackPacketConn(context.Background(), M.Socksaddr{}, socket, nil)
			} else {
				conn, err = dialer.trackConn(context.Background(), M.Socksaddr{}, socket, nil)
			}
			if err != nil {
				t.Fatalf("track failed (disabled=%v packet=%v): %v", disabled, packet, err)
			}

			if N.IsGSODisabled(conn) != disabled {
				t.Fatalf("GSO policy lost: disabled=%v packet=%v", disabled, packet)
			}
			sc, ok := conn.(syscall.Conn)
			if !ok {
				t.Fatalf("wrapped conn lost syscall.Conn: disabled=%v packet=%v type=%T", disabled, packet, conn)
			}
			if _, err = sc.SyscallConn(); err != nil {
				t.Fatalf("SyscallConn failed: disabled=%v packet=%v err=%v", disabled, packet, err)
			}
			if packet && registry.registers != 1 {
				t.Fatalf("packet socket register count = %d, want 1 (disabled=%v)", registry.registers, disabled)
			}
			if registry.cookieReads != 1 {
				t.Fatalf("cookie read count = %d, want 1 (disabled=%v packet=%v)", registry.cookieReads, disabled, packet)
			}
			if registry.unregisters != 0 {
				t.Fatalf("unregister count before Close = %d, want 0 (disabled=%v packet=%v)", registry.unregisters, disabled, packet)
			}

			if err = conn.Close(); err != nil {
				t.Fatalf("first Close failed (disabled=%v packet=%v): %v", disabled, packet, err)
			}
			if err = conn.Close(); err != nil {
				t.Fatalf("second Close failed (disabled=%v packet=%v): %v", disabled, packet, err)
			}
			if registry.unregisters != 1 {
				t.Fatalf("unregister count = %d, want 1 (disabled=%v packet=%v)", registry.unregisters, disabled, packet)
			}
			if len(registry.unregisteredCookies) != 1 || registry.unregisteredCookies[0] != testCookie {
				t.Fatalf("unregistered cookies = %v, want [%d]", registry.unregisteredCookies, testCookie)
			}
			if !fdAliveOnUnregister {
				t.Fatalf("socket FD was already closed before cookie unregister (disabled=%v packet=%v)", disabled, packet)
			}
		}
	}
}

func TestSelfBypassGSOKernelOwnedFastPath(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		for _, packet := range []bool{false, true} {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = socket.Close() })

			registry := &gsoSelfBypassRegistry{
				needsReg:   false,
				needsUnreg: false,
				cookie:     0x1234,
			}
			dialer := &DefaultDialer{
				networkManager: &gsoSelfBypassNetworkManager{registry: registry},
				disableGSO:     disabled,
			}

			var conn interface {
				Close() error
			}
			if packet {
				conn, err = dialer.trackPacketConn(context.Background(), M.Socksaddr{}, socket, nil)
			} else {
				conn, err = dialer.trackConn(context.Background(), M.Socksaddr{}, socket, nil)
			}
			if err != nil {
				t.Fatalf("track failed (disabled=%v packet=%v): %v", disabled, packet, err)
			}
			if N.IsGSODisabled(conn) != disabled {
				t.Fatalf("GSO policy lost on kernel-owned fast path: disabled=%v packet=%v", disabled, packet)
			}
			if err = conn.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}
			if registry.registers != 0 || registry.cookieReads != 0 || registry.unregisters != 0 {
				t.Fatalf("kernel-owned fast path touched userspace hooks: reg=%d cookie=%d unreg=%d",
					registry.registers, registry.cookieReads, registry.unregisters)
			}
		}
	}
}
