//go:build linux

package box_test

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

const masqueNetnsEnv = "SING_BOX_MASQUE_TEST_IN_NETNS"

type linuxIfreqFlags struct {
	name  [syscall.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

func bringUpLoopback(t *testing.T) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	require.NoError(t, err)
	defer syscall.Close(fd)

	var ifr linuxIfreqFlags
	copy(ifr.name[:], "lo")
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr)))
	require.Equal(t, syscall.Errno(0), errno, "SIOCGIFFLAGS lo failed: %v", errno)
	ifr.flags |= syscall.IFF_UP
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr)))
	require.Equal(t, syscall.Errno(0), errno, "SIOCSIFFLAGS lo failed: %v", errno)
}

// runInIsolatedNetns re-executes the current test inside a fresh CLONE_NEWNET
// network namespace so running `go test -exec sudo ./...` never touches the
// host network namespace or collides with host interfaces/sysctls.
func runInIsolatedNetns(t *testing.T) bool {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root privileges to create system TUN interface")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("/dev/net/tun unavailable: %v", err)
	}
	if os.Getenv(masqueNetnsEnv) == "1" {
		bringUpLoopback(t)
		return true
	}

	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), exe, "-test.v", "-test.count=1", "-test.run", "^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), masqueNetnsEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET,
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		if _, isExitErr := errors.AsType[*exec.ExitError](err); !isExitErr &&
			(errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOSYS)) {
			t.Skipf("cannot create isolated network namespace: %v", err)
		}
		t.Fatalf("isolated netns subprocess failed: %v\n%s", err, string(output))
	}
	return false
}

func requireBindUnavailable(t *testing.T, network string, address string) {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err == nil {
		_ = ln.Close()
		t.Fatalf("expected %s %s to be unavailable before Box.Start (check ip_nonlocal_bind or pre-assigned IPs)", network, address)
	}
	require.ErrorIs(t, err, syscall.EADDRNOTAVAIL, "expected EADDRNOTAVAIL for %s %s, got %v", network, address, err)
}

func startLocalEchoServer(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

func verifySOCKS5Greeting(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	reply := make([]byte, 2)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, reply)
	require.NoError(t, conn.SetDeadline(time.Time{}))
	return conn
}

func verifySOCKS5ConnectEcho(t *testing.T, conn net.Conn, echoPort uint16, payload string) {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	_, err := conn.Write(req)
	require.NoError(t, err)

	head := make([]byte, 4)
	_, err = io.ReadFull(conn, head)
	require.NoError(t, err)
	require.Equal(t, byte(0x05), head[0])
	require.Equal(t, byte(0x00), head[1], "SOCKS5 CONNECT failed with reply code %d", head[1])
	var restLen int
	switch head[3] {
	case 0x01:
		restLen = 4 + 2
	case 0x04:
		restLen = 16 + 2
	default:
		t.Fatalf("unexpected SOCKS5 reply ATYP: %d", head[3])
	}
	_, err = io.ReadFull(conn, make([]byte, restLen))
	require.NoError(t, err)

	_, err = io.WriteString(conn, payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, string(got))
	require.NoError(t, conn.SetDeadline(time.Time{}))
}

func readTestCapsule(r *bufio.Reader) (uint64, []byte, error) {
	readVarint := func() (uint64, error) {
		first, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		prefix := first >> 6
		val := uint64(first & 0x3f)
		switch prefix {
		case 0:
			return val, nil
		case 1:
			b, err := r.ReadByte()
			return (val << 8) | uint64(b), err
		case 2:
			var rest [3]byte
			if _, err := io.ReadFull(r, rest[:]); err != nil {
				return 0, err
			}
			return (val << 24) | uint64(binary.BigEndian.Uint32(append([]byte{0}, rest[:]...))), nil
		default:
			var rest [7]byte
			if _, err := io.ReadFull(r, rest[:]); err != nil {
				return 0, err
			}
			var buf8 [8]byte
			buf8[0] = byte(val)
			copy(buf8[1:], rest[:])
			return binary.BigEndian.Uint64(buf8[:]), nil
		}
	}
	capsuleType, err := readVarint()
	if err != nil {
		return 0, nil, err
	}
	capsuleLen, err := readVarint()
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, capsuleLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return capsuleType, payload, nil
}

func TestMASQUEStaticSystemInboundBind(t *testing.T) {
	if !runInIsolatedNetns(t) {
		return
	}

	const (
		ifaceName  = "mqstat0"
		staticV4   = "10.91.0.2"
		staticV6   = "fd91::2"
		socksPort4 = 19104
		socksPort6 = 19106
	)

	// Confirm the static addresses are NOT present and ip_nonlocal_bind is NOT hiding missing interface addresses.
	requireBindUnavailable(t, "tcp4", fmt.Sprintf("%s:%d", staticV4, socksPort4))
	requireBindUnavailable(t, "tcp6", fmt.Sprintf("[%s]:%d", staticV6, socksPort6))

	echoPort := startLocalEchoServer(t)

	upgradeReached := make(chan struct{}, 1)
	releaseUpgrade := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseUpgrade) }) })

	masqueLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = masqueLn.Close() })
	masquePort := masqueLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, acceptErr := masqueLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				req, reqErr := http.ReadRequest(reader)
				if reqErr != nil {
					return
				}
				_ = req.Body.Close()
				select {
				case upgradeReached <- struct{}{}:
				default:
				}
				<-releaseUpgrade
				_, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, reader)
			}(conn)
		}
	}()

	cfg := fmt.Sprintf(`{
		"log": {"disabled": true},
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [{
			"type": "masque-client",
			"tag": "mq-static",
			"server": "127.0.0.1",
			"server_port": %d,
			"version": 1,
			"disable_version_fallback": true,
			"system": true,
			"name": %q,
			"address": ["%s/32", "%s/128"],
			"address_mode": "static"
		}],
		"inbounds": [
			{"type": "socks", "tag": "socks-v4", "listen": %q, "listen_port": %d},
			{"type": "socks", "tag": "socks-v6", "listen": %q, "listen_port": %d}
		]
	}`, masquePort, ifaceName, staticV4, staticV6, staticV4, socksPort4, staticV6, socksPort6)

	ctx := include.Context(t.Context())
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
	require.NoError(t, err)

	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = instance.Close()
		}
	})

	// Box.Start must succeed immediately even though the MASQUE server is blocked at handshake.
	require.NoError(t, instance.Start())

	ifaceBefore, err := net.InterfaceByName(ifaceName)
	require.NoError(t, err)
	ifIndexBefore := ifaceBefore.Index

	// Both IPv4 and IPv6 inbounds must already accept connections while handshake is blocked.
	heldV4 := verifySOCKS5Greeting(t, fmt.Sprintf("%s:%d", staticV4, socksPort4))
	defer heldV4.Close()
	heldV6 := verifySOCKS5Greeting(t, fmt.Sprintf("[%s]:%d", staticV6, socksPort6))
	defer heldV6.Close()

	// L3 PortAddresses on the endpoint itself must remain unpublished until the tunnel session completes configuration.
	rawEP, found := instance.Outbound().Outbound("mq-static")
	require.True(t, found)
	portEP, ok := rawEP.(interface{ PortAddresses() (netip.Addr, netip.Addr) })
	require.True(t, ok)
	v4, v6 := portEP.PortAddresses()
	require.False(t, v4.IsValid(), "endpoint PortAddresses IPv4 must stay invalid before session configuration")
	require.False(t, v6.IsValid(), "endpoint PortAddresses IPv6 must stay invalid before session configuration")

	select {
	case <-upgradeReached:
	case <-time.After(5 * time.Second):
		t.Fatal("MASQUE client did not reach upgrade handshake")
	}

	// Release handshake and verify session configuration completes without recreating the TUN interface.
	releaseOnce.Do(func() { close(releaseUpgrade) })
	require.Eventually(t, func() bool {
		gotV4, gotV6 := portEP.PortAddresses()
		return gotV4 == netip.MustParseAddr(staticV4) && gotV6 == netip.MustParseAddr(staticV6)
	}, 5*time.Second, 20*time.Millisecond, "MASQUE endpoint did not publish static PortAddresses after handshake")

	ifaceAfter, err := net.InterfaceByName(ifaceName)
	require.NoError(t, err)
	require.Equal(t, ifIndexBefore, ifaceAfter.Index, "TUN interface must not be recreated when session configuration completes")

	// Pre-handshake connections must remain usable end-to-end after session configuration completes.
	verifySOCKS5ConnectEcho(t, heldV4, echoPort, "held-v4-ok")
	verifySOCKS5ConnectEcho(t, heldV6, echoPort, "held-v6-ok")

	// Fresh connections to both bound inbounds also succeed.
	freshV4 := verifySOCKS5Greeting(t, fmt.Sprintf("%s:%d", staticV4, socksPort4))
	verifySOCKS5ConnectEcho(t, freshV4, echoPort, "fresh-v4-ok")
	_ = freshV4.Close()
	freshV6 := verifySOCKS5Greeting(t, fmt.Sprintf("[%s]:%d", staticV6, socksPort6))
	verifySOCKS5ConnectEcho(t, freshV6, echoPort, "fresh-v6-ok")
	_ = freshV6.Close()

	require.NoError(t, instance.Close())
	closed = true

	require.Eventually(t, func() bool {
		_, lookupErr := net.InterfaceByName(ifaceName)
		return errors.Is(lookupErr, net.ErrClosed) || lookupErr != nil
	}, 5*time.Second, 20*time.Millisecond, "TUN interface must be removed on Box.Close")
}

func TestMASQUEStaticSystemMultipleAutoNamedEndpoints(t *testing.T) {
	if !runInIsolatedNetns(t) {
		return
	}

	const (
		ipA   = "10.92.0.2"
		ipB   = "10.92.0.3"
		portA = 19202
		portB = 19203
	)

	requireBindUnavailable(t, "tcp4", fmt.Sprintf("%s:%d", ipA, portA))
	requireBindUnavailable(t, "tcp4", fmt.Sprintf("%s:%d", ipB, portB))

	echoPort := startLocalEchoServer(t)

	// Neither MASQUE endpoint specifies `name`; both must allocate distinct auto interface names without EBUSY.
	cfg := fmt.Sprintf(`{
		"log": {"disabled": true},
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [
			{
				"type": "masque-client",
				"tag": "mq-auto-a",
				"server": "127.0.0.1",
				"server_port": 1,
				"version": 1,
				"disable_version_fallback": true,
				"system": true,
				"address": ["%s/32"]
			},
			{
				"type": "masque-client",
				"tag": "mq-auto-b",
				"server": "127.0.0.1",
				"server_port": 1,
				"version": 1,
				"disable_version_fallback": true,
				"system": true,
				"address": ["%s/32"]
			}
		],
		"inbounds": [
			{"type": "socks", "tag": "socks-a", "listen": %q, "listen_port": %d},
			{"type": "socks", "tag": "socks-b", "listen": %q, "listen_port": %d}
		]
	}`, ipA, ipB, ipA, portA, ipB, portB)

	ctx := include.Context(t.Context())
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
	require.NoError(t, err)

	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err)
	defer instance.Close()

	require.NoError(t, instance.Start())

	iface0, err := net.InterfaceByName("masque0")
	require.NoError(t, err)
	iface1, err := net.InterfaceByName("masque1")
	require.NoError(t, err)
	require.NotEqual(t, iface0.Index, iface1.Index)

	connA := verifySOCKS5Greeting(t, fmt.Sprintf("%s:%d", ipA, portA))
	verifySOCKS5ConnectEcho(t, connA, echoPort, "auto-a")
	_ = connA.Close()

	connB := verifySOCKS5Greeting(t, fmt.Sprintf("%s:%d", ipB, portB))
	verifySOCKS5ConnectEcho(t, connB, echoPort, "auto-b")
	_ = connB.Close()
}

func interfaceHasPrefix(t *testing.T, ifaceName string, want netip.Prefix) bool {
	t.Helper()
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		ones, _ := ipNet.Mask.Size()
		if netip.PrefixFrom(addr, ones) == want {
			return true
		}
	}
	return false
}

func writeTestAddressAssignCapsule(w io.Writer, entries ...[]byte) error {
	var payload []byte
	for _, entry := range entries {
		payload = append(payload, entry...)
	}
	if len(payload) >= 64 {
		return fmt.Errorf("capsule payload too large: %d", len(payload))
	}
	frame := make([]byte, 0, 2+len(payload))
	frame = append(frame, 1, byte(len(payload)))
	frame = append(frame, payload...)
	_, err := w.Write(frame)
	return err
}

func encodeTestV4Assign(reqID byte, ip [4]byte, prefixLen byte) []byte {
	return []byte{reqID, 4, ip[0], ip[1], ip[2], ip[3], prefixLen}
}

func TestMASQUERequestedSystemDeviceDeferredStartAndFallbackReassignment(t *testing.T) {
	if !runInIsolatedNetns(t) {
		return
	}

	const ifaceName = "mqreq0"
	requestedPrefix := netip.MustParsePrefix("10.93.0.50/24")
	initialDynamic := netip.MustParsePrefix("10.93.0.2/32")
	reassignedPrefix := netip.MustParsePrefix("10.93.1.3/32")

	upgradeReached := make(chan struct{}, 1)
	releaseUpgrade := make(chan struct{})
	initialSent := make(chan struct{}, 1)
	releaseFallback := make(chan struct{})
	releaseReassign := make(chan struct{})
	releaseMatchAgain := make(chan struct{})
	releaseWithdraw := make(chan struct{})
	releaseRecover := make(chan struct{})

	var onceUpgrade, onceFallback, onceReassign, onceMatchAgain, onceWithdraw, onceRecover sync.Once
	closeAll := func() {
		onceUpgrade.Do(func() { close(releaseUpgrade) })
		onceFallback.Do(func() { close(releaseFallback) })
		onceReassign.Do(func() { close(releaseReassign) })
		onceMatchAgain.Do(func() { close(releaseMatchAgain) })
		onceWithdraw.Do(func() { close(releaseWithdraw) })
		onceRecover.Do(func() { close(releaseRecover) })
	}

	masqueLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = masqueLn.Close() })
	t.Cleanup(closeAll)
	masquePort := masqueLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, acceptErr := masqueLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				req, reqErr := http.ReadRequest(reader)
				if reqErr != nil {
					return
				}
				_ = req.Body.Close()
				select {
				case upgradeReached <- struct{}{}:
				default:
				}
				<-releaseUpgrade
				_, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
				if err != nil {
					return
				}
				// Send initial RequestID=0 dynamic assignment first; client must NOT create TUN yet.
				if err := writeTestAddressAssignCapsule(c, encodeTestV4Assign(0, [4]byte{10, 93, 0, 2}, 32)); err != nil {
					return
				}
				capsuleType, _, capErr := readTestCapsule(reader)
				if capErr != nil || capsuleType != 2 {
					return
				}
				select {
				case initialSent <- struct{}{}:
				default:
				}
				<-releaseFallback
				// Reject 10.93.0.50 with RequestID=1 + RequestID=0 fallback 10.93.0.2/32.
				if err := writeTestAddressAssignCapsule(c,
					encodeTestV4Assign(0, [4]byte{10, 93, 0, 2}, 32),
					encodeTestV4Assign(1, [4]byte{0, 0, 0, 0}, 32),
				); err != nil {
					return
				}
				<-releaseReassign
				// Live reassignment to 10.93.1.3/32.
				if err := writeTestAddressAssignCapsule(c, encodeTestV4Assign(0, [4]byte{10, 93, 1, 3}, 32)); err != nil {
					return
				}
				<-releaseMatchAgain
				// Live reassignment back to requested 10.93.0.50/32 -> local must restore /24.
				if err := writeTestAddressAssignCapsule(c, encodeTestV4Assign(0, [4]byte{10, 93, 0, 50}, 32)); err != nil {
					return
				}
				<-releaseWithdraw
				// Full withdrawal -> PortAddresses must hide stale address.
				if err := writeTestAddressAssignCapsule(c); err != nil {
					return
				}
				<-releaseRecover
				// Reassign 10.93.1.3/32 again on same session.
				if err := writeTestAddressAssignCapsule(c, encodeTestV4Assign(0, [4]byte{10, 93, 1, 3}, 32)); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, reader)
			}(conn)
		}
	}()

	cfg := fmt.Sprintf(`{
		"log": {"disabled": true},
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"endpoints": [{
			"type": "masque-client",
			"tag": "mq-req",
			"server": "127.0.0.1",
			"server_port": %d,
			"version": 1,
			"disable_version_fallback": true,
			"system": true,
			"name": %q,
			"address": [%q],
			"address_mode": "request"
		}]
	}`, masquePort, ifaceName, requestedPrefix.String())

	ctx := include.Context(t.Context())
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
	require.NoError(t, err)

	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = instance.Close()
		}
	})

	require.NoError(t, instance.Start())

	rawEP, found := instance.Outbound().Outbound("mq-req")
	require.True(t, found)
	portEP, ok := rawEP.(interface{ PortAddresses() (netip.Addr, netip.Addr) })
	require.True(t, ok)

	// While handshake is blocked, request mode MUST NOT have created the TUN device.
	select {
	case <-upgradeReached:
	case <-time.After(5 * time.Second):
		t.Fatal("MASQUE request client did not reach upgrade handshake")
	}
	_, err = net.InterfaceByName(ifaceName)
	require.Error(t, err, "request mode must not prestart TUN before handshake")

	// Release upgrade; server sends initial RequestID=0 dynamic IP only. TUN must STILL not exist.
	onceUpgrade.Do(func() { close(releaseUpgrade) })
	select {
	case <-initialSent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for client ADDRESS_REQUEST")
	}
	time.Sleep(50 * time.Millisecond)
	_, err = net.InterfaceByName(ifaceName)
	require.Error(t, err, "request mode must not create TUN on initial RequestID=0 before negotiation settles")
	v4, _ := portEP.PortAddresses()
	require.False(t, v4.IsValid())

	// Release rejection + fallback 10.93.0.2/32 -> TUN created with exact server prefix /32, NOT /24.
	onceFallback.Do(func() { close(releaseFallback) })
	require.Eventually(t, func() bool {
		gotV4, _ := portEP.PortAddresses()
		return gotV4 == initialDynamic.Addr() && interfaceHasPrefix(t, ifaceName, initialDynamic)
	}, 5*time.Second, 20*time.Millisecond, "expected TUN to come up with fallback 10.93.0.2/32")
	require.False(t, interfaceHasPrefix(t, ifaceName, netip.PrefixFrom(initialDynamic.Addr(), 24)), "fallback IP must not inherit configured /24")
	requireBindUnavailable(t, "tcp4", "10.93.0.50:19350")
	lnFallback, err := net.Listen("tcp4", "10.93.0.2:0")
	require.NoError(t, err)
	require.NoError(t, lnFallback.Close())

	// Live reassignment to 10.93.1.3/32.
	onceReassign.Do(func() { close(releaseReassign) })
	require.Eventually(t, func() bool {
		gotV4, _ := portEP.PortAddresses()
		return gotV4 == reassignedPrefix.Addr() && interfaceHasPrefix(t, ifaceName, reassignedPrefix)
	}, 5*time.Second, 20*time.Millisecond, "expected live reassignment to 10.93.1.3/32")
	requireBindUnavailable(t, "tcp4", "10.93.0.2:19302")
	lnReassign, err := net.Listen("tcp4", "10.93.1.3:0")
	require.NoError(t, err)
	require.NoError(t, lnReassign.Close())

	// Live reassignment back to requested 10.93.0.50/32 -> restores configured /24 prefix.
	onceMatchAgain.Do(func() { close(releaseMatchAgain) })
	require.Eventually(t, func() bool {
		gotV4, _ := portEP.PortAddresses()
		return gotV4 == requestedPrefix.Addr() && interfaceHasPrefix(t, ifaceName, requestedPrefix)
	}, 5*time.Second, 20*time.Millisecond, "expected matching reassignment to restore configured /24 prefix")

	// Full withdrawal hides PortAddresses without closing session.
	onceWithdraw.Do(func() { close(releaseWithdraw) })
	require.Eventually(t, func() bool {
		gotV4, _ := portEP.PortAddresses()
		return !gotV4.IsValid()
	}, 5*time.Second, 20*time.Millisecond, "full withdrawal must hide PortAddresses")

	// Recovery on same session restores new address.
	onceRecover.Do(func() { close(releaseRecover) })
	require.Eventually(t, func() bool {
		gotV4, _ := portEP.PortAddresses()
		return gotV4 == reassignedPrefix.Addr() && interfaceHasPrefix(t, ifaceName, reassignedPrefix)
	}, 5*time.Second, 20*time.Millisecond, "recovery after withdrawal must restore PortAddresses and TUN address")

	require.NoError(t, instance.Close())
	closed = true
	require.Eventually(t, func() bool {
		_, lookupErr := net.InterfaceByName(ifaceName)
		return lookupErr != nil
	}, 5*time.Second, 20*time.Millisecond, "TUN interface must be removed on Box.Close")
}
