//go:build linux

package listener

import (
	"context"
	"errors"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"golang.org/x/sys/unix"
)

// TCP_IS_MPTCP is currently not exported by x/sys/unix.
const tcpIsMultipath = 43

func TestDisableMultipathTCPUsesPlainTCPListener(t *testing.T) {
	instance := New(Options{
		Context: context.Background(),
		Logger:  log.NewNOPFactory().Logger(),
		Listen: option.ListenOptions{
			ListenPort: 0,
		},
		DisableMultipathTCP: true,
	})
	tcpListener, err := instance.ListenTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })

	connection, ok := tcpListener.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		t.Fatalf("listener %T does not expose its socket", tcpListener)
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var isMultipath int
	var optionErr error
	if err = raw.Control(func(fd uintptr) {
		isMultipath, optionErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, tcpIsMultipath)
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil {
		if errors.Is(optionErr, unix.ENOPROTOOPT) || errors.Is(optionErr, unix.EOPNOTSUPP) {
			t.Skipf("kernel does not expose TCP_IS_MPTCP: %v", optionErr)
		}
		t.Fatal(optionErr)
	}
	if isMultipath != 0 {
		t.Fatalf("listener uses MPTCP despite DisableMultipathTCP: TCP_IS_MPTCP=%d", isMultipath)
	}
}
