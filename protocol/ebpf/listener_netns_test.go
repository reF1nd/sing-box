//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestInternalListenerNetworkNamespaceCookie(t *testing.T) {
	newListener := func(network string, _ bool, port uint16) *listener.Listener {
		return listener.New(listener.Options{
			Context: context.Background(),
			Logger:  log.NewNOPFactory().Logger(),
			Network: []string{network},
			Listen: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
				ListenPort: port,
			},
			DisablePacketOutput: true,
			DisableLog:          true,
		})
	}
	var listeners internalListenerSet
	if err := listeners.start(true, true, true, false, newListener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listeners.close() })

	t.Run("same namespace", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		calls := 0
		listenerSocketNetnsCookie = func(int) (uint64, error) {
			calls++
			return 42, nil
		}

		cookie, err := listeners.networkNamespaceCookie()
		if err != nil {
			t.Fatal(err)
		}
		if cookie != 42 || calls != 2 {
			t.Fatalf("got cookie=%d after %d listener reads; want cookie=42 after 2 reads", cookie, calls)
		}
	})

	t.Run("mixed namespaces", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		calls := 0
		listenerSocketNetnsCookie = func(int) (uint64, error) {
			calls++
			return uint64(40 + calls), nil
		}

		if _, err := listeners.networkNamespaceCookie(); err == nil {
			t.Fatal("expected listeners in different namespaces to be rejected")
		}
	})

	t.Run("cookie failure", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		wantErr := errors.New("cookie unavailable")
		listenerSocketNetnsCookie = func(int) (uint64, error) { return 0, wantErr }

		if _, err := listeners.networkNamespaceCookie(); !errors.Is(err, wantErr) {
			t.Fatalf("got error %v, want wrapped %v", err, wantErr)
		}
	})
}

func TestInternalListenerNetworkNamespaceCookieRequiresListeners(t *testing.T) {
	var listeners internalListenerSet
	if _, err := listeners.networkNamespaceCookie(); err == nil {
		t.Fatal("expected empty listener set to fail")
	}
}

func TestInternalListenerRegistrationFailureDoesNotRetainClosedSlot(t *testing.T) {
	var listeners internalListenerSet
	wantErr := errors.New("registration failed")
	err := listeners.start(false, true, true, false, func(network string, _ bool, port uint16) *listener.Listener {
		return listener.New(listener.Options{
			Context: context.Background(),
			Logger:  log.NewNOPFactory().Logger(),
			Network: []string{network},
			Listen: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: port,
			},
			DisablePacketOutput: true,
			DisableLog:          true,
		})
	}, func(*listener.Listener) error {
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("start error = %v, want %v", err, wantErr)
	}
	if !listeners.isClosed() || listeners.port != 0 {
		t.Fatal("failed listener registration left a closed listener published")
	}
}
