//go:build with_ebpf && (linux || android)

package ebpf

import "testing"

func TestShouldRecoverConnectedUDPOriginal(t *testing.T) {
	for _, test := range []struct {
		name        string
		cleanupMode string
		storageMode string
		want        bool
	}{
		{name: "cookie map fallback", cleanupMode: "lru_fallback", storageMode: "lru", want: true},
		{name: "kernel release", cleanupMode: "socket_release", storageMode: "lru"},
		{name: "socket storage", cleanupMode: "lru_fallback", storageMode: "socket_storage"},
		{name: "both kernel paths", cleanupMode: "socket_release", storageMode: "socket_storage"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldRecoverConnectedUDPOriginal(test.cleanupMode, test.storageMode); got != test.want {
				t.Fatalf("recovery enabled=%v, want %v", got, test.want)
			}
		})
	}
}
