//go:build with_ebpf && (linux || android)

package route

import (
	"sync"
	"sync/atomic"
	"syscall"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/common/dialer"
	E "github.com/sagernet/sing/common/exceptions"
)

type ebpfSelfBypassRegistry struct {
	tracker *commonEBPF.SelfBypass
}

func (r ebpfSelfBypassRegistry) NeedsUserspaceRegistration() bool {
	return r.tracker.NeedsUserspaceRegistration()
}

func (r ebpfSelfBypassRegistry) NeedsUserspaceUnregister() bool {
	return r.tracker.NeedsUserspaceUnregister()
}

func (r ebpfSelfBypassRegistry) RegisterEBPFSocket(rawConn syscall.RawConn) (uint64, bool, error) {
	registration, err := r.tracker.RegisterSocket(rawConn)
	return registration.Cookie, registration.Active(), err
}

func (r ebpfSelfBypassRegistry) EBPFSocketCookie(rawConn syscall.RawConn) (uint64, error) {
	return r.tracker.SocketCookie(rawConn)
}

func (r ebpfSelfBypassRegistry) UnregisterEBPFSocket(cookie uint64) error {
	return r.tracker.UnregisterSocket(commonEBPF.SocketRegistration{Cookie: cookie})
}

func (r *NetworkManager) EBPFSelfBypassRegistry() dialer.EBPFSelfBypassRegistry {
	tracker := r.ebpfSelfBypass.tracker.Load()
	if tracker == nil {
		return nil
	}
	return ebpfSelfBypassRegistry{tracker: tracker}
}

type ebpfSelfBypassState struct {
	// access serializes the hand-over between the inbound claiming the
	// tracker and the box closing it while unclaimed.
	access  sync.Mutex
	tracker atomic.Pointer[commonEBPF.SelfBypass]
	claimed bool
}

func (r *NetworkManager) SetEBPFSelfBypass(tracker *commonEBPF.SelfBypass) error {
	if tracker == nil {
		return E.New("invalid eBPF self-bypass tracker")
	}
	r.ebpfSelfBypass.access.Lock()
	defer r.ebpfSelfBypass.access.Unlock()
	if current := r.ebpfSelfBypass.tracker.Load(); current != nil && current != tracker {
		return E.New("eBPF self-bypass tracker is already configured")
	}
	r.ebpfSelfBypass.tracker.Store(tracker)
	return nil
}

// ClaimEBPFSelfBypass hands the tracker over to the inbound that registered
// its cleanup with the lifecycle scope. The inbound then owns it, including
// resources it retains after a failed detach. It reports false when the box
// has already closed the tracker.
func (r *NetworkManager) ClaimEBPFSelfBypass(tracker *commonEBPF.SelfBypass) bool {
	r.ebpfSelfBypass.access.Lock()
	defer r.ebpfSelfBypass.access.Unlock()
	if tracker == nil || r.ebpfSelfBypass.tracker.Load() != tracker {
		return false
	}
	r.ebpfSelfBypass.claimed = true
	return true
}

// CloseUnclaimedEBPFSelfBypass closes a tracker that no inbound has claimed,
// as when the box closes before its eBPF inbound initializes. Dials made in
// the meantime may already have created its kernel map.
func (r *NetworkManager) CloseUnclaimedEBPFSelfBypass() error {
	r.ebpfSelfBypass.access.Lock()
	if r.ebpfSelfBypass.claimed {
		r.ebpfSelfBypass.access.Unlock()
		return nil
	}
	tracker := r.ebpfSelfBypass.tracker.Swap(nil)
	r.ebpfSelfBypass.access.Unlock()
	if tracker == nil {
		return nil
	}
	return tracker.Close()
}

func (r *NetworkManager) EBPFSelfBypass() *commonEBPF.SelfBypass {
	return r.ebpfSelfBypass.tracker.Load()
}

func (r *NetworkManager) ClearEBPFSelfBypass(tracker *commonEBPF.SelfBypass) {
	r.ebpfSelfBypass.tracker.CompareAndSwap(tracker, nil)
}
