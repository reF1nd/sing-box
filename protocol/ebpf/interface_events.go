//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"sync"

	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
)

type tcInterfaceMonitor struct {
	access                   sync.Mutex
	network                  tun.NetworkUpdateMonitor
	networkOwned             bool
	networkCallback          *list.Element[tun.NetworkUpdateCallback]
	defaultInterface         tun.DefaultInterfaceMonitor
	defaultInterfaceOwned    bool
	defaultInterfaceCallback *list.Element[tun.DefaultInterfaceUpdateCallback]
	defaultInterfaceName     string
	cancel                   context.CancelFunc
	updates                  chan struct{}
}

const tcNetworkGenerationMask uint32 = 0x7fffffff

func (i *Inbound) InterfaceUpdated(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	// The raw netlink/default-interface monitors below are intentionally only
	// responsible for keeping kernel attachments and host policy current. A
	// network handover emits several transient topology states on Android (often
	// old interface -> no default -> new interface); tearing down userspace and
	// cgroup flow state for every one of those observations repeatedly disrupts
	// otherwise valid proxied connections.
	//
	// NetworkManager calls InterfaceUpdated only after it has selected the new
	// default network and closed the old generation's tracked connections. This
	// is therefore the same coordinated reset boundary used by TUN and TProxy,
	// and the only place where eBPF network-bound flow state is purged.
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	if ctx.Err() != nil {
		return
	}
	networkGeneration := i.advanceNetworkGeneration()
	if defaultInterfaceMonitor := i.networkManager.InterfaceMonitor(); defaultInterfaceMonitor != nil {
		i.defaultInterfaceUpdated(defaultInterfaceMonitor.DefaultInterface(), 0)
	} else {
		i.setDefaultInterfaceName("")
	}
	i.udpNat.Purge()
	if err := i.udpReplySockets.reset(); err != nil {
		i.interfaceWarnings.reconcile.warn(i.logger, "reset TC eBPF UDP reply sockets after network change: ", err)
	}
	if backend := i.cgroupBackendInstance(); backend != nil {
		if err := backend.ResetNetworkState(); err != nil {
			i.interfaceWarnings.reconcile.warn(i.logger, "reset cgroup eBPF network state after network change: ", err)
		} else {
			i.requestCgroupRecoveryExpirySweep()
		}
	}
	if !i.applyTCNetworkGenerationLocked(tcNetworkGeneration(networkGeneration)) {
		i.notifyTCInterfaceUpdate()
	}
}

func tcNetworkGeneration(networkGeneration uint64) uint32 {
	generation := uint32(networkGeneration) & tcNetworkGenerationMask
	if generation == 0 {
		return 1
	}
	return generation
}

func (i *Inbound) ensureNetworkGeneration() uint64 {
	i.diagnostics.access.Lock()
	if i.networkGeneration == 0 {
		i.networkGeneration = 1
	}
	generation := i.networkGeneration
	i.diagnostics.access.Unlock()
	return generation
}

func (i *Inbound) advanceNetworkGeneration() uint64 {
	i.diagnostics.access.Lock()
	if i.networkGeneration == 0 {
		// TC startup normalizes an initial 0 generation to 1, so the first
		// coordinated handover must advance from 1 to 2 to revoke startup
		// private delivery gates.
		i.networkGeneration = 1
	}
	i.networkGeneration++
	if uint32(i.networkGeneration)&tcNetworkGenerationMask == 0 {
		// Skip values that mask to 0 in sing-ebpf's 31-bit network generation
		// space, which would otherwise normalize to 1 and collide with the
		// subsequent handover.
		i.networkGeneration++
	}
	generation := i.networkGeneration
	i.diagnostics.access.Unlock()
	return generation
}

func (i *Inbound) applyTCNetworkGenerationLocked(generation uint32) bool {
	tcDataPlane := i.tcDataPlaneInstance()
	if tcDataPlane == nil || tcDataPlane.IsClosed() {
		i.tcDataPlaneAccess.Lock()
		if i.tcDataPlane == tcDataPlane {
			i.pendingTCNetworkGeneration = 0
		}
		i.tcDataPlaneAccess.Unlock()
		return true
	}
	err := tcDataPlane.SetNetworkGeneration(generation)
	i.tcDataPlaneAccess.Lock()
	if i.tcDataPlane == tcDataPlane {
		if err != nil {
			i.pendingTCNetworkGeneration = generation
		} else {
			i.pendingTCNetworkGeneration = 0
		}
	}
	i.tcDataPlaneAccess.Unlock()
	if err != nil {
		if i.logger != nil {
			i.interfaceWarnings.reconcile.warn(i.logger, "advance TC eBPF network generation after network change: ", err)
		}
		return false
	}
	return true
}

func (i *Inbound) currentNetworkGeneration() uint64 {
	i.diagnostics.access.Lock()
	generation := i.networkGeneration
	i.diagnostics.access.Unlock()
	return generation
}

func (i *Inbound) startTCInterfaceMonitor() error {
	networkMonitor := i.networkManager.NetworkMonitor()
	networkOwned := false
	if networkMonitor == nil {
		var err error
		networkMonitor, err = tun.NewNetworkUpdateMonitor(i.logger)
		if err != nil {
			return E.Cause(err, "create TC eBPF network monitor")
		}
		networkOwned = true
	}
	defaultInterfaceMonitor := i.networkManager.InterfaceMonitor()
	defaultInterfaceOwned := false
	if defaultInterfaceMonitor == nil {
		var err error
		defaultInterfaceMonitor, err = tun.NewDefaultInterfaceMonitor(networkMonitor, i.logger, tun.DefaultInterfaceMonitorOptions{
			InterfaceFinder: i.networkManager.InterfaceFinder(),
		})
		if err != nil {
			if networkOwned {
				_ = networkMonitor.Close()
			}
			return E.Cause(err, "create TC eBPF default interface monitor")
		}
		defaultInterfaceOwned = true
	}
	monitorContext, cancel := context.WithCancel(i.ctx)
	updates := make(chan struct{}, 1)
	state := &i.interfaceMonitor
	state.access.Lock()
	if state.network != nil {
		state.access.Unlock()
		cancel()
		if defaultInterfaceOwned {
			_ = defaultInterfaceMonitor.Close()
		}
		if networkOwned {
			_ = networkMonitor.Close()
		}
		return nil
	}
	state.network = networkMonitor
	state.networkOwned = networkOwned
	state.defaultInterface = defaultInterfaceMonitor
	state.defaultInterfaceOwned = defaultInterfaceOwned
	state.cancel = cancel
	state.updates = updates
	state.networkCallback = networkMonitor.RegisterCallback(i.notifyTCInterfaceUpdate)
	state.defaultInterfaceCallback = defaultInterfaceMonitor.RegisterCallback(i.defaultInterfaceUpdated)
	state.defaultInterfaceName = hostDefaultInterfaceName(defaultInterfaceMonitor.DefaultInterface())
	state.access.Unlock()
	go i.runTCInterfaceUpdates(monitorContext, updates)
	if networkOwned {
		if err := networkMonitor.Start(); err != nil {
			return E.Errors(E.Cause(err, "start TC eBPF network monitor"), i.stopTCInterfaceMonitor())
		}
	}
	if defaultInterfaceOwned {
		if err := defaultInterfaceMonitor.Start(); err != nil {
			return E.Errors(E.Cause(err, "start TC eBPF default interface monitor"), i.stopTCInterfaceMonitor())
		}
	}
	i.notifyTCInterfaceUpdate()
	return nil
}

func (i *Inbound) stopTCInterfaceMonitor() error {
	state := &i.interfaceMonitor
	state.access.Lock()
	networkMonitor := state.network
	networkOwned := state.networkOwned
	networkCallback := state.networkCallback
	defaultInterfaceMonitor := state.defaultInterface
	defaultInterfaceOwned := state.defaultInterfaceOwned
	defaultInterfaceCallback := state.defaultInterfaceCallback
	cancel := state.cancel
	state.network = nil
	state.networkOwned = false
	state.networkCallback = nil
	state.defaultInterface = nil
	state.defaultInterfaceOwned = false
	state.defaultInterfaceCallback = nil
	state.defaultInterfaceName = ""
	state.cancel = nil
	state.updates = nil
	state.access.Unlock()
	if networkMonitor == nil {
		return nil
	}
	if networkCallback != nil {
		networkMonitor.UnregisterCallback(networkCallback)
	}
	if defaultInterfaceMonitor != nil && defaultInterfaceCallback != nil {
		defaultInterfaceMonitor.UnregisterCallback(defaultInterfaceCallback)
	}
	if cancel != nil {
		cancel()
	}
	var closeErr error
	if defaultInterfaceOwned {
		closeErr = defaultInterfaceMonitor.Close()
	}
	if networkOwned {
		closeErr = E.Errors(closeErr, networkMonitor.Close())
	}
	return closeErr
}

func (i *Inbound) defaultInterfaceUpdated(defaultInterface *control.Interface, _ int) {
	name := interfaceName(defaultInterface)
	if ebpfRuntime.IsTCDeliveryInterface(name) {
		// A route through the host end of a socket_assign delivery pair leads
		// into a private namespace. Keep the previous uplink while sing-ebpf
		// reconciles the address/route on that internal interface.
		i.notifyTCInterfaceUpdate()
		return
	}
	i.setDefaultInterfaceName(name)
}

func interfaceName(networkInterface *control.Interface) string {
	if networkInterface == nil {
		return ""
	}
	return networkInterface.Name
}

func (i *Inbound) currentDefaultInterfaceName() string {
	defaultInterfaceMonitor := i.networkManager.InterfaceMonitor()
	if defaultInterfaceMonitor == nil {
		return ""
	}
	return hostDefaultInterfaceName(defaultInterfaceMonitor.DefaultInterface())
}

func hostDefaultInterfaceName(networkInterface *control.Interface) string {
	name := interfaceName(networkInterface)
	if ebpfRuntime.IsTCDeliveryInterface(name) {
		return ""
	}
	return name
}

func (i *Inbound) setDefaultInterfaceName(interfaceName string) {
	state := &i.interfaceMonitor
	state.access.Lock()
	state.defaultInterfaceName = interfaceName
	updates := state.updates
	active := state.network != nil && updates != nil
	state.access.Unlock()
	if active {
		notifyTCInterfaceUpdate(updates)
	}
}

func (i *Inbound) notifyTCInterfaceUpdate() {
	state := &i.interfaceMonitor
	state.access.Lock()
	updates := state.updates
	active := state.network != nil && updates != nil
	state.access.Unlock()
	if !active {
		return
	}
	notifyTCInterfaceUpdate(updates)
}

func notifyTCInterfaceUpdate(updates chan<- struct{}) {
	select {
	case updates <- struct{}{}:
	default:
	}
}
