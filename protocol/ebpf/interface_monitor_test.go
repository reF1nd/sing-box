//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
)

func TestActiveSharedInterfaces(t *testing.T) {
	configured := []string{"wlan0", "rndis0"}
	if active := activeSharedInterfaces(configured, "wlan0", false); !slices.Equal(active, []string{"rndis0"}) {
		t.Fatalf("default upstream was not excluded: %v", active)
	}
	if active := activeSharedInterfaces(configured, "rmnet_data2", false); !slices.Equal(active, configured) {
		t.Fatalf("downstream interfaces changed unexpectedly: %v", active)
	}
	if active := activeSharedInterfaces(configured, "wlan0", true); !slices.Equal(active, configured) {
		t.Fatalf("enabled default interface was excluded: %v", active)
	}
	if active := activeSharedInterfaces(configured, "rmnet_data2", true); !slices.Equal(active, configured) {
		t.Fatalf("unconfigured cellular default interface changed shared interfaces: %v", active)
	}
	if !slices.Equal(configured, []string{"wlan0", "rndis0"}) {
		t.Fatalf("configured interfaces were modified: %v", configured)
	}
}

func TestTCInterfaceMonitorLifecycle(t *testing.T) {
	networkMonitor := &testNetworkUpdateMonitor{}
	defaultMonitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "wlan0", Index: 8}}
	inbound := &Inbound{
		ctx: context.Background(),
		networkManager: &testInterfaceNetworkManager{
			networkMonitor: networkMonitor,
			defaultMonitor: defaultMonitor,
			finder:         control.NewDefaultInterfaceFinder(),
		},
	}
	if err := inbound.startTCInterfaceMonitor(); err != nil {
		t.Fatal(err)
	}
	if networkMonitor.callbackCount() != 1 || defaultMonitor.callbackCount() != 1 {
		t.Fatalf("unexpected callback counts after start: network=%d default=%d", networkMonitor.callbackCount(), defaultMonitor.callbackCount())
	}
	if current := inbound.monitoredDefaultInterfaceName(); current != "wlan0" {
		t.Fatalf("unexpected initial default interface: %q", current)
	}
	defaultMonitor.emit(nil)
	if current := inbound.monitoredDefaultInterfaceName(); current != "" {
		t.Fatalf("default interface was not cleared: %q", current)
	}
	defaultMonitor.emit(&control.Interface{Name: "rmnet_data1", Index: 19})
	defaultMonitor.emit(&control.Interface{Name: "rmnet_data2", Index: 21})
	if current := inbound.monitoredDefaultInterfaceName(); current != "rmnet_data2" {
		t.Fatalf("SIM interface switch was not recorded: %q", current)
	}
	defaultMonitor.emit(&control.Interface{Name: "sbt12ab0001", Index: 22})
	if current := inbound.monitoredDefaultInterfaceName(); current != "rmnet_data2" {
		t.Fatalf("followed the default route to a TC delivery interface: %q", current)
	}
	if err := inbound.stopTCInterfaceMonitor(); err != nil {
		t.Fatal(err)
	}
	if networkMonitor.callbackCount() != 0 || defaultMonitor.callbackCount() != 0 {
		t.Fatalf("unexpected callback counts after stop: network=%d default=%d", networkMonitor.callbackCount(), defaultMonitor.callbackCount())
	}
}

func TestTCInterfaceNotificationsCoalesce(t *testing.T) {
	networkMonitor := &testNetworkUpdateMonitor{}
	updates := make(chan struct{}, 1)
	inbound := &Inbound{inboundWorkers: inboundWorkers{interfaceMonitor: tcInterfaceMonitor{network: networkMonitor, updates: updates}}}
	inbound.notifyTCInterfaceUpdate()
	inbound.notifyTCInterfaceUpdate()
	if len(updates) != 1 {
		t.Fatalf("unexpected pending update count: %d", len(updates))
	}
}

func TestNetworkStateResetUsesCoordinatedInterfaceUpdate(t *testing.T) {
	handler := &udpNATTestHandler{connections: make(chan udpNATTestConnection, 1)}
	service := newUDPNATService(
		handler,
		func(key udpSessionKey, _ M.Socksaddr, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.WithValue(context.Background(), udpNATContextKey{}, key), udpNATTestWriter{}, nil
		},
		time.Minute,
	)
	t.Cleanup(func() { _ = service.Close() })

	defaultMonitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "wlan0", Index: 8}}
	inbound := &Inbound{
		networkManager:   &testInterfaceNetworkManager{defaultMonitor: defaultMonitor},
		inboundResources: inboundResources{udpNat: service},
	}
	tcRuntime := &testTCRuntime{}
	inbound.setTCDataPlane(tcRuntime)
	if initial := tcNetworkGeneration(inbound.ensureNetworkGeneration()); initial != 1 {
		t.Fatalf("initial TC network generation = %d, want 1", initial)
	}
	source := M.ParseSocksaddr("192.0.2.10:53000")
	destination := M.ParseSocksaddr("198.51.100.1:443")
	key := udpSessionKey{Source: source.AddrPort(), Scope: udpSessionScopeLocalCgroup, SocketCookie: 1}
	service.NewPacket(key, [][]byte{[]byte("test")}, source, destination, nil)
	if count := service.cache.Len(); count != 1 {
		t.Fatalf("unexpected initial UDP session count: %d", count)
	}

	// Raw monitor observations may describe an intermediate handover state and
	// must only schedule topology reconciliation, not tear down live flows.
	inbound.defaultInterfaceUpdated(&control.Interface{Name: "rmnet_data0", Index: 19}, 0)
	if count := service.cache.Len(); count != 1 {
		t.Fatalf("raw interface update purged UDP sessions: %d", count)
	}
	if len(tcRuntime.networkGenerations) != 0 {
		t.Fatalf("raw interface update advanced TC network generation: %v", tcRuntime.networkGenerations)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	inbound.InterfaceUpdated(canceledCtx)
	if len(tcRuntime.networkGenerations) != 0 || inbound.currentNetworkGeneration() != 1 {
		t.Fatalf("canceled interface update advanced state: generations=%v current=%d", tcRuntime.networkGenerations, inbound.currentNetworkGeneration())
	}

	defaultMonitor.current = &control.Interface{Name: "rmnet_data0", Index: 19}
	inbound.InterfaceUpdated(context.Background())
	if count := service.cache.Len(); count != 0 {
		t.Fatalf("coordinated interface update retained UDP sessions: %d", count)
	}
	if current := inbound.monitoredDefaultInterfaceName(); current != "rmnet_data0" {
		t.Fatalf("unexpected coordinated default interface: %q", current)
	}
	if !slices.Equal(tcRuntime.networkGenerations, []uint32{2}) {
		t.Fatalf("first coordinated interface update TC network generations = %v, want [2]", tcRuntime.networkGenerations)
	}

	inbound.InterfaceUpdated(context.Background())
	if !slices.Equal(tcRuntime.networkGenerations, []uint32{2, 3}) {
		t.Fatalf("second coordinated interface update TC network generations = %v, want [2 3]", tcRuntime.networkGenerations)
	}
}

func TestAdvanceNetworkGenerationWraps31BitBoundary(t *testing.T) {
	inbound := &Inbound{
		inboundDiagnostics: inboundDiagnostics{networkGeneration: uint64(tcNetworkGenerationMask - 1)},
	}
	got := []uint32{
		tcNetworkGeneration(inbound.advanceNetworkGeneration()),
		tcNetworkGeneration(inbound.advanceNetworkGeneration()),
		tcNetworkGeneration(inbound.advanceNetworkGeneration()),
	}
	want := []uint32{tcNetworkGenerationMask, 1, 2}
	if !slices.Equal(got, want) {
		t.Fatalf("wrapped TC network generations = %v, want %v", got, want)
	}
}

func TestNetworkGenerationRetryOnTransientSetError(t *testing.T) {
	defaultMonitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "wlan0", Index: 8}}
	updates := make(chan struct{}, 1)
	attempts := 0
	tcRuntime := &testTCRuntime{
		setNetworkGeneration: func(uint32) error {
			attempts++
			if attempts <= 2 {
				return errors.New("transient control map update failure")
			}
			return nil
		},
	}
	inbound := &Inbound{
		logger: logger.NOP(),
		networkManager: &testInterfaceNetworkManager{
			defaultMonitor: defaultMonitor,
			finder:         control.NewDefaultInterfaceFinder(),
		},
		inboundWorkers: inboundWorkers{interfaceMonitor: tcInterfaceMonitor{network: &testNetworkUpdateMonitor{}, updates: updates}},
	}
	inbound.setTCDataPlane(tcRuntime)

	inbound.InterfaceUpdated(context.Background())
	if len(updates) != 1 {
		t.Fatalf("failed network generation update did not wake reconcile: len(updates)=%d", len(updates))
	}
	if pending := inbound.pendingTCNetworkGenerationValue(); pending != 2 {
		t.Fatalf("pending TC network generation = %d, want 2", pending)
	}

	outcome := inbound.updateTCInterfaces(context.Background())
	if outcome.general != tcSharedRewriteRecoverable {
		t.Fatalf("first retry outcome.general = %v, want recoverable", outcome.general)
	}
	if pending := inbound.pendingTCNetworkGenerationValue(); pending != 2 {
		t.Fatalf("pending TC network generation after failed retry = %d, want 2", pending)
	}

	outcome = inbound.updateTCInterfaces(context.Background())
	if outcome.general != tcSharedRewriteSettled {
		t.Fatalf("second retry outcome.general = %v, want settled", outcome.general)
	}
	if pending := inbound.pendingTCNetworkGenerationValue(); pending != 0 {
		t.Fatalf("pending TC network generation after success = %d, want 0", pending)
	}
	if !slices.Equal(tcRuntime.networkGenerations, []uint32{2, 2, 2}) {
		t.Fatalf("TC network generation attempts = %v, want [2 2 2]", tcRuntime.networkGenerations)
	}

	outcome = inbound.updateTCInterfaces(context.Background())
	if outcome.general != tcSharedRewriteSettled {
		t.Fatalf("subsequent steady reconcile outcome.general = %v, want settled", outcome.general)
	}
	if len(tcRuntime.networkGenerations) != 3 {
		t.Fatalf("settled reconcile re-sent TC network generation: %v", tcRuntime.networkGenerations)
	}
}

func TestDiagnosticsAndInterfaceUpdatedConcurrent(t *testing.T) {
	defaultMonitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "wlan0", Index: 8}}
	tcRuntime := &testTCRuntime{}
	inbound := &Inbound{
		logger:         logger.NOP(),
		networkManager: &testInterfaceNetworkManager{defaultMonitor: defaultMonitor},
	}
	inbound.setTCDataPlane(tcRuntime)

	const iterations = 64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range iterations {
			inbound.InterfaceUpdated(context.Background())
		}
	}()
	var observed []uint64
	go func() {
		defer wg.Done()
		for range iterations {
			observed = append(observed, inbound.Diagnostics().TC.NetworkGeneration)
		}
	}()
	wg.Wait()

	for idx := 1; idx < len(observed); idx++ {
		if observed[idx] < observed[idx-1] {
			t.Fatalf("diagnostics network generation regressed: %v", observed)
		}
	}
	if got := inbound.Diagnostics().TC.NetworkGeneration; got != iterations+1 {
		t.Fatalf("final diagnostics network generation = %d, want %d", got, iterations+1)
	}
	if len(tcRuntime.networkGenerations) != iterations {
		t.Fatalf("TC network generation updates = %d, want %d", len(tcRuntime.networkGenerations), iterations)
	}
	if tcRuntime.networkGenerations[0] != 2 || tcRuntime.networkGenerations[len(tcRuntime.networkGenerations)-1] != iterations+1 {
		t.Fatalf("unexpected TC network generation bounds: first=%d last=%d", tcRuntime.networkGenerations[0], tcRuntime.networkGenerations[len(tcRuntime.networkGenerations)-1])
	}
}

func TestInterfaceDriftCheckOnlyTracksTCState(t *testing.T) {
	inbound := &Inbound{}
	if interval := inbound.interfaceDriftCheckInterval(); interval != 0 {
		t.Fatalf("pure cgroup drift interval = %s, want disabled", interval)
	}

	inbound.setTCDataPlane(&retryTestTCRuntime{})
	if interval := inbound.interfaceDriftCheckInterval(); interval != tcDriftCheckInterval {
		t.Fatalf("TC drift interval = %s, want %s", interval, tcDriftCheckInterval)
	}
	inbound.takeTCDataPlane()

	inbound.setSharedRewrite(&sharedRewrite{})
	if interval := inbound.interfaceDriftCheckInterval(); interval != tcDriftCheckInterval {
		t.Fatalf("shared rewrite drift interval = %s, want %s", interval, tcDriftCheckInterval)
	}
	inbound.takeSharedRewrite()

	if interval := inbound.interfaceDriftCheckInterval(); interval != time.Duration(0) {
		t.Fatalf("cleared data-plane drift interval = %s, want disabled", interval)
	}
}

type testInterfaceNetworkManager struct {
	adapter.NetworkManager
	networkMonitor tun.NetworkUpdateMonitor
	defaultMonitor tun.DefaultInterfaceMonitor
	finder         control.InterfaceFinder
}

func (m *testInterfaceNetworkManager) NetworkMonitor() tun.NetworkUpdateMonitor {
	return m.networkMonitor
}

func (m *testInterfaceNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return m.defaultMonitor
}

func (m *testInterfaceNetworkManager) UpdateInterfaces() error { return nil }

func (m *testInterfaceNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return m.finder
}

type testNetworkUpdateMonitor struct {
	callbacks list.List[tun.NetworkUpdateCallback]
}

func (m *testNetworkUpdateMonitor) Start() error { return nil }

func (m *testNetworkUpdateMonitor) Close() error { return nil }

func (m *testNetworkUpdateMonitor) RegisterCallback(callback tun.NetworkUpdateCallback) *list.Element[tun.NetworkUpdateCallback] {
	return m.callbacks.PushBack(callback)
}

func (m *testNetworkUpdateMonitor) UnregisterCallback(element *list.Element[tun.NetworkUpdateCallback]) {
	m.callbacks.Remove(element)
}

func (m *testNetworkUpdateMonitor) callbackCount() int {
	return len(m.callbacks.Array())
}

type testDefaultInterfaceMonitor struct {
	current   *control.Interface
	callbacks list.List[tun.DefaultInterfaceUpdateCallback]
}

func (m *testDefaultInterfaceMonitor) Start() error { return nil }

func (m *testDefaultInterfaceMonitor) Close() error { return nil }

func (m *testDefaultInterfaceMonitor) DefaultInterface() *control.Interface { return m.current }

func (m *testDefaultInterfaceMonitor) OverrideAndroidVPN() bool { return false }

func (m *testDefaultInterfaceMonitor) AndroidVPNEnabled() bool { return false }

func (m *testDefaultInterfaceMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return m.callbacks.PushBack(callback)
}

func (m *testDefaultInterfaceMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.callbacks.Remove(element)
}

func (m *testDefaultInterfaceMonitor) RegisterMyInterface(string) {}

func (m *testDefaultInterfaceMonitor) MyInterfaces() []string { return nil }

func (m *testDefaultInterfaceMonitor) callbackCount() int {
	return len(m.callbacks.Array())
}

func (m *testDefaultInterfaceMonitor) emit(networkInterface *control.Interface) {
	m.current = networkInterface
	for _, callback := range m.callbacks.Array() {
		callback(networkInterface, 0)
	}
}

func TestTCHandoverSupersedesFailedGeneration(t *testing.T) {
	monitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "wlan0", Index: 8, MTU: 1500}}
	updates := make(chan struct{}, 1)
	plane := &testTCRuntime{setNetworkGeneration: func(g uint32) error {
		if g == 2 {
			return errors.New("transient generation failure")
		}
		return nil
	}}
	inbound := &Inbound{
		logger:         logger.NOP(),
		networkManager: &testInterfaceNetworkManager{defaultMonitor: monitor, finder: control.NewDefaultInterfaceFinder()},
		inboundWorkers: inboundWorkers{interfaceMonitor: tcInterfaceMonitor{network: &testNetworkUpdateMonitor{}, updates: updates}},
	}
	inbound.setTCDataPlane(plane)
	inbound.InterfaceUpdated(context.Background())
	if inbound.pendingTCNetworkGenerationValue() != 2 {
		t.Fatal("failed generation was not queued")
	}
	// Resume before the pending retry. A recreated interface can have the
	// same name but a new index and MTU.
	monitor.current = &control.Interface{Name: "wlan0", Index: 21, MTU: 1400}
	inbound.defaultInterfaceUpdated(nil, 0)
	inbound.defaultInterfaceUpdated(monitor.current, 0)
	inbound.InterfaceUpdated(context.Background())
	if inbound.pendingTCNetworkGenerationValue() != 0 || len(updates) != 1 {
		t.Fatal("latest generation did not supersede queued retry")
	}
	<-updates
	inbound.updateTCInterfaces(context.Background())
	if !slices.Equal(plane.networkGenerations, []uint32{2, 3}) {
		t.Fatalf("replayed stale generation: %v", plane.networkGenerations)
	}
}
