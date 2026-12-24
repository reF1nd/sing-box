//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"runtime"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
)

func TestUpdateSharedRewriteFlowPressure(t *testing.T) {
	usage := commonEBPF.MapUsage{Capacity: 100}
	active, rounds, entered, exited := updateSharedFlowPressure(false, 0, usage)
	if active || rounds != 0 || entered || exited {
		t.Fatal("empty map unexpectedly entered pressure mode")
	}
	usage.Entries = 70
	active, rounds, entered, exited = updateSharedFlowPressure(active, rounds, usage)
	if !active || !entered || exited {
		t.Fatal("70% map usage did not enter pressure mode")
	}
	usage.Entries = 50
	for expected := uint32(1); expected < sharedFlowPressureExitRounds; expected++ {
		active, rounds, entered, exited = updateSharedFlowPressure(active, rounds, usage)
		if !active || rounds != expected || entered || exited {
			t.Fatalf("unexpected pressure exit state at round %d", expected)
		}
	}
	active, rounds, entered, exited = updateSharedFlowPressure(active, rounds, usage)
	if active || rounds != 0 || entered || !exited {
		t.Fatal("pressure mode did not exit after stable low usage")
	}
}

func TestFlowUsagePressure(t *testing.T) {
	usage := commonEBPF.MapUsage{Capacity: 100}
	if flowUsagePressure(false, usage) {
		t.Fatal("empty flow usage unexpectedly entered pressure mode")
	}
	usage.Entries = 70
	if !flowUsagePressure(false, usage) {
		t.Fatal("70% flow usage did not enter pressure mode")
	}
	usage.Entries = 50
	if flowUsagePressure(true, usage) {
		t.Fatal("50% flow usage did not reach the pressure exit threshold")
	}
	usage.Entries = 49
	if flowUsagePressure(true, usage) {
		t.Fatal("flow usage pressure did not clear below exit threshold")
	}
}

func TestSharedFlowWakeMaintainsPressureSweeps(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 80, Capacity: 100}
	knownPressure, sweepRequested := updateSharedFlowWakeState(true, true, false, usage)
	if !knownPressure || !sweepRequested {
		t.Fatalf("pressure wake did not request a maintenance sweep: known=%v requested=%v", knownPressure, sweepRequested)
	}

	usage.Entries = 40
	knownPressure, sweepRequested = updateSharedFlowWakeState(true, true, false, usage)
	if knownPressure || !sweepRequested {
		t.Fatalf("pressure recovery wake stopped maintenance before exit rounds: known=%v requested=%v", knownPressure, sweepRequested)
	}
}

func TestSharedFlowWakeContinuesIncompleteScan(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 0, Capacity: 100}
	knownPressure, sweepRequested := updateSharedFlowWakeState(false, false, true, usage)
	if knownPressure || !sweepRequested {
		t.Fatalf("incomplete scan wake was not scheduled: known=%v requested=%v", knownPressure, sweepRequested)
	}
}

func TestSharedRewriteReadyIgnoresInactiveRuntime(t *testing.T) {
	shared := &sharedRewrite{}
	shared.setDataPlane(newSharedKernelRuntime(sharedKernelRuntimeHooks{}, 0))
	shared.sharedRewriteReady([]string{"wlan0(tcx)"})
	if shared.janitorCancel != nil || shared.janitorDone != nil {
		t.Fatal("stale ready callback started the shared flow janitor")
	}
}

// TestSharedRewriteDiagnosticsDoesNotRaceWithClose exercises the sing-box API
// diagnostics read concurrently with data-plane teardown under go test -race.
func TestSharedRewriteDiagnosticsDoesNotRaceWithClose(t *testing.T) {
	inbound := &Inbound{udpTimeout: time.Minute}
	shared := newSharedRewrite(inbound, option.EBPFSharedOptions{})
	inbound.setSharedRewrite(shared)
	shared.setDataPlane(newSharedKernelRuntime(shared.kernelRuntimeHooks(), 1))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for round := 0; round < 2000; round++ {
			inbound.Diagnostics()
		}
	}()
	if err := shared.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-done
}

func TestSharedRewriteBypassFlowCacheCapacity(t *testing.T) {
	defaultCapacity := commonEBPF.DefaultSharedPacketRewriteMapCapacity()
	if runtime.GOOS == "android" {
		defaultCapacity = commonEBPF.CompactSharedPacketRewriteMapCapacity()
	}

	prefix := netip.MustParsePrefix("198.51.100.0/24")
	mac := commonEBPF.MACAddress{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	var ruleSetConfig option.RuleSet
	if err := json.UnmarshalContext(t.Context(), []byte(`{"type":"inline","tag":"direct-ip","rules":[{"ip_cidr":"198.51.100.0/24"}]}`), &ruleSetConfig); err != nil {
		t.Fatalf("unmarshal test rule-set: %v", err)
	}
	ruleSet, err := R.NewLocalRuleSet(t.Context(), nil, "direct-ip", ruleSetConfig)
	if err != nil {
		t.Fatalf("create test rule-set: %v", err)
	}

	cases := []struct {
		name     string
		inbound  *Inbound
		options  option.EBPFSharedOptions
		wantFull bool
	}{
		{
			name:     "no bypass policy shrinks cache to 1",
			inbound:  &Inbound{},
			wantFull: false,
		},
		{
			name: "port-only pre-match does not require bypass flow cache",
			inbound: &Inbound{
				preMatch: packetPolicy{
					ports: []commonEBPF.PortDecision{
						{Protocol: commonEBPF.ProtocolTCP, Port: 443, Action: commonEBPF.DecisionPass},
					},
				},
			},
			wantFull: false,
		},
		{
			name:     "default bypass_private_address keeps full cache",
			inbound:  &Inbound{sharedBypassPrivate: true},
			wantFull: true,
		},
		{
			name: "static route destination bypass keeps full cache",
			inbound: &Inbound{
				preMatch: packetPolicy{destinations: []netip.Prefix{prefix}},
			},
			wantFull: true,
		},
		{
			name: "static route source CIDR bypass keeps full cache",
			inbound: &Inbound{
				preMatch: packetPolicy{sources: []netip.Prefix{prefix}},
			},
			wantFull: true,
		},
		{
			name: "static route source MAC bypass keeps full cache",
			inbound: &Inbound{
				preMatch: packetPolicy{sourceMAC: []commonEBPF.MACAddress{mac}},
			},
			wantFull: true,
		},
		{
			name: "static route rule-set bypass keeps full cache",
			inbound: &Inbound{
				preMatch: packetPolicy{sets: []adapter.RuleSet{ruleSet}},
			},
			wantFull: true,
		},
		{
			name: "configured bypass rule-set keeps full cache",
			inbound: &Inbound{
				sharedBypassRules: bypassRuleSetState{ruleSets: []adapter.RuleSet{ruleSet}},
			},
			wantFull: true,
		},
		{
			name:     "explicit include source CIDR keeps full cache",
			inbound:  &Inbound{},
			options:  option.EBPFSharedOptions{IncludeSourceCIDR: []netip.Prefix{prefix}},
			wantFull: true,
		},
		{
			name:     "explicit exclude MAC keeps full cache",
			inbound:  &Inbound{},
			options:  option.EBPFSharedOptions{ExcludeMACAddress: []string{"02:00:00:00:00:01"}},
			wantFull: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shared := newSharedRewrite(tc.inbound, tc.options)
			want := uint32(1)
			if tc.wantFull {
				want = defaultCapacity.Bypass
			}
			if shared.mapCapacity.Bypass != want {
				t.Fatalf("Bypass map capacity = %d, want %d", shared.mapCapacity.Bypass, want)
			}
		})
	}
}
