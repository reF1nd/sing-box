//go:build with_ebpf && (linux || android)

package ebpf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type captureLogger struct {
	debugMessages []string
	infoMessages  []string
}

type diagnosticStatsTracker struct {
	processTrackerOwner
	err error
}

func (t diagnosticStatsTracker) Stats() (commonEBPF.ProcessTrackerStats, error) {
	return commonEBPF.ProcessTrackerStats{}, t.err
}

func TestCounterSampleValidityAndInstanceIdentity(t *testing.T) {
	i := &Inbound{}
	tracker := &diagnosticStatsTracker{err: errors.New("counter map unavailable")}
	i.processTracker = tracker
	failed := i.Diagnostics()
	if len(failed.CounterSamples) != 1 || failed.CounterSamples[0].Available ||
		failed.CounterSamples[0].Error != "counter map unavailable" || failed.CounterSamples[0].ObservedAt.IsZero() {
		t.Fatalf("failed read reported as zero: %+v", failed.CounterSamples)
	}
	tracker.err = nil
	valid := i.Diagnostics()
	if valid.CounterSamples[0].InstanceID == "" || valid.CounterSamples[0].InstanceID != failed.CounterSamples[0].InstanceID {
		t.Fatal("source lifetime changed without replacing its owner")
	}
	i.processTracker = &diagnosticStatsTracker{}
	replaced := i.Diagnostics()
	if replaced.CounterSamples[0].InstanceID == valid.CounterSamples[0].InstanceID {
		t.Fatal("replacement source reused old counter identity")
	}
	if !valid.CounterSamples[0].Available || valid.CounterSamples[0].Error != "" || valid.Counters.ProcessOwnerUpdateFailures != 0 {
		t.Fatalf("valid zero not preserved: %+v", valid.CounterSamples)
	}
	other := (&Inbound{}).Diagnostics()
	if failed.InstanceID == "" || failed.InstanceID != valid.InstanceID || failed.InstanceID == other.InstanceID {
		t.Fatal("diagnostics must identify the lifetime of an inbound")
	}
	api := diagnosticsForAPI(failed)
	if api.InstanceID != failed.InstanceID || api.CounterSamples[0].Available || api.CounterSamples[0].Error == "" {
		t.Fatalf("API lost sample validity: %+v", api)
	}
}

func TestBackendSelectionSnapshotIsolation(t *testing.T) {
	states := commonEBPF.BackendSelections{"listener": {
		Requested: "sockmap", Probed: "pass", Selected: "direct", Verified: true, Stage: "registration",
		FallbackAttempts: []commonEBPF.SelfBypassFallbackAttempt{{Candidate: "sockmap", Reason: "rejected"}},
	}}
	selections := make(map[string]adapter.EBPFBackendSelection)
	appendBackendSelections(selections, "tc.", states)
	api := diagnosticsForAPI(EBPFDiagnostics{
		Selections:  selections,
		Attachments: []EBPFAttachmentDiagnostics{{Selections: selections}},
	})
	selection := selections["tc.listener"]
	selection.FallbackAttempts[0].Reason = "mutated"
	selections["tc.listener"] = selection
	for _, snapshot := range []map[string]adapter.EBPFBackendSelection{api.Selections, api.Attachments[0].Selections} {
		if snapshot["tc.listener"].Selected != "direct" || snapshot["tc.listener"].FallbackAttempts[0].Reason != "rejected" {
			t.Fatal("API snapshot aliases live selection state")
		}
	}
	if states["listener"].FallbackAttempts[0].Reason != "rejected" {
		t.Fatal("adapter conversion aliases the library state")
	}
}

func TestKernelRuntimeCancellationWhileAnotherRequestRuns(t *testing.T) {
	i := &Inbound{}
	i.kernelRuntimeAPIOnce.Do(func() { i.kernelRuntimeAPIGate = make(chan struct{}, 1) })
	i.kernelRuntimeAPIGate <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := i.EBPFKernelRuntime(ctx)
	if result.MapOccupancy.Status != "unknown" || result.MapOccupancy.Error != context.Canceled.Error() || !i.kernelRuntimeAPIAt.IsZero() {
		t.Fatalf("cancelled request was cached or reported healthy: %+v", result)
	}
}

func TestClosedTCCountersAreUnavailable(t *testing.T) {
	i := &Inbound{}
	i.tcDataPlane = &testTCRuntime{backend: &commonEBPF.TCBackend{}}
	snapshot := i.Diagnostics()
	if len(snapshot.CounterSamples) != 1 || snapshot.CounterSamples[0].Source != "tc" || snapshot.CounterSamples[0].Available || snapshot.CounterSamples[0].Error == "" {
		t.Fatalf("closed TC stats silently became zero: %+v", snapshot.CounterSamples)
	}
}

func TestStructuredEBPFEventIsJSON(t *testing.T) {
	message := ebpfStructuredEvent("tc_runtime", map[string]any{
		"network": "tcp,udp",
		"count":   2,
	})
	var decoded map[string]any
	if err := json.Unmarshal([]byte(message), &decoded); err != nil {
		t.Fatalf("structured event is not JSON: %v", err)
	}
	if decoded["event"] != "tc_runtime" || decoded["network"] != "tcp,udp" {
		t.Fatalf("unexpected structured event: %v", decoded)
	}
}

func (l *captureLogger) Trace(args ...any) {}
func (l *captureLogger) Debug(args ...any) {
	var builder strings.Builder
	for _, arg := range args {
		if text, ok := arg.(string); ok {
			builder.WriteString(text)
		}
	}
	l.debugMessages = append(l.debugMessages, builder.String())
}
func (l *captureLogger) Info(args ...any) {
	var builder strings.Builder
	for _, arg := range args {
		if text, ok := arg.(string); ok {
			builder.WriteString(text)
		}
	}
	l.infoMessages = append(l.infoMessages, builder.String())
}
func (l *captureLogger) Warn(args ...any)  {}
func (l *captureLogger) Error(args ...any) {}
func (l *captureLogger) Fatal(args ...any) {}
func (l *captureLogger) Panic(args ...any) {}

func (l *captureLogger) TraceContext(context.Context, ...any)        {}
func (l *captureLogger) DebugContext(_ context.Context, args ...any) { l.Debug(args...) }
func (l *captureLogger) InfoContext(ctx context.Context, args ...any) {
	l.Info(args...)
}
func (l *captureLogger) WarnContext(context.Context, ...any)  {}
func (l *captureLogger) ErrorContext(context.Context, ...any) {}
func (l *captureLogger) FatalContext(context.Context, ...any) {}
func (l *captureLogger) PanicContext(context.Context, ...any) {}

// TestDiagnosticsReportsWaitingForInterfaceWhenNothingIsAttachedYet covers
// the state that is not a failure at all: a data plane is configured but no
// matching interface exists yet, so there is nothing to attach to.
func TestDiagnosticsReportsWaitingForInterfaceWhenNothingIsAttachedYet(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, "")}
	diagnostics := inbound.Diagnostics()
	if diagnostics.SchemaVersion != adapter.EBPFDiagnosticsSchemaVersion || diagnostics.ObservedAt.IsZero() {
		t.Fatalf("diagnostics metadata = version %d at %v, want schema version %d and timestamp", diagnostics.SchemaVersion, diagnostics.ObservedAt, adapter.EBPFDiagnosticsSchemaVersion)
	}
	if diagnostics.State != EBPFDiagnosticsStateWaitingForInterface {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateWaitingForInterface)
	}
	if len(diagnostics.Attachments) != 0 {
		t.Fatalf("attachments = %v, want none", diagnostics.Attachments)
	}
}

func TestEBPFDiagnosticsUsesShortRequestDrivenCache(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, "")}
	first := inbound.EBPFDiagnostics()
	second := inbound.EBPFDiagnostics()
	if !first.ObservedAt.Equal(second.ObservedAt) {
		t.Fatalf("cache miss inside TTL: first=%v second=%v", first.ObservedAt, second.ObservedAt)
	}
	firstRuntime := inbound.EBPFKernelRuntime(context.Background())
	secondRuntime := inbound.EBPFKernelRuntime(context.Background())
	if !firstRuntime.ObservedAt.Equal(secondRuntime.ObservedAt) {
		t.Fatalf("kernel runtime cache miss inside TTL: first=%v second=%v", firstRuntime.ObservedAt, secondRuntime.ObservedAt)
	}
}

func TestEBPFDiagnosticsIncludesEffectiveCgroupPaths(t *testing.T) {
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{

		Local: adapter.EBPFPathDiagnostics{
			CgroupAttachMode: "legacy_exclusive",
		},
		UDP: adapter.EBPFUDPStatus{
			CleanupMode:          "lru_fallback",
			UserspaceCleanupMode: "deadline",
			StorageMode:          "socket_storage",
			TimeMode:             "coarse",
		},
	})
	if diagnostics.Local.CgroupAttachMode != "legacy_exclusive" ||
		diagnostics.UDP.CleanupMode != "lru_fallback" ||
		diagnostics.UDP.UserspaceCleanupMode != "deadline" ||
		diagnostics.UDP.StorageMode != "socket_storage" ||
		diagnostics.UDP.TimeMode != "coarse" {
		t.Fatalf("effective cgroup paths were not propagated: %+v", diagnostics)
	}
}

func TestEBPFDiagnosticsPreservesSelfBypassPath(t *testing.T) {
	reclaimLastAt := time.Unix(123, 0)
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{

		SelfBypass: adapter.EBPFSelfBypassDiagnostics{
			Decision:         "cgroup_tgid",
			Producer:         "userspace_control",
			Visibility:       "cookie_hash",
			Cleanup:          "userspace_unregister",
			Attachment:       "bpf_link",
			Reclaim:          "proc_fd_reclaim",
			FallbackReason:   "socket_release_unavailable",
			ReclaimAttempts:  3,
			ReclaimedSockets: 2,
			ReclaimFailures:  1,
			ReclaimLastAt:    &reclaimLastAt,
			StorageFailures:  4,
			CookieFallbacks:  5,
		},
	})
	if diagnostics.SelfBypass.Decision != "cgroup_tgid" ||
		diagnostics.SelfBypass.Producer != "userspace_control" ||
		diagnostics.SelfBypass.Visibility != "cookie_hash" ||
		diagnostics.SelfBypass.Cleanup != "userspace_unregister" ||
		diagnostics.SelfBypass.Attachment != "bpf_link" ||
		diagnostics.SelfBypass.Reclaim != "proc_fd_reclaim" ||
		diagnostics.SelfBypass.FallbackReason != "socket_release_unavailable" ||
		diagnostics.SelfBypass.ReclaimAttempts != 3 ||
		diagnostics.SelfBypass.ReclaimedSockets != 2 ||
		diagnostics.SelfBypass.ReclaimFailures != 1 ||
		diagnostics.SelfBypass.StorageFailures != 4 ||
		diagnostics.SelfBypass.CookieFallbacks != 5 ||
		diagnostics.SelfBypass.ReclaimLastAt == nil || !diagnostics.SelfBypass.ReclaimLastAt.Equal(reclaimLastAt) {
		t.Fatalf("self-bypass diagnostics were not preserved: %+v", diagnostics)
	}
}

func TestEBPFDiagnosticsPreservesUDPAdmissionCounters(t *testing.T) {
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{

		UDP: adapter.EBPFUDPStatus{
			NAT: UDPNATDiagnostics{
				RedirectAdmissionFailures:    1,
				UDPTokenAdmissionFailures:    2,
				UDPTokenReverseFailures:      3,
				UDPPeerAdmissionFailures:     4,
				TCPPeerAdmissionFailures:     5,
				UDPRecoveryAdmissionFailures: 6,
			},
		},
	})
	if diagnostics.UDP.NAT.RedirectAdmissionFailures != 1 ||
		diagnostics.UDP.NAT.UDPTokenAdmissionFailures != 2 ||
		diagnostics.UDP.NAT.UDPTokenReverseFailures != 3 ||
		diagnostics.UDP.NAT.UDPPeerAdmissionFailures != 4 ||
		diagnostics.UDP.NAT.TCPPeerAdmissionFailures != 5 ||
		diagnostics.UDP.NAT.UDPRecoveryAdmissionFailures != 6 {
		t.Fatalf("UDP admission counters were not preserved: %+v", diagnostics.UDP.NAT)
	}
}

func TestEBPFDiagnosticsIncludesEffectiveTCState(t *testing.T) {
	observedHealth := time.Unix(1700000000, 0)
	observedReconcile := observedHealth.Add(time.Second)
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{
		SchemaVersion: adapter.EBPFDiagnosticsSchemaVersion,
		TC: adapter.EBPFTCStatus{
			BackendMode:            "socket_assign",
			ListenerLookupMode:     "sockmap",
			AttachmentMode:         "tcx",
			DeliveryInterface:      "sb-delivery0",
			DeliveryInterfaceIndex: 42,
			RoutingMark:            1 << 29,
			RoutingTable:           2022,
			RoutingPriority:        10000,
			RoutingSlot:            2,
			AttachmentCount:        2,
			RetiredAttachmentCount: 1,
			RetiredDeliveryCount:   1,
			RequiresRebuild:        false,
			HealthStatus:           "attached",
			LastHealthCheckAt:      &observedHealth,
			LastReconcileAt:        &observedReconcile,
			NetworkGeneration:      3,
		},
	})
	if diagnostics.SchemaVersion != adapter.EBPFDiagnosticsSchemaVersion || diagnostics.TC.BackendMode != "socket_assign" ||
		diagnostics.TC.ListenerLookupMode != "sockmap" || diagnostics.TC.AttachmentMode != "tcx" ||
		diagnostics.TC.DeliveryInterfaceIndex != 42 || diagnostics.TC.AttachmentCount != 2 ||
		diagnostics.TC.NetworkGeneration != 3 || diagnostics.TC.RoutingSlot != 2 || diagnostics.TC.LastHealthCheckAt == nil ||
		!diagnostics.TC.LastHealthCheckAt.Equal(observedHealth) || diagnostics.TC.LastReconcileAt == nil ||
		!diagnostics.TC.LastReconcileAt.Equal(observedReconcile) {
		t.Fatalf("effective TC state was not propagated: %+v", diagnostics)
	}
}

func TestEBPFDiagnosticsSchemaVersionIncludesEffectiveRuntimeFields(t *testing.T) {
	if adapter.EBPFDiagnosticsSchemaVersion != 40 {
		t.Fatalf("schema version = %d, want 40 after cgroup maintenance cost diagnostics update", adapter.EBPFDiagnosticsSchemaVersion)
	}
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{
		SchemaVersion: adapter.EBPFDiagnosticsSchemaVersion,
		Local: adapter.EBPFPathDiagnostics{
			CgroupAttachMode: "link_create",
		},
	})
	if diagnostics.SchemaVersion != 40 {
		t.Fatalf("diagnostics schema version = %d, want 40", diagnostics.SchemaVersion)
	}
}

func TestCurrentIssueDoesNotReuseHistoricalWarning(t *testing.T) {
	diagnostics := EBPFDiagnostics{
		State: EBPFDiagnosticsStateNormal,
		Recovery: adapter.EBPFRecoveryStatus{
			LastError: "previous network failure",
		},
		Local: adapter.EBPFPathDiagnostics{
			BypassRuleSet: scopedBypassRuleSetDiagnostics{Consistent: true},
		},
		Shared: adapter.EBPFPathDiagnostics{
			BypassRuleSet: scopedBypassRuleSetDiagnostics{Consistent: true},
		},
		Policy: adapter.EBPFPolicyStatus{
			Epoch: EBPFPolicyEpochDiagnostics{Converged: true},
		},
	}
	if issue := deriveCurrentIssue(diagnostics); issue != "" {
		t.Fatalf("historical warning became current issue: %q", issue)
	}
	diagnostics.Recovery.Pending = true
	if issue := deriveCurrentIssue(diagnostics); issue != "recovery_pending" {
		t.Fatalf("pending recovery issue = %q", issue)
	}
	diagnostics.Recovery.Pending = false
	diagnostics.TC.Assignment.Failure = "lookup failed"
	if issue := deriveCurrentIssue(diagnostics); issue != "tc_maintenance_failed" {
		t.Fatalf("maintenance issue = %q", issue)
	}
	diagnostics.TC.Assignment.Failure = ""
	if issue := deriveCurrentIssue(diagnostics); issue != "" {
		t.Fatalf("completed recovery retained current issue: %q", issue)
	}
}

func TestDiagnosticsReportsWaitingSharedInterface(t *testing.T) {
	inbound := &Inbound{
		dataPlanes:    newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite),
		sharedOptions: option.EBPFSharedOptions{Interface: []string{"wlan2", "rmnet0"}},
	}
	diagnostics := inbound.Diagnostics()
	if diagnostics.State != EBPFDiagnosticsStateWaitingForInterface {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateWaitingForInterface)
	}
	if len(diagnostics.WaitingRoles) != 1 || diagnostics.WaitingRoles[0] != "shared" {
		t.Fatalf("waiting roles = %v, want [shared]", diagnostics.WaitingRoles)
	}
	if len(diagnostics.WaitingInterfaces) != 2 || diagnostics.WaitingInterfaces[0] != "wlan2" || diagnostics.WaitingInterfaces[1] != "rmnet0" {
		t.Fatalf("waiting interfaces = %v, want [wlan2 rmnet0]", diagnostics.WaitingInterfaces)
	}
}

func TestDiagnosticsDoesNotReportCgroupAsWaitingForInterface(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneCgroup, false, "")}
	diagnostics := inbound.Diagnostics()
	if diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateNeedsAttention)
	}
	if len(diagnostics.WaitingRoles) != 0 || len(diagnostics.WaitingInterfaces) != 0 {
		t.Fatalf("cgroup diagnostics reported interface wait: roles=%v interfaces=%v", diagnostics.WaitingRoles, diagnostics.WaitingInterfaces)
	}
}

func TestEBPFDiagnosticsExposePolicyEpochConvergence(t *testing.T) {
	diagnostics := diagnosticsForAPI(EBPFDiagnostics{

		Policy: adapter.EBPFPolicyStatus{
			Epoch: EBPFPolicyEpochDiagnostics{
				LocalConfirmed:  7,
				LocalExpected:   8,
				SharedConfirmed: 4,
				SharedExpected:  4,
				Converged:       false,
			},
		},
	})
	if diagnostics.Policy.Epoch.LocalConfirmed != 7 || diagnostics.Policy.Epoch.LocalExpected != 8 ||
		diagnostics.Policy.Epoch.SharedConfirmed != 4 || diagnostics.Policy.Epoch.SharedExpected != 4 ||
		diagnostics.Policy.Epoch.Converged {
		t.Fatalf("policy epoch was not propagated: %+v", diagnostics.Policy.Epoch)
	}
}

func TestKernelRuntimeForAPI(t *testing.T) {
	observedAt := time.UnixMilli(1700000000123)
	diagnostics := kernelRuntimeForAPI(observedAt, commonEBPF.RuntimeState{
		Programs: []commonEBPF.RuntimeProgram{{
			ID:       42,
			Name:     "sb_share_ingress",
			MapCount: 2,
		}},
		ProgramsError: errors.New("program enumeration denied"),
		MapOccupancy: commonEBPF.MapOccupancyReport{
			Status: "unknown",
			Maps: []commonEBPF.MapOccupancy{{
				ID: 9, Name: "sb_shared_flows", Category: "runtime", Type: "LRUHash", MaxEntries: 4096,
				Entries: 3, Supported: true,
				AllocationMode: "dynamic", OccupancyReason: "test_reason", ObservationFallback: "kernel_count_unavailable",
				EntryBreakdown: []commonEBPF.MapEntryCount{{Kind: "policy_bypass", Entries: 3}},
			}},
			Error: "map enumeration incomplete",
		},
	})
	if !diagnostics.ObservedAt.Equal(observedAt) || diagnostics.ProgramsError != "program enumeration denied" {
		t.Fatalf("unexpected runtime metadata: %+v", diagnostics)
	}
	if len(diagnostics.Programs) != 1 || diagnostics.Programs[0].ID != 42 || diagnostics.Programs[0].MapCount != 2 {
		t.Fatalf("unexpected programs: %+v", diagnostics.Programs)
	}
	if diagnostics.MapOccupancy.Status != "unknown" || diagnostics.MapOccupancy.Error != "map enumeration incomplete" ||
		len(diagnostics.MapOccupancy.Maps) != 1 || diagnostics.MapOccupancy.Maps[0].Entries != 3 ||
		diagnostics.MapOccupancy.Maps[0].Category != "runtime" ||
		diagnostics.MapOccupancy.Maps[0].AllocationMode != "dynamic" || diagnostics.MapOccupancy.Maps[0].OccupancyReason != "test_reason" ||
		diagnostics.MapOccupancy.Maps[0].ObservationFallback != "kernel_count_unavailable" ||
		len(diagnostics.MapOccupancy.Maps[0].EntryBreakdown) != 1 || diagnostics.MapOccupancy.Maps[0].EntryBreakdown[0].Entries != 3 {
		t.Fatalf("unexpected map occupancy: %+v", diagnostics.MapOccupancy)
	}
}

// TestDiagnosticsReportsNormalWithAHealthyAttachment covers the ordinary
// case: local TC configured and actually attached to an interface, nothing
// failing, no rollback anomaly.
func TestDiagnosticsReportsNormalWithAHealthyAttachment(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, "")}
	inbound.tcDataPlane = &testTCRuntime{
		attachments: []commonEBPF.AttachmentInfo{{
			InterfaceName:  "eth0",
			InterfaceIndex: 2,
			Role:           "local",
			Mechanism:      "tcx",
		}},
	}
	diagnostics := inbound.Diagnostics()
	if diagnostics.State != EBPFDiagnosticsStateNormal {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateNormal)
	}
	if diagnostics.Recovery.CurrentIssue != "" {
		t.Fatalf("healthy attachment reported a current issue: %q", diagnostics.Recovery.CurrentIssue)
	}
	if len(diagnostics.Attachments) != 1 || diagnostics.Attachments[0].InterfaceName != "eth0" {
		t.Fatalf("attachments = %+v, want one entry for eth0", diagnostics.Attachments)
	}
	if diagnostics.Attachments[0].Mechanism != "tcx" || diagnostics.Attachments[0].Role != "local" {
		t.Fatalf("attachment = %+v, want mechanism=tcx role=local", diagnostics.Attachments[0])
	}
}

// TestDiagnosticsReportsRecoveringWhileAGeneralFailureIsOutstanding proves
// recordTCUpdateOutcome's wiring: a Recoverable outcome from the update loop
// shows up as RecoveryPending and the "recovering" state, without needing a
// real interface at all.
func TestDiagnosticsReportsRecoveringWhileAGeneralFailureIsOutstanding(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	diagnostics := inbound.Diagnostics()
	if !diagnostics.Recovery.Pending {
		t.Fatal("RecoveryPending = false, want true with a Recoverable general outcome")
	}
	if diagnostics.State != EBPFDiagnosticsStateRecovering {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateRecovering)
	}
}

// TestDiagnosticsRecordsRecoveryTimeOnTransitionToSettled proves
// LastRecoveryAt is set exactly when a previously-Recoverable component
// transitions to Settled, not on every Settled round (which would make it
// meaningless -- almost every round is Settled).
func TestDiagnosticsRecordsRecoveryTimeOnTransitionToSettled(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if diagnostics := inbound.Diagnostics(); diagnostics.Recovery.LastRecoveryAt != nil {
		t.Fatalf("LastRecoveryAt = %v, want nil before any failure ever happened", diagnostics.Recovery.LastRecoveryAt)
	}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if diagnostics := inbound.Diagnostics(); diagnostics.Recovery.LastRecoveryAt != nil {
		t.Fatalf("LastRecoveryAt = %v, want nil while still failing", diagnostics.Recovery.LastRecoveryAt)
	}
	before := time.Now()
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	diagnostics := inbound.Diagnostics()
	if diagnostics.Recovery.LastRecoveryAt == nil {
		t.Fatal("LastRecoveryAt = nil, want set after a Recoverable -> Settled transition")
	}
	if diagnostics.Recovery.LastRecoveryAt.Before(before) {
		t.Fatalf("LastRecoveryAt = %v, want at or after %v", diagnostics.Recovery.LastRecoveryAt, before)
	}
}

// TestDiagnosticsReportsNeedsAttentionWhenUnrecoverable is an independent
// review's finding: an Unrecoverable component (the backend reported
// itself closed or requiring a rebuild the scheduler cannot perform on its
// own) was not checked anywhere in deriveDiagnosticsState at all --
// RecoveryPending only ever looked for Recoverable, so an Unrecoverable
// shared packet-rewrite backend with its attachment record still present
// (attachmentHasRole is satisfied, so waiting_for_interface never
// triggers either) fell all the way through to State=normal, exactly the
// state an operator would least expect for a backend that has given up.
func TestDiagnosticsReportsNeedsAttentionWhenUnrecoverable(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(false, "", true, sharedDataPlanePacketRewrite), udpTimeout: time.Minute}
	shared := newSharedRewrite(inbound, option.EBPFSharedOptions{})
	shared.setDataPlane(&testSharedKernelRuntime{
		attachments: []commonEBPF.AttachmentInfo{{
			InterfaceName:  "eth0",
			InterfaceIndex: 2,
			Role:           "shared",
			Mechanism:      "tcx",
		}},
	})
	inbound.setSharedRewrite(shared)
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteUnrecoverable,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	diagnostics := inbound.Diagnostics()
	if !diagnostics.Recovery.Unrecoverable {
		t.Fatal("RecoveryUnrecoverable = false, want true with an Unrecoverable shared-rewrite outcome")
	}
	if diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("state = %q, want %q", diagnostics.State, EBPFDiagnosticsStateNeedsAttention)
	}
}

func TestDiagnosticsIncludesBypassRuleSetRecovery(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteRecoverable,
	})
	if diagnostics := inbound.Diagnostics(); !diagnostics.Recovery.Pending {
		t.Fatal("RecoveryPending = false with a recoverable bypass_rule_set update")
	}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteUnrecoverable,
	})
	diagnostics := inbound.Diagnostics()
	if !diagnostics.Recovery.Unrecoverable || diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("unrecoverable bypass_rule_set diagnostics = %+v", diagnostics)
	}
}

// TestDiagnosticsUnrecoverableSurvivesAnUnknownRound ensures an unevaluated
// component cannot erase a previously reported unrecoverable state.
func TestDiagnosticsUnrecoverableSurvivesAnUnknownRound(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteUnrecoverable,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if diagnostics := inbound.Diagnostics(); diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("state after the Unrecoverable round = %q, want %q", diagnostics.State, EBPFDiagnosticsStateNeedsAttention)
	}
	// A later round that never re-evaluated sharedRewrite this time (its
	// zero value, Unknown) must not be read as "settled".
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	diagnostics := inbound.Diagnostics()
	if !diagnostics.Recovery.Unrecoverable {
		t.Fatal("RecoveryUnrecoverable = false after an Unknown round, want the prior Unrecoverable result preserved")
	}
	if diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("state after the Unknown round = %q, want %q (an Unknown round must not erase an unresolved fault)", diagnostics.State, EBPFDiagnosticsStateNeedsAttention)
	}
}

// TestDiagnosticsUDPSessionCountIncludesSharedPacketRewriteClients covers a
// packet-rewrite-only inbound with no local UDP client table.
func TestDiagnosticsUDPSessionCountIncludesSharedPacketRewriteClients(t *testing.T) {
	inbound := &Inbound{udpTimeout: time.Minute}
	shared := newSharedRewrite(inbound, option.EBPFSharedOptions{})
	inbound.setSharedRewrite(shared)
	shared.sharedUDPClientTable.loadOrCreate(udpSessionKey{
		Source: netip.MustParseAddrPort("192.0.2.1:12345"),
		Scope:  udpSessionScopeSharedRewrite,
	})

	diagnostics := inbound.Diagnostics()
	if diagnostics.UDP.SessionCount != 1 {
		t.Fatalf("UDPSessionCount = %d, want 1 with one live shared packet-rewrite UDP client and no local clients", diagnostics.UDP.SessionCount)
	}
}

// TestDiagnosticsReportsNeedsAttentionWhenBypassRuleSetIsInconsistent proves
// the one state that is not expected to self-heal on its own gets reported
// distinctly from an ordinary in-progress recovery.
func TestDiagnosticsReportsNeedsAttentionWhenBypassRuleSetIsInconsistent(t *testing.T) {
	inbound := &Inbound{}
	inbound.localBypassRules.inconsistent = true
	diagnostics := inbound.Diagnostics()
	if diagnostics.Local.BypassRuleSet.Consistent {
		t.Fatal("LocalBypassRuleSet.Consistent = true, want false")
	}
	if diagnostics.State != EBPFDiagnosticsStateNeedsAttention {
		t.Fatalf("state = %s, want %s", diagnostics.State, EBPFDiagnosticsStateNeedsAttention)
	}
}

// TestDiagnosticsLastErrorPicksTheMostRecentAcrossCategories proves the
// cross-category "most recent wins" selection actually compares timestamps
// rather than, say, always preferring one fixed category.
func TestDiagnosticsLastErrorPicksTheMostRecentAcrossCategories(t *testing.T) {
	inbound := &Inbound{}
	inbound.interfaceWarnings.topology.record(time.Now().Add(-time.Minute), "older: topology issue")
	inbound.policyWarnings.record(time.Now(), "newer: policy issue")
	diagnostics := inbound.Diagnostics()
	if !strings.Contains(diagnostics.Recovery.LastError, "newer: policy issue") {
		t.Fatalf("LastError = %q, want the more recent policy warning", diagnostics.Recovery.LastError)
	}
}

func TestDiagnosticsLastErrorIncludesSharedRewriteWarnings(t *testing.T) {
	inbound := &Inbound{}
	inbound.policyWarnings.record(time.Now().Add(-time.Minute), "older: policy issue")
	shared := &sharedRewrite{}
	shared.udpWarnings.originalDestination.record(time.Now(), "newer: shared UDP issue")
	inbound.setSharedRewrite(shared)
	diagnostics := inbound.Diagnostics()
	if diagnostics.Recovery.LastError != "newer: shared UDP issue" {
		t.Fatalf("LastError = %q, want the shared packet-rewrite warning", diagnostics.Recovery.LastError)
	}
}

// TestDiagnosticsWriteJSONRoundTrips proves the JSON writer actually
// produces valid, complete JSON matching the struct's fields -- not just
// that it doesn't panic.
func TestDiagnosticsWriteJSONRoundTrips(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, "")}
	diagnostics := inbound.Diagnostics()
	var buffer bytes.Buffer
	if err := diagnostics.WriteJSON(&buffer); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded EBPFDiagnostics
	if err := json.Unmarshal(buffer.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON: %v (input: %s)", err, buffer.String())
	}
	if decoded.State != diagnostics.State {
		t.Fatalf("decoded state = %s, want %s", decoded.State, diagnostics.State)
	}
}

// TestDiagnosticsWriteTextIncludesTheKeyFields covers the text-only fields.
func TestDiagnosticsWriteTextIncludesTheKeyFields(t *testing.T) {
	inbound := &Inbound{dataPlanes: newDataPlanePlan(true, localDataPlaneSocketAssign, false, "")}
	diagnostics := inbound.Diagnostics()
	var buffer bytes.Buffer
	if err := diagnostics.WriteText(&buffer); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	text := buffer.String()
	for _, want := range []string{
		"Tag:", "State:", "Attachments:", "Recovery pending:", "UDP sessions:", "UDP NAT:", "UDP reply sockets:",
		"tc_socket_lookup_failures=", "tc_sk_assign_failures=", "tc_assignment_update_failures=",
		"tc_local_fragment_passes=", "tc_shared_fragment_passes=",
		"shared_ingress_fragment_passes=", "shared_egress_fragment_passes=",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q; got:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"shared_ingress_passes=", "shared_egress_passes="} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("text output still reports removed counter %q; got:\n%s", unwanted, text)
		}
	}
	if strings.Contains(text, "Cgroup UDP recovery:") {
		t.Fatalf("non-cgroup text output includes cgroup recovery state; got:\n%s", text)
	}
	diagnostics.Local.DataPlane = localDataPlaneCgroup
	diagnostics.Recovery.CgroupRingbufDrops = 2
	diagnostics.Recovery.CgroupQueueOverflows = 3
	buffer.Reset()
	if err := diagnostics.WriteText(&buffer); err != nil {
		t.Fatalf("WriteText cgroup: %v", err)
	}
	if !strings.Contains(buffer.String(), "Cgroup UDP recovery: kernel_ringbuf_drops=2 userspace_queue_overflows=3") {
		t.Fatalf("cgroup text output did not distinguish recovery loss sources; got:\n%s", buffer.String())
	}
}

// TestLogStartupSummaryNamesEachRequiredFact checks enabled paths, mounts,
// waiting interfaces, and FakeIP coverage in the single Info line.
func TestLogStartupSummaryNamesEachRequiredFact(t *testing.T) {
	logger := &captureLogger{}
	inbound := &Inbound{
		dataPlanes:      newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		fakeIPICMPReply: true,
		logger:          logger,
	}
	inbound.logStartupSummary()

	if len(logger.debugMessages) != 0 || len(logger.infoMessages) != 1 {
		t.Fatalf("log calls: Debug=%d Info=%d, want Debug=0 Info=1", len(logger.debugMessages), len(logger.infoMessages))
	}
	message := logger.infoMessages[0]
	for _, want := range []string{`"event":"inbound_start"`, `"state":"waiting_for_interface"`, `"configured_paths":["local=socket_assign"]`, `"waiting_paths":["local"]`, `"fakeip_icmp":"enabled, not yet covering any attachment"`} {
		if !strings.Contains(message, want) {
			t.Fatalf("summary %q missing %q", message, want)
		}
	}
}

// TestLogStartupSummaryReportsAnActualAttachmentAndItsFakeIPICMPCoverage
// covers the other half: a real attachment gets named by interface and
// mechanism, and when fakeip_icmp actually covers it, that attachment name
// appears rather than the "not yet covering" fallback.
func TestLogStartupSummaryReportsAnActualAttachmentAndItsFakeIPICMPCoverage(t *testing.T) {
	logger := &captureLogger{}
	inbound := &Inbound{
		dataPlanes:      newDataPlanePlan(true, localDataPlaneSocketAssign, false, ""),
		fakeIPICMPReply: true,
		logger:          logger,
	}
	inbound.tcDataPlane = &testTCRuntime{
		attachments: []commonEBPF.AttachmentInfo{{
			InterfaceName: "eth0",
			Role:          "local",
			Mechanism:     "tcx",
			ICMPEchoReply: true,
		}},
	}
	inbound.logStartupSummary()

	if len(logger.debugMessages) != 0 || len(logger.infoMessages) != 1 {
		t.Fatalf("log calls: Debug=%d Info=%d, want Debug=0 Info=1", len(logger.debugMessages), len(logger.infoMessages))
	}
	message := logger.infoMessages[0]
	for _, want := range []string{`"active_attachments":[{"interface":"eth0"`, `"mechanism":"tcx"`, `"waiting_paths":[]`, `"fakeip_icmp":"eth0(local)"`} {
		if !strings.Contains(message, want) {
			t.Fatalf("summary %q missing %q", message, want)
		}
	}
}

// TestRecordTCUpdateOutcomeCountsRecoveryAttempts proves a round in which
// any component reports Recoverable counts as one attempt, whether or not
// any other component is settled at the same time.
func TestRecordTCUpdateOutcomeCountsRecoveryAttempts(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if attempts := inbound.counters.recoveryAttempts.Load(); attempts != 1 {
		t.Fatalf("recoveryAttempts = %d, want 1", attempts)
	}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if attempts := inbound.counters.recoveryAttempts.Load(); attempts != 1 {
		t.Fatalf("recoveryAttempts = %d, want still 1 after an all-settled round", attempts)
	}
}

// TestRecordTCUpdateOutcomeCountsRecoverySuccessPerComponent proves each
// component transitioning from Recoverable to Settled counts its own
// success -- two components recovering in the same round count as two.
func TestRecordTCUpdateOutcomeCountsRecoverySuccessPerComponent(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteRecoverable,
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if successes := inbound.counters.recoverySuccesses.Load(); successes != 0 {
		t.Fatalf("recoverySuccesses = %d, want 0 before anything has settled", successes)
	}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteSettled,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if successes := inbound.counters.recoverySuccesses.Load(); successes != 2 {
		t.Fatalf("recoverySuccesses = %d, want 2 (both sharedRewrite and general settled)", successes)
	}
}

// TestRecordTCUpdateOutcomeCountsRecoveryFailureOnUnrecoverable proves a
// transition to Unrecoverable counts as a failure exactly once, not on
// every subsequent round it stays Unrecoverable.
func TestRecordTCUpdateOutcomeCountsRecoveryFailureOnUnrecoverable(t *testing.T) {
	inbound := &Inbound{}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteRecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteUnrecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if failures := inbound.counters.recoveryFailures.Load(); failures != 1 {
		t.Fatalf("recoveryFailures = %d, want 1", failures)
	}
	inbound.recordTCUpdateOutcome(tcUpdateOutcome{
		sharedRewrite: tcSharedRewriteSettled,
		general:       tcSharedRewriteUnrecoverable,
		bypassRuleSet: tcSharedRewriteSettled,
	})
	if failures := inbound.counters.recoveryFailures.Load(); failures != 1 {
		t.Fatalf("recoveryFailures = %d, want still 1 while it stays Unrecoverable", failures)
	}
}

// TestAssignmentLookupFailureCounterInDiagnostics proves the counter
// incremented at tc_connection.go's failure sites is what Diagnostics
// reports -- exercised directly here rather than through a real lookup,
// since the counter itself, not the lookup, is what this test is about.
func TestAssignmentLookupFailureCounterInDiagnostics(t *testing.T) {
	inbound := &Inbound{}
	inbound.counters.assignmentLookupFailures.Add(3)
	if got := inbound.Diagnostics().Counters.AssignmentLookupFailures; got != 3 {
		t.Fatalf("Counters.AssignmentLookupFailures = %d, want 3", got)
	}
}

// TestSharedReconcileFailureCounterInDiagnostics is the same proof for the
// shared packet-rewrite reconcile-failure counter.
func TestSharedReconcileFailureCounterInDiagnostics(t *testing.T) {
	inbound := &Inbound{}
	inbound.counters.sharedReconcileFailures.Add(2)
	if got := inbound.Diagnostics().Counters.SharedReconcileFailures; got != 2 {
		t.Fatalf("Counters.SharedReconcileFailures = %d, want 2", got)
	}
}
