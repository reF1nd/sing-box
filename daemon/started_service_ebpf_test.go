package daemon

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestMarshalEBPFCounterSamples(t *testing.T) {
	now := time.Now()
	result := marshalEBPFDiagnostics(adapter.EBPFRuntimeDiagnostics{
		InstanceID:     "runtime-one",
		CounterSamples: []adapter.EBPFCounterSample{{Source: "tc", Available: false, ObservedAt: now, Error: "closed map"}},
	})
	if result.InstanceID != "runtime-one" || len(result.CounterSamples) != 1 || result.CounterSamples[0].Available ||
		result.CounterSamples[0].ObservedAt != now.UnixMilli() || result.CounterSamples[0].Error != "closed map" {
		t.Fatalf("counter sample contract lost: %+v", result)
	}
}

func TestMarshalEBPFSelectionMetadata(t *testing.T) {
	source := adapter.EBPFRuntimeDiagnostics{
		Selections: map[string]adapter.EBPFBackendSelection{"tc.listener": {
			Requested: "sockmap", Probed: "pass", Verified: true, Selected: "direct", Stage: "registration",
			FallbackAttempts: []adapter.EBPFSelfBypassFallbackAttempt{{Candidate: "sockmap", Reason: "rejected"}},
		}},
		Recovery: adapter.EBPFRecoveryStatus{CgroupRingbufDropsKnown: true, CgroupRingbufDrops: 2, CgroupQueueOverflows: 3, CgroupDeadlineOverflows: 4},
	}
	result := marshalEBPFDiagnostics(source)
	state := result.Selections["tc.listener"]
	if !state.Verified || state.Selected != "direct" || state.FallbackAttempts[0].Reason != "rejected" ||
		!result.Recovery.CgroupRingbufDropsKnown || result.Recovery.CgroupRingbufDrops != 2 || result.Recovery.CgroupQueueOverflows != 3 || result.Recovery.CgroupDeadlineOverflows != 4 {
		t.Fatal("protobuf conversion lost runtime evidence or conflated losses")
	}
	maps := marshalEBPFKernelRuntime(adapter.EBPFKernelRuntimeDiagnostics{MapOccupancy: adapter.EBPFMapOccupancyDiagnostics{
		Maps: []adapter.EBPFMapDiagnostics{{Name: "any_name", Metadata: adapter.EBPFMapSemantics{
			Purpose: "socket_metadata", Lifecycle: "socket", Observation: "non_observable",
		}}},
	}})
	if maps.MapOccupancy.Maps[0].Metadata.Observation != "non_observable" || maps.MapOccupancy.Maps[0].Metadata.Observable {
		t.Fatal("protobuf conversion lost owner observability")
	}
}

func TestMarshalEBPFCgroupReclaim(t *testing.T) {
	if got := marshalEBPFDiagnostics(adapter.EBPFRuntimeDiagnostics{}).Recovery.CgroupReclaim; got != nil {
		t.Fatal("absent scheduler reported as measured zero reclaim activity")
	}
	if got := marshalEBPFDiagnostics(adapter.EBPFRuntimeDiagnostics{
		Recovery: adapter.EBPFRecoveryStatus{CgroupReclaim: &adapter.EBPFCgroupReclaimDiagnostics{}},
	}).Recovery.CgroupReclaim; got == nil || got.Scans != 0 || got.Pressure {
		t.Fatal("measured zero reclaim activity was lost")
	}
	state := &adapter.EBPFCgroupReclaimDiagnostics{
		Scans: 2, ScannedEntries: 10, CandidateDuplicates: 3, ReclaimedSockets: 4,
		SkippedScans: 5, LastSkipReason: "foreign_network_namespace", Failures: 6,
		Pressure: true, PressureActivations: 7,
		NamespaceChecks: 100, SocketDumps: 2, DumpCookies: 10,
		NamespaceTimeNS: 5000000, DumpTimeNS: 1000000,
		Backend: "socket_diag", FallbackReason: "reader failed", ReconcileIntervalNS: 10000000000,
		DestroyEvents: 20, DestroyReclaimed: 15, DestroyLossIncidents: 2,
		DestroyQueueOverflows: 3, DestroyReaderFailures: 1,
	}
	got := marshalEBPFDiagnostics(adapter.EBPFRuntimeDiagnostics{
		Recovery: adapter.EBPFRecoveryStatus{CgroupReclaim: state},
	}).Recovery.CgroupReclaim
	if got == nil || got.Scans != state.Scans || got.ScannedEntries != state.ScannedEntries ||
		got.CandidateDuplicates != state.CandidateDuplicates || got.ReclaimedSockets != state.ReclaimedSockets ||
		got.SkippedScans != state.SkippedScans || got.LastSkipReason != state.LastSkipReason ||
		got.Failures != state.Failures || got.Pressure != state.Pressure || got.PressureActivations != state.PressureActivations ||
		got.NamespaceChecks != state.NamespaceChecks || got.SocketDumps != state.SocketDumps || got.DumpCookies != state.DumpCookies ||
		got.NamespaceTimeNS != state.NamespaceTimeNS || got.DumpTimeNS != state.DumpTimeNS ||
		got.Backend != state.Backend || got.FallbackReason != state.FallbackReason || got.ReconcileIntervalNS != state.ReconcileIntervalNS ||
		got.DestroyEvents != state.DestroyEvents || got.DestroyReclaimed != state.DestroyReclaimed ||
		got.DestroyLossIncidents != state.DestroyLossIncidents || got.DestroyQueueOverflows != state.DestroyQueueOverflows ||
		got.DestroyReaderFailures != state.DestroyReaderFailures {
		t.Fatalf("protobuf conversion lost cgroup reclaim evidence: %+v", got)
	}
}

type testEBPFInbound struct {
	tag         string
	diagnostics adapter.EBPFRuntimeDiagnostics
	runtime     adapter.EBPFKernelRuntimeDiagnostics
}

func (i *testEBPFInbound) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (i *testEBPFInbound) Close() error                                   { return nil }
func (i *testEBPFInbound) Type() string                                   { return "ebpf" }
func (i *testEBPFInbound) Tag() string                                    { return i.tag }
func (i *testEBPFInbound) EBPFDiagnostics() adapter.EBPFRuntimeDiagnostics {
	return i.diagnostics
}

func (i *testEBPFInbound) EBPFKernelRuntime(context.Context) adapter.EBPFKernelRuntimeDiagnostics {
	return i.runtime
}

type testPlainInbound struct{ tag string }

func (i *testPlainInbound) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (i *testPlainInbound) Close() error                                   { return nil }
func (i *testPlainInbound) Type() string                                   { return "direct" }
func (i *testPlainInbound) Tag() string                                    { return i.tag }

type testInboundManager struct {
	inbounds []adapter.Inbound
}

func (m *testInboundManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *testInboundManager) Close() error                                   { return nil }
func (m *testInboundManager) Inbounds() []adapter.Inbound                    { return m.inbounds }
func (m *testInboundManager) Get(tag string) (adapter.Inbound, bool) {
	for _, inbound := range m.inbounds {
		if inbound.Tag() == tag {
			return inbound, true
		}
	}
	return nil, false
}
func (m *testInboundManager) Remove(string) error { return nil }
func (m *testInboundManager) Create(
	context.Context,
	adapter.Router,
	log.ContextLogger,
	string,
	string,
	any,
) error {
	return nil
}

func TestGetEBPFDiagnosticsUsesSingBoxAPI(t *testing.T) {
	if APIVersion < 6 {
		t.Fatalf("eBPF diagnostics requires API version 6, got %d", APIVersion)
	}
	observedAt := time.UnixMilli(1700000000123)
	lastErrorAt := observedAt.Add(time.Second)
	manager := &testInboundManager{inbounds: []adapter.Inbound{
		&testPlainInbound{tag: "direct-in"},
		&testEBPFInbound{tag: "ebpf-in", diagnostics: adapter.EBPFRuntimeDiagnostics{
			SchemaVersion:     adapter.EBPFDiagnosticsSchemaVersion,
			ObservedAt:        observedAt,
			Tag:               "ebpf-in",
			State:             "recovering",
			WaitingRoles:      []string{"shared"},
			WaitingInterfaces: []string{"wlan2"},
			Attachments: []adapter.EBPFAttachmentDiagnostics{{
				InterfaceName:  "wlan0",
				InterfaceIndex: 7,
				Role:           "local",
				Mechanism:      "tcx",
				Slot:           2,
			}},
			Counters: adapter.EBPFCounters{TCSharedFragmentPasses: 9,
				TCReturnUpdateFailures: 2, TCReturnConflicts: 3, TCReturnLookupFailures: 4,
				TCReturnFlowMissing: 1, TCReturnGenerationMismatch: 1, TCReturnFragmentMissing: 1, TCReturnFragmentExpired: 1,
				ProcessOwnerUpdateFailures: 7, ProcessMetadataUpdateFailures: 8},
			Local: adapter.EBPFPathDiagnostics{
				Enabled: true,
				BypassRuleSet: adapter.EBPFBypassRuleSetDiagnostics{
					Consistent: true,
					BackendState: map[string]adapter.EBPFBypassRuleSetBackendState{
						"TC": {Version: 3, Known: true},
					},
				},
			},
			TC: adapter.EBPFTCStatus{
				RoutingSlot: 2,
				Assignment: adapter.EBPFTCAssignmentStatus{
					SampledPeak: 23,
					Scanned:     17,
					Removed:     5,
					Complete:    true,
				},
				Returns: adapter.EBPFTCReturnStatus{
					SampledPeak: 42,
				},
				NetworkNamespace: "/proc/42/fd/7",
			},
			Recovery: adapter.EBPFRecoveryStatus{
				LastError:            "attachment missing",
				CurrentIssue:         "recovery_pending",
				LastErrorAt:          &lastErrorAt,
				CgroupRingbufDrops:   1,
				CgroupQueueOverflows: 2,
			},
			SelfBypass: adapter.EBPFSelfBypassDiagnostics{
				FallbackAttempts: []adapter.EBPFSelfBypassFallbackAttempt{{Candidate: "sk_storage", Stage: "map_create", Reason: "unavailable", Detail: "not supported"}},
			},
			UDP: adapter.EBPFUDPStatus{
				State:                 "release_notification",
				RecoveryMode:          "reverse_index",
				MapPressure:           "healthy",
				NetworkGeneration:     17,
				ReleaseObserver:       false,
				ReleaseFallbackReason: "release_notification_program_load_failed",
				ReleaseProgram:        "sb_ebpf_rel",
				Receive: []adapter.EBPFUDPReceiveDiagnostics{{
					Listener: "socket_assign/udp4", GROEnabled: true, ReadBuffer: 8 << 20,
					KernelDrops: 3, ReadBatches: 5, FullBatches: 2, ReceivedMessages: 32,
					Datagrams: 40, GROPackets: 4, GROSegments: 12, Truncated: 1,
				}},
				NAT: adapter.EBPFUDPNATDiagnostics{
					ActiveSessions:       3,
					CreatedSessions:      7,
					CapacityEvictions:    1,
					QueueDrops:           2,
					SendBusyDrops:        11,
					SendTooLargeDrops:    13,
					SocketReleaseEvents:  5,
					SocketReleaseMatched: 4,
				},
			},
			Policy: adapter.EBPFPolicyStatus{
				Epoch: adapter.EBPFPolicyEpochDiagnostics{
					LocalConfirmed:  11,
					LocalExpected:   12,
					SharedConfirmed: 21,
					SharedExpected:  21,
					Converged:       false,
				},
			},
		}, runtime: adapter.EBPFKernelRuntimeDiagnostics{
			ObservedAt: observedAt,
			Programs: []adapter.EBPFProgramDiagnostics{{
				ID: 42, Name: "sb_ebpf_conn4", Type: "CGroupSockAddr", MapCount: 2, MapIDs: []uint32{7, 8},
			}},
			MapOccupancy: adapter.EBPFMapOccupancyDiagnostics{
				Status: "pass",
				Maps: []adapter.EBPFMapDiagnostics{{
					ID: 7, Name: "sb_tcp_redirect", Category: "runtime", Type: "LRUHash", MaxEntries: 4096, Entries: 3, Pressure: "healthy", Supported: true,
					OccupancyMode: "exact_scan", EvictionMode: "lru_safe_cache", AdmissionCritical: true,
					AllocationMode: "dynamic", ObservationFallback: "kernel_count_unavailable", EntryBreakdown: []adapter.EBPFMapEntryCount{{Kind: "self_bypass", Entries: 3}},
				}},
			},
		}},
	}}
	service := &StartedService{
		serviceStatus: &ServiceStatus{Status: ServiceStatus_STARTED},
		instance:      &Instance{inboundManager: manager},
	}
	shallow, err := service.GetEBPFDiagnostics(context.Background(), &EBPFDiagnosticsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if shallow.KernelRuntime != nil {
		t.Fatal("lightweight request enumerated kernel resources")
	}
	for _, inbound := range shallow.Inbounds {
		if inbound.KernelRuntime != nil {
			t.Fatal("lightweight request included deep snapshot")
		}
	}
	response, err := service.GetEBPFDiagnostics(context.Background(), &EBPFDiagnosticsRequest{Deep: true})
	if err != nil {
		t.Fatal(err)
	}
	if response.SchemaVersion != adapter.EBPFDiagnosticsSchemaVersion {
		t.Fatalf("schema version = %d, want %d", response.SchemaVersion, adapter.EBPFDiagnosticsSchemaVersion)
	}
	if len(response.Inbounds) != 1 {
		t.Fatalf("inbounds = %d, want one eBPF provider", len(response.Inbounds))
	}
	diagnostics := response.Inbounds[0]
	if len(diagnostics.WaitingRoles) != 1 || diagnostics.WaitingRoles[0] != "shared" ||
		len(diagnostics.WaitingInterfaces) != 1 || diagnostics.WaitingInterfaces[0] != "wlan2" ||
		diagnostics.Tc.Assignment.Scanned != 17 || diagnostics.Tc.Assignment.Removed != 5 || !diagnostics.Tc.Assignment.Complete {
		t.Fatalf("waiting or maintenance progress lost during marshalling: %+v", diagnostics)
	}
	if diagnostics.Recovery.CurrentIssue != "recovery_pending" || diagnostics.Tc.Assignment.SampledPeak != 23 || diagnostics.Tc.Returns.SampledPeak != 42 ||
		len(diagnostics.SelfBypass.FallbackAttempts) != 1 || diagnostics.SelfBypass.FallbackAttempts[0].Stage != "map_create" {
		t.Fatalf("diagnostic context lost during marshalling: %+v", diagnostics)
	}
	if diagnostics.Counters.TcReturnFlowMissing != 1 || diagnostics.Counters.TcReturnGenerationMismatch != 1 ||
		diagnostics.Counters.TcReturnFragmentMissing != 1 || diagnostics.Counters.TcReturnFragmentExpired != 1 ||
		diagnostics.Counters.ProcessOwnerUpdateFailures != 7 || diagnostics.Counters.ProcessMetadataUpdateFailures != 8 {
		t.Fatalf("classified counters lost during marshalling: %+v", diagnostics.Counters)
	}
	if len(diagnostics.Udp.Receive) != 1 || diagnostics.Udp.Receive[0].Listener != "socket_assign/udp4" ||
		!diagnostics.Udp.Receive[0].GroEnabled || diagnostics.Udp.Receive[0].KernelDrops != 3 || diagnostics.Udp.Receive[0].GroSegments != 12 {
		t.Fatalf("UDP receive diagnostics lost during marshalling: %+v", diagnostics.Udp.Receive)
	}
	mapDiagnostics := response.KernelRuntime.MapOccupancy.Maps[0]
	if mapDiagnostics.AllocationMode != "dynamic" || mapDiagnostics.ObservationFallback != "kernel_count_unavailable" ||
		len(mapDiagnostics.EntryBreakdown) != 1 || mapDiagnostics.EntryBreakdown[0].Entries != 3 {
		t.Fatalf("map semantics lost during marshalling: %+v", mapDiagnostics)
	}
	if diagnostics.Tag != "ebpf-in" || diagnostics.ObservedAt != observedAt.UnixMilli() {
		t.Fatalf("unexpected diagnostics identity: %+v", diagnostics)
	}
	if diagnostics.Recovery.LastErrorAt == nil || *diagnostics.Recovery.LastErrorAt != lastErrorAt.UnixMilli() {
		t.Fatalf("last error timestamp = %v, want %d", diagnostics.Recovery.LastErrorAt, lastErrorAt.UnixMilli())
	}
	if len(diagnostics.Attachments) != 1 || diagnostics.Attachments[0].InterfaceIndex != 7 || diagnostics.Attachments[0].Slot != 2 {
		t.Fatalf("attachments = %+v", diagnostics.Attachments)
	}
	if state := diagnostics.Local.BypassRuleSet.BackendState["TC"]; state == nil || !state.Known || state.Version != 3 {
		t.Fatalf("backend state = %+v", state)
	}
	if diagnostics.Counters == nil || diagnostics.Counters.TcSharedFragmentPasses != 9 {
		t.Fatalf("counters = %+v", diagnostics.Counters)
	}
	if diagnostics.Udp.Nat == nil || diagnostics.Udp.Nat.ActiveSessions != 3 || diagnostics.Udp.Nat.CreatedSessions != 7 {
		t.Fatalf("UDP NAT diagnostics = %+v", diagnostics.Udp.Nat)
	}
	if diagnostics.Udp.Nat.SendBusyDrops != 11 || diagnostics.Udp.Nat.SendTooLargeDrops != 13 {
		t.Fatalf("UDP write drops lost: %+v", diagnostics.Udp.Nat)
	}
	if diagnostics.Recovery.CgroupRingbufDrops != 1 || diagnostics.Recovery.CgroupQueueOverflows != 2 {
		t.Fatalf("cgroup recovery diagnostics = %+v", diagnostics)
	}
	if diagnostics.Udp.State != "release_notification" || diagnostics.Udp.RecoveryMode != "reverse_index" ||
		diagnostics.Udp.MapPressure != "healthy" || diagnostics.Udp.NetworkGeneration != 17 ||
		diagnostics.Udp.ReleaseObserver || diagnostics.Udp.ReleaseFallbackReason != "release_notification_program_load_failed" ||
		diagnostics.Udp.ReleaseProgram != "sb_ebpf_rel" {
		t.Fatalf("local UDP diagnostics = %+v", diagnostics)
	}
	if diagnostics.Policy.Epoch == nil || diagnostics.Policy.Epoch.LocalConfirmed != 11 ||
		diagnostics.Policy.Epoch.LocalExpected != 12 || diagnostics.Policy.Epoch.SharedConfirmed != 21 ||
		diagnostics.Policy.Epoch.SharedExpected != 21 || diagnostics.Policy.Epoch.Converged {
		t.Fatalf("policy epoch diagnostics = %+v", diagnostics.Policy.Epoch)
	}
	if diagnostics.Tc.NetworkNamespace != "/proc/42/fd/7" || diagnostics.Tc.RoutingSlot != 2 || diagnostics.Counters.TcReturnUpdateFailures != 2 ||
		diagnostics.Counters.TcReturnConflicts != 3 || diagnostics.Counters.TcReturnLookupFailures != 4 {
		t.Fatalf("isolated TC diagnostics = %+v", diagnostics)
	}
	if response.KernelRuntime == nil || len(response.KernelRuntime.Programs) != 1 ||
		response.KernelRuntime.Programs[0].Id != 42 || response.KernelRuntime.MapOccupancy == nil ||
		len(response.KernelRuntime.MapOccupancy.Maps) != 1 || response.KernelRuntime.MapOccupancy.Maps[0].Entries != 3 ||
		response.KernelRuntime.MapOccupancy.Maps[0].Pressure != "healthy" ||
		response.KernelRuntime.MapOccupancy.Maps[0].Category != "runtime" ||
		response.KernelRuntime.MapOccupancy.Maps[0].OccupancyMode != "exact_scan" ||
		response.KernelRuntime.MapOccupancy.Maps[0].EvictionMode != "lru_safe_cache" ||
		!response.KernelRuntime.MapOccupancy.Maps[0].AdmissionCritical {
		t.Fatalf("kernel runtime = %+v", response.KernelRuntime)
	}
}

func TestGetEBPFDiagnosticsReturnsSchemaVersionWithoutInbound(t *testing.T) {
	service := &StartedService{
		serviceStatus: &ServiceStatus{Status: ServiceStatus_STARTED},
		instance:      &Instance{inboundManager: &testInboundManager{}},
	}
	response, err := service.GetEBPFDiagnostics(context.Background(), &EBPFDiagnosticsRequest{Deep: true})
	if err != nil {
		t.Fatal(err)
	}
	if response.SchemaVersion != adapter.EBPFDiagnosticsSchemaVersion {
		t.Fatalf("schema version = %d, want %d", response.SchemaVersion, adapter.EBPFDiagnosticsSchemaVersion)
	}
	if len(response.Inbounds) != 0 {
		t.Fatalf("inbounds = %d, want none", len(response.Inbounds))
	}
}

func TestGetEBPFDiagnosticsGRPCRegistrationAndAuthentication(t *testing.T) {
	service := &StartedService{
		serviceStatus: &ServiceStatus{Status: ServiceStatus_STARTED},
		instance: &Instance{inboundManager: &testInboundManager{inbounds: []adapter.Inbound{
			&testEBPFInbound{tag: "ebpf-in", diagnostics: adapter.EBPFRuntimeDiagnostics{
				Tag: "ebpf-in",
			}},
		}}},
	}
	server := NewServer(service, "test-secret")
	listener := bufconn.Listen(1024 * 1024)
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})

	connection, err := grpc.NewClient(
		"passthrough:///sing-box-api-test",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return listener.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	client := NewStartedServiceClient(connection)

	_, err = client.GetEBPFDiagnostics(context.Background(), &EBPFDiagnosticsRequest{Deep: true})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated call error = %v, want Unauthenticated", err)
	}
	authenticatedContext := metadata.AppendToOutgoingContext(
		context.Background(),
		"authorization",
		"Bearer test-secret",
	)
	response, err := client.GetEBPFDiagnostics(authenticatedContext, &EBPFDiagnosticsRequest{Deep: true})
	if err != nil {
		t.Fatal(err)
	}
	if response.SchemaVersion != adapter.EBPFDiagnosticsSchemaVersion {
		t.Fatalf("RPC schema version = %d, want %d", response.SchemaVersion, adapter.EBPFDiagnosticsSchemaVersion)
	}
	if len(response.Inbounds) != 1 || response.Inbounds[0].Tag != "ebpf-in" {
		t.Fatalf("unexpected RPC response: %+v", response.Inbounds)
	}
}
func TestMergeEBPFKernelRuntimeDeduplicatesSharedResources(t *testing.T) {
	first := &EBPFKernelRuntimeDiagnostics{ObservedAt: 1, Programs: []*EBPFProgramDiagnostics{{Id: 1}},
		MapOccupancy: &EBPFMapOccupancyDiagnostics{Status: "pass", Maps: []*EBPFMapDiagnostics{{Id: 3}}}}
	second := &EBPFKernelRuntimeDiagnostics{ObservedAt: 2, Programs: []*EBPFProgramDiagnostics{{Id: 1}, {Id: 2}},
		MapOccupancy: &EBPFMapOccupancyDiagnostics{Status: "warning", Maps: []*EBPFMapDiagnostics{{Id: 3}, {Id: 4}}}}
	aggregate := mergeEBPFKernelRuntime(mergeEBPFKernelRuntime(nil, first), second)
	if len(aggregate.Programs) != 2 || len(aggregate.MapOccupancy.Maps) != 2 || aggregate.MapOccupancy.Status != "warning" {
		t.Fatalf("bad aggregate: %+v", aggregate)
	}
	if len(first.Programs) != 1 || len(first.MapOccupancy.Maps) != 1 {
		t.Fatal("aggregate mutated inbound snapshot")
	}
}
