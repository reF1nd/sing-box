package adapter

import (
	"context"
	"time"
)

// EBPFDiagnosticsSchemaVersion versions the complete GetEBPFDiagnostics
// response. It remains available even when no eBPF inbound is running.
const EBPFDiagnosticsSchemaVersion = 40

// EBPFDiagnosticsProvider exposes a running inbound's eBPF state to the
// sing-box API without coupling the API service to the optional eBPF package.
type EBPFDiagnosticsProvider interface {
	EBPFDiagnostics() EBPFRuntimeDiagnostics
	EBPFKernelRuntime(context.Context) EBPFKernelRuntimeDiagnostics
}

type EBPFKernelRuntimeDiagnostics struct {
	ObservedAt    time.Time
	Programs      []EBPFProgramDiagnostics
	ProgramsError string
	MapOccupancy  EBPFMapOccupancyDiagnostics
}

type EBPFProgramDiagnostics struct {
	ID       uint32
	Name     string
	Type     string
	MapCount int
	MapIDs   []uint32
}

type EBPFMapOccupancyDiagnostics struct {
	Status string
	Maps   []EBPFMapDiagnostics
	Error  string
}

type EBPFMapDiagnostics struct {
	Metadata            EBPFMapSemantics
	ID                  uint32
	Name                string
	Category            string
	Type                string
	MaxEntries          uint32
	KeySize             uint32
	ValueSize           uint32
	Flags               uint32
	Entries             uint32
	Supported           bool
	Error               string
	Pressure            string
	OccupancyMode       string
	EvictionMode        string
	AdmissionCritical   bool
	AllocationMode      string
	OccupancyReason     string
	ObservationFallback string
	EntryBreakdown      []EBPFMapEntryCount
}

type EBPFMapSemantics struct {
	Purpose         string
	Lifecycle       string
	Observable      bool
	Observation     string
	WarningPercent  uint32
	CriticalPercent uint32
}

type EBPFBackendSelection struct {
	Requested        string                          `json:"requested"`
	Probed           string                          `json:"probed"`
	Verified         bool                            `json:"verified"`
	Selected         string                          `json:"selected,omitempty"`
	Stage            string                          `json:"stage"`
	FallbackReason   string                          `json:"fallback_reason,omitempty"`
	FallbackAttempts []EBPFSelfBypassFallbackAttempt `json:"fallback_attempts,omitempty"`
}

type EBPFMapEntryCount struct {
	Kind    string
	Entries uint32
}

type EBPFSelfBypassFallbackAttempt struct {
	Candidate string `json:"candidate"`
	Stage     string `json:"stage"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
}

type EBPFRuntimeDiagnostics struct {
	Selections        map[string]EBPFBackendSelection `json:"selections"`
	InstanceID        string                          `json:"instance_id"`
	CounterSamples    []EBPFCounterSample             `json:"counter_samples"`
	SchemaVersion     int                             `json:"schema_version"`
	ObservedAt        time.Time                       `json:"observed_at"`
	Tag               string                          `json:"tag"`
	State             string                          `json:"state"`
	FakeIPICMPReply   bool                            `json:"fakeip_icmp_reply"`
	WaitingRoles      []string                        `json:"waiting_roles"`
	WaitingInterfaces []string                        `json:"waiting_interfaces"`
	Attachments       []EBPFAttachmentDiagnostics     `json:"attachments"`
	Counters          EBPFCounters                    `json:"counters"`
	Local             EBPFPathDiagnostics             `json:"local"`
	Shared            EBPFPathDiagnostics             `json:"shared"`
	SelfBypass        EBPFSelfBypassDiagnostics       `json:"self_bypass"`
	TC                EBPFTCStatus                    `json:"tc"`
	UDP               EBPFUDPStatus                   `json:"udp"`
	Recovery          EBPFRecoveryStatus              `json:"recovery"`
	Policy            EBPFPolicyStatus                `json:"policy"`
}

// EBPFPathDiagnostics describes one configured application scope. It is
// independent of the kernel runtime, which may serve both scopes.
type EBPFPathDiagnostics struct {
	Enabled          bool                         `json:"enabled"`
	DataPlane        string                       `json:"data_plane"`
	CgroupAttachMode string                       `json:"cgroup_attach_mode"`
	BypassRuleSet    EBPFBypassRuleSetDiagnostics `json:"bypass_rule_set"`
}

type EBPFSelfBypassDiagnostics struct {
	Decision         string                          `json:"decision"`
	Producer         string                          `json:"producer"`
	Visibility       string                          `json:"visibility"`
	Cleanup          string                          `json:"cleanup"`
	Reclaim          string                          `json:"reclaim"`
	Attachment       string                          `json:"attachment"`
	FallbackReason   string                          `json:"fallback_reason"`
	ReclaimAttempts  uint64                          `json:"reclaim_attempts"`
	ReclaimedSockets uint64                          `json:"reclaimed_sockets"`
	ReclaimFailures  uint64                          `json:"reclaim_failures"`
	ReclaimLastAt    *time.Time                      `json:"reclaim_last_at"`
	StorageFailures  uint64                          `json:"storage_failures"`
	CookieFallbacks  uint64                          `json:"cookie_fallbacks"`
	FallbackAttempts []EBPFSelfBypassFallbackAttempt `json:"fallback_attempts"`
}

type EBPFUDPStatus struct {
	CleanupMode           string                        `json:"cleanup_mode"`
	UserspaceCleanupMode  string                        `json:"userspace_cleanup_mode"`
	StorageMode           string                        `json:"storage_mode"`
	TimeMode              string                        `json:"time_mode"`
	State                 string                        `json:"state"`
	RecoveryMode          string                        `json:"recovery_mode"`
	MapPressure           string                        `json:"map_pressure"`
	NetworkGeneration     uint32                        `json:"network_generation"`
	ReleaseObserver       bool                          `json:"release_observer"`
	ReleaseFallbackReason string                        `json:"release_fallback_reason"`
	ReleaseProgram        string                        `json:"release_program"`
	SessionCount          int                           `json:"session_count"`
	Receive               []EBPFUDPReceiveDiagnostics   `json:"receive"`
	NAT                   EBPFUDPNATDiagnostics         `json:"nat"`
	ReplySockets          EBPFUDPReplySocketDiagnostics `json:"reply_sockets"`
}

type EBPFUDPReceiveDiagnostics struct {
	Listener         string `json:"listener"`
	GROEnabled       bool   `json:"gro_enabled"`
	BatchSize        int    `json:"batch_size"`
	ReadBuffer       int    `json:"read_buffer"`
	KernelDrops      uint64 `json:"kernel_drops"`
	ReadBatches      uint64 `json:"read_batches"`
	FullBatches      uint64 `json:"full_batches"`
	MaxBatch         uint64 `json:"max_batch"`
	PartialBatches   uint64 `json:"partial_batches"`
	ReceivedMessages uint64 `json:"received_messages"`
	Datagrams        uint64 `json:"datagrams"`
	GROPackets       uint64 `json:"gro_packets"`
	GROSegments      uint64 `json:"gro_segments"`
	Truncated        uint64 `json:"truncated"`
}

type EBPFTCStatus struct {
	BackendMode               string                 `json:"backend_mode"`
	ListenerLookupMode        string                 `json:"listener_lookup_mode"`
	UDPListenerLookupMode     string                 `json:"udp_listener_lookup_mode"`
	UDPListenerLookupFallback string                 `json:"udp_listener_lookup_fallback,omitempty"`
	AttachmentMode            string                 `json:"attachment_mode"`
	DeliveryInterface         string                 `json:"delivery_interface"`
	NetworkNamespace          string                 `json:"network_namespace"`
	DeliveryInterfaceIndex    int                    `json:"delivery_interface_index"`
	RoutingMark               uint32                 `json:"routing_mark"`
	RoutingTable              int                    `json:"routing_table"`
	RoutingPriority           int                    `json:"routing_priority"`
	RoutingSlot               int                    `json:"routing_slot"`
	AttachmentCount           int                    `json:"attachment_count"`
	RetiredAttachmentCount    int                    `json:"retired_attachment_count"`
	RetiredDeliveryCount      int                    `json:"retired_delivery_count"`
	RequiresRebuild           bool                   `json:"requires_rebuild"`
	HealthStatus              string                 `json:"health_status"`
	LastHealthCheckAt         *time.Time             `json:"last_health_check_at"`
	LastReconcileAt           *time.Time             `json:"last_reconcile_at"`
	NetworkGeneration         uint64                 `json:"network_generation"`
	Returns                   EBPFTCReturnStatus     `json:"returns"`
	Assignment                EBPFTCAssignmentStatus `json:"assignment"`
}

type EBPFTCReturnStatus struct {
	Entries     uint64 `json:"entries"`
	SampledPeak uint64 `json:"sampled_peak"`
	Capacity    uint64 `json:"capacity"`
	Scanned     uint64 `json:"scanned"`
	Removed     uint64 `json:"removed"`
	UsageKnown  bool   `json:"usage_known"`
}

type EBPFTCAssignmentStatus struct {
	SampledPeak uint64     `json:"sampled_peak"`
	UsageKnown  bool       `json:"usage_known"`
	FailureMap  string     `json:"failure_map"`
	Scanned     uint64     `json:"scanned"`
	Removed     uint64     `json:"removed"`
	Missing     uint64     `json:"missing"`
	Superseded  uint64     `json:"superseded"`
	InFlight    uint64     `json:"in_flight"`
	Complete    bool       `json:"complete"`
	Entries     uint64     `json:"entries"`
	Capacity    uint64     `json:"capacity"`
	Pressure    bool       `json:"pressure"`
	Runs        uint64     `json:"runs"`
	Partial     uint64     `json:"partial"`
	Failure     string     `json:"failure"`
	LastAt      *time.Time `json:"last_at"`
	PartialAt   *time.Time `json:"partial_at"`
}

type EBPFRecoveryStatus struct {
	CgroupReclaim           *EBPFCgroupReclaimDiagnostics `json:"cgroup_reclaim,omitempty"`
	CgroupRingbufDropsKnown bool                          `json:"cgroup_ringbuf_drops_known"`
	CgroupDeadlineOverflows uint64                        `json:"cgroup_deadline_overflows"`
	CgroupReaderFailures    uint64                        `json:"cgroup_reader_failures"`
	CgroupSweeps            uint64                        `json:"cgroup_sweeps"`
	CgroupPartialSweeps     uint64                        `json:"cgroup_partial_sweeps"`
	CgroupSweepFailures     uint64                        `json:"cgroup_sweep_failures"`
	CgroupRingbufDrops      uint64                        `json:"cgroup_ringbuf_drops"`
	CgroupQueueOverflows    uint64                        `json:"cgroup_queue_overflows"`
	CgroupQueueOverflowAt   *time.Time                    `json:"cgroup_queue_overflow_at"`
	LastError               string                        `json:"last_error"`
	CurrentIssue            string                        `json:"current_issue"`
	LastErrorAt             *time.Time                    `json:"last_error_at"`
	LastRecoveryAt          *time.Time                    `json:"last_recovery_at"`
	Pending                 bool                          `json:"pending"`
	Unrecoverable           bool                          `json:"unrecoverable"`
	NextRetryAt             *time.Time                    `json:"next_retry_at"`
}

type EBPFCgroupReclaimDiagnostics struct {
	Scans                 uint64 `json:"scans"`
	ScannedEntries        uint64 `json:"scanned_entries"`
	CandidateDuplicates   uint64 `json:"candidate_duplicates"`
	ReclaimedSockets      uint64 `json:"reclaimed_sockets"`
	SkippedScans          uint64 `json:"skipped_scans"`
	LastSkipReason        string `json:"last_skip_reason"`
	Failures              uint64 `json:"failures"`
	Pressure              bool   `json:"pressure"`
	PressureActivations   uint64 `json:"pressure_activations"`
	NamespaceChecks       uint64 `json:"namespace_checks"`
	SocketDumps           uint64 `json:"socket_dumps"`
	DumpCookies           uint64 `json:"dump_cookies"`
	NamespaceTimeNS       uint64 `json:"namespace_time_ns"`
	DumpTimeNS            uint64 `json:"dump_time_ns"`
	Backend               string `json:"backend"`
	FallbackReason        string `json:"fallback_reason"`
	ReconcileIntervalNS   int64  `json:"reconcile_interval_ns"`
	DestroyEvents         uint64 `json:"destroy_events"`
	DestroyReclaimed      uint64 `json:"destroy_reclaimed"`
	DestroyLossIncidents  uint64 `json:"destroy_loss_incidents"`
	DestroyQueueOverflows uint64 `json:"destroy_queue_overflows"`
	DestroyReaderFailures uint64 `json:"destroy_reader_failures"`
}

type EBPFPolicyStatus struct {
	Epoch EBPFPolicyEpochDiagnostics `json:"epoch"`
}

// EBPFCounterSample qualifies one group of kernel-backed counters. Failed
// reads are unavailable observations, not evidence of zero activity.
type EBPFCounterSample struct {
	InstanceID string    `json:"instance_id"`
	Source     string    `json:"source"`
	Available  bool      `json:"available"`
	ObservedAt time.Time `json:"observed_at"`
	Error      string    `json:"error,omitempty"`
}

// EBPFPolicyEpochDiagnostics describes convergence of the independently
// applied local and shared policy generations. Confirmed is the generation
// known to be applied by every backend in that scope; Expected is the most
// recent generation an update attempted to converge to.
type EBPFPolicyEpochDiagnostics struct {
	LocalConfirmed  uint64 `json:"local_confirmed"`
	LocalExpected   uint64 `json:"local_expected"`
	SharedConfirmed uint64 `json:"shared_confirmed"`
	SharedExpected  uint64 `json:"shared_expected"`
	Converged       bool   `json:"converged"`
}

type EBPFBypassRuleSetDiagnostics struct {
	Consistent            bool                                     `json:"consistent"`
	Pending               bool                                     `json:"pending"`
	PolicyVersion         uint64                                   `json:"policy_version"`
	ExpectedPolicyVersion uint64                                   `json:"expected_policy_version"`
	RetryCount            uint64                                   `json:"retry_count"`
	BackendState          map[string]EBPFBypassRuleSetBackendState `json:"backend_state"`
}

type EBPFUDPNATDiagnostics struct {
	ActiveSessions                 int    `json:"active_sessions"`
	CreatedSessions                uint64 `json:"created_sessions"`
	CapacityEvictions              uint64 `json:"capacity_evictions"`
	QueueDrops                     uint64 `json:"queue_drops"`
	QueueDepth                     int64  `json:"queue_depth"`
	QueueCapacity                  int    `json:"queue_capacity"`
	QueueBytes                     int64  `json:"queue_bytes"`
	QueueByteCapacity              int64  `json:"queue_byte_capacity"`
	WriteCalls                     uint64 `json:"write_calls"`
	WriteBatches                   uint64 `json:"write_batches"`
	WritePackets                   uint64 `json:"write_packets"`
	SendBusyDrops                  uint64 `json:"send_busy_drops"`
	SendTooLargeDrops              uint64 `json:"send_too_large_drops"`
	ReplyRejectedDrops             uint64 `json:"reply_rejected_drops"`
	SocketReleaseEvents            uint64 `json:"socket_release_events"`
	SocketReleaseMatched           uint64 `json:"socket_release_matched"`
	PendingReleaseCapacityRejected uint64 `json:"pending_release_capacity_rejected"`
	RedirectAdmissionFailures      uint64 `json:"redirect_admission_failures,omitempty"`
	UDPTokenAdmissionFailures      uint64 `json:"udp_token_admission_failures,omitempty"`
	UDPTokenReverseFailures        uint64 `json:"udp_token_reverse_failures,omitempty"`
	UDPPeerAdmissionFailures       uint64 `json:"udp_peer_admission_failures,omitempty"`
	TCPPeerAdmissionFailures       uint64 `json:"tcp_peer_admission_failures,omitempty"`
	UDPRecoveryAdmissionFailures   uint64 `json:"udp_recovery_admission_failures,omitempty"`
}

type EBPFAttachmentDiagnostics struct {
	Selections     map[string]EBPFBackendSelection `json:"selections,omitempty"`
	InterfaceName  string                          `json:"interface_name"`
	InterfaceIndex int                             `json:"interface_index,omitempty"`
	Role           string                          `json:"role"`
	Framing        string                          `json:"framing"`
	Mechanism      string                          `json:"mechanism"`
	ICMPEchoReply  bool                            `json:"icmp_echo_reply"`
	Slot           int                             `json:"slot"`
}

type EBPFBypassRuleSetBackendState struct {
	Version uint64 `json:"version"`
	Known   bool   `json:"known"`
}

type EBPFUDPReplySocketDiagnostics struct {
	Count            int64 `json:"count"`
	Peak             int64 `json:"peak"`
	Evicted          int64 `json:"evicted"`
	CapacityRejected int64 `json:"capacity_rejected"`
}

type EBPFCounters struct {
	AssignmentLookupFailures      uint64 `json:"assignment_lookup_failures"`
	AssignmentLookupMissing       uint64 `json:"assignment_lookup_missing"`
	AssignmentLookupStale         uint64 `json:"assignment_lookup_stale"`
	TCSocketLookupFailures        uint64 `json:"tc_socket_lookup_failures"`
	TCSKAssignFailures            uint64 `json:"tc_sk_assign_failures"`
	TCAssignmentUpdateFailures    uint64 `json:"tc_assignment_update_failures"`
	TCReturnUpdateFailures        uint64 `json:"tc_return_update_failures"`
	TCReturnConflicts             uint64 `json:"tc_return_conflicts"`
	TCReturnLookupFailures        uint64 `json:"tc_return_lookup_failures"`
	TCReturnFlowMissing           uint64 `json:"tc_return_flow_missing"`
	TCReturnGenerationMismatch    uint64 `json:"tc_return_generation_mismatch"`
	TCReturnFragmentMissing       uint64 `json:"tc_return_fragment_missing"`
	TCReturnFragmentExpired       uint64 `json:"tc_return_fragment_expired"`
	ProcessOwnerUpdateFailures    uint64 `json:"process_owner_update_failures"`
	ProcessMetadataUpdateFailures uint64 `json:"process_metadata_update_failures"`
	TCLocalFragmentPasses         uint64 `json:"tc_local_fragment_passes"`
	TCSharedFragmentPasses        uint64 `json:"tc_shared_fragment_passes"`
	TokenReservationFailures      uint64 `json:"token_reservation_failures"`
	RewriteFailures               uint64 `json:"rewrite_failures"`
	SharedIngressFragmentPasses   uint64 `json:"shared_ingress_fragment_passes"`
	SharedEgressFragmentPasses    uint64 `json:"shared_egress_fragment_passes"`
	SharedReconcileFailures       uint64 `json:"shared_reconcile_failures"`
	RecoveryAttempts              uint64 `json:"recovery_attempts"`
	RecoverySuccesses             uint64 `json:"recovery_successes"`
	RecoveryFailures              uint64 `json:"recovery_failures"`
	FakeIPICMPReplies             uint64 `json:"fakeip_icmp_replies"`
	FakeIPICMPPassThrough         uint64 `json:"fakeip_icmp_pass_through"`
	FakeIPICMPRewriteFailureDrops uint64 `json:"fakeip_icmp_rewrite_failure_drops"`
}
