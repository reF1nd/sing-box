//go:build with_ebpf && (linux || android)

package ebpf

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// EBPFAttachmentDiagnostics describes one place this inbound is actually
// intercepting traffic right now: either a TC attachment on a network
// interface, or (Mechanism == "cgroup") the cgroup local data plane, which
// has no per-interface attachment of its own.
type EBPFAttachmentDiagnostics = adapter.EBPFAttachmentDiagnostics

type ebpfAttachmentLogSummary struct {
	Interface string `json:"interface"`
	Role      string `json:"role"`
	Mechanism string `json:"mechanism"`
}

// Runtime states EBPFDiagnostics.State reports. These summarize the fields
// below into the one value most operators actually want at a glance; the
// individual fields remain available for anything more specific.
const (
	ebpfDiagnosticsAPICacheTTL = 500 * time.Millisecond

	// EBPFDiagnosticsStateNormal is every configured data plane attached and
	// no recovery outstanding.
	EBPFDiagnosticsStateNormal = "normal"
	// EBPFDiagnosticsStateWaitingForInterface is a configured data plane with
	// no matching interface available yet (for example, local TC configured
	// but no default route exists) -- not a failure, since there is nothing
	// to attach to.
	EBPFDiagnosticsStateWaitingForInterface = "waiting_for_interface"
	// EBPFDiagnosticsStateRecovering is a failure with a retry still
	// outstanding: the scheduler in interface_monitor.go is actively
	// retrying, no operator action is needed unless it persists.
	EBPFDiagnosticsStateRecovering = "recovering"
	// EBPFDiagnosticsStateNeedsAttention is a failure with no retry
	// outstanding for it (the backend reported itself closed or requiring a
	// rebuild -- see tcSharedRewriteUnrecoverable) or a bypass_rule_set
	// revert that itself failed, leaving backends disagreeing about policy.
	// Recovering on its own is not expected here; restarting the inbound
	// (or the whole process) is.
	EBPFDiagnosticsStateNeedsAttention = "needs_attention"
)

// BypassRuleSetBackendState is one backend's own confirmed position in a
// path-scoped bypass_rule_set policy version sequence.
type BypassRuleSetBackendState = adapter.EBPFBypassRuleSetBackendState

type scopedBypassRuleSetDiagnostics = adapter.EBPFBypassRuleSetDiagnostics

// EBPFPolicyEpochDiagnostics makes the two independently updated policy
// scopes explicit. A single scalar generation would be misleading because a
// local update can succeed while a shared update is still pending.
type EBPFPolicyEpochDiagnostics = adapter.EBPFPolicyEpochDiagnostics

// UDPNATDiagnostics reports event-driven userspace UDP NAT state. Cache
// insertion and capacity-eviction totals come from sing/freelru's existing
// metrics and therefore restart when the cache is purged (for example after a
// network change). The remaining counters are touched only on drops or
// socket-release events, so collecting them adds no packet-path polling.
type UDPNATDiagnostics = adapter.EBPFUDPNATDiagnostics

func addUDPNATDiagnostics(d *UDPNATDiagnostics, other UDPNATDiagnostics) {
	d.ActiveSessions += other.ActiveSessions
	d.CreatedSessions += other.CreatedSessions
	d.CapacityEvictions += other.CapacityEvictions
	d.QueueDrops += other.QueueDrops
	d.QueueDepth += other.QueueDepth
	d.QueueCapacity += other.QueueCapacity
	d.QueueBytes += other.QueueBytes
	d.QueueByteCapacity += other.QueueByteCapacity
	d.WriteCalls += other.WriteCalls
	d.WriteBatches += other.WriteBatches
	d.WritePackets += other.WritePackets
	d.SendBusyDrops += other.SendBusyDrops
	d.SendTooLargeDrops += other.SendTooLargeDrops
	d.ReplyRejectedDrops += other.ReplyRejectedDrops
	d.SocketReleaseEvents += other.SocketReleaseEvents
	d.SocketReleaseMatched += other.SocketReleaseMatched
	d.PendingReleaseCapacityRejected += other.PendingReleaseCapacityRejected
	d.RedirectAdmissionFailures += other.RedirectAdmissionFailures
	d.UDPTokenAdmissionFailures += other.UDPTokenAdmissionFailures
	d.UDPTokenReverseFailures += other.UDPTokenReverseFailures
	d.UDPPeerAdmissionFailures += other.UDPPeerAdmissionFailures
	d.TCPPeerAdmissionFailures += other.TCPPeerAdmissionFailures
	d.UDPRecoveryAdmissionFailures += other.UDPRecoveryAdmissionFailures
}

// EBPFDiagnostics is one running eBPF inbound's actual interception state,
// as distinct from the static kernel-capability probe `sing-box tools ebpf
// status` reports: answering "is this configured inbound intercepting
// traffic right now" needs a running instance, not just kernel support, so
// this is computed from live state (Inbound.Diagnostics), not probed from a
// separate process.
type EBPFDiagnostics adapter.EBPFRuntimeDiagnostics
