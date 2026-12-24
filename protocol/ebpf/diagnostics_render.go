//go:build with_ebpf && (linux || android)

package ebpf

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

func (d EBPFDiagnostics) WriteJSON(w io.Writer) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(d)
}

// WriteText writes d as a short human-readable block.
func (d EBPFDiagnostics) WriteText(w io.Writer) error {
	lines := []string{
		fmt.Sprintf("Tag: %s", d.Tag),
		fmt.Sprintf("State: %s", d.State),
	}
	if d.Local.Enabled {
		lines = append(lines, fmt.Sprintf("Local data plane: %s", d.Local.DataPlane))
	}
	if d.Shared.Enabled {
		lines = append(lines, fmt.Sprintf("Shared data plane: %s", d.Shared.DataPlane))
	}
	if len(d.WaitingRoles) > 0 {
		lines = append(lines, fmt.Sprintf("Waiting paths: %s", strings.Join(d.WaitingRoles, ", ")))
	}
	if len(d.WaitingInterfaces) > 0 {
		lines = append(lines, fmt.Sprintf("Waiting interfaces: %s", strings.Join(d.WaitingInterfaces, ", ")))
	}
	if d.TC.BackendMode != "" {
		if d.TC.NetworkNamespace != "" {
			lines = append(lines, "TC socket namespace: "+d.TC.NetworkNamespace)
		}
		lines = append(lines, fmt.Sprintf(
			"TC runtime: backend=%s tcp_listener=%s udp_listener=%s udp_fallback=%s attachment=%s delivery=%s#%d mark=%d table=%d priority=%d slot=%d attachments=%d retired_attachments=%d retired_deliveries=%d health=%s generation=%d",
			d.TC.BackendMode, d.TC.ListenerLookupMode, d.TC.UDPListenerLookupMode, d.TC.UDPListenerLookupFallback, d.TC.AttachmentMode,
			d.TC.DeliveryInterface, d.TC.DeliveryInterfaceIndex, d.TC.RoutingMark,
			d.TC.RoutingTable, d.TC.RoutingPriority, d.TC.RoutingSlot, d.TC.AttachmentCount,
			d.TC.RetiredAttachmentCount, d.TC.RetiredDeliveryCount, d.TC.HealthStatus,
			d.TC.NetworkGeneration,
		))
	}
	lines = append(lines, fmt.Sprintf("FakeIP ICMP reply: %t", d.FakeIPICMPReply))
	if len(d.Attachments) == 0 {
		lines = append(lines, "Attachments: none")
	} else {
		lines = append(lines, "Attachments:")
		for _, attachment := range d.Attachments {
			framing := attachment.Framing
			if framing == "" {
				framing = "n/a"
			}
			lines = append(lines, fmt.Sprintf(
				"  %s: role=%s mechanism=%s framing=%s slot=%d fakeip_icmp=%t",
				attachment.InterfaceName, attachment.Role, attachment.Mechanism, framing, attachment.Slot, attachment.ICMPEchoReply,
			))
		}
	}
	lines = append(lines, fmt.Sprintf("Recovery pending: %t", d.Recovery.Pending))
	if d.Recovery.Unrecoverable {
		lines = append(lines, "Recovery unrecoverable: true")
	}
	if d.Recovery.LastRecoveryAt != nil {
		lines = append(lines, fmt.Sprintf("Last recovery: %s", d.Recovery.LastRecoveryAt.Format(time.RFC3339)))
	}
	if d.Recovery.LastError != "" {
		lines = append(lines, fmt.Sprintf("Last error (%s): %s", d.Recovery.LastErrorAt.Format(time.RFC3339), d.Recovery.LastError))
	}
	lines = append(lines, fmt.Sprintf("local.bypass_rule_set: consistent=%t pending=%t version=%d", d.Local.BypassRuleSet.Consistent, d.Local.BypassRuleSet.Pending, d.Local.BypassRuleSet.PolicyVersion))
	lines = append(lines, fmt.Sprintf("shared.bypass_rule_set: consistent=%t pending=%t version=%d", d.Shared.BypassRuleSet.Consistent, d.Shared.BypassRuleSet.Pending, d.Shared.BypassRuleSet.PolicyVersion))
	lines = append(lines, fmt.Sprintf("policy_epoch: local=%d/%d shared=%d/%d converged=%t", d.Policy.Epoch.LocalConfirmed, d.Policy.Epoch.LocalExpected, d.Policy.Epoch.SharedConfirmed, d.Policy.Epoch.SharedExpected, d.Policy.Epoch.Converged))
	lines = append(lines, fmt.Sprintf("UDP sessions: %d", d.UDP.SessionCount))
	for _, receive := range d.UDP.Receive {
		lines = append(lines, fmt.Sprintf(
			"UDP receive %s: gro=%t batch_size=%d read_buffer=%d kernel_drops=%d batches=%d full_batches=%d partial_batches=%d max_batch=%d messages=%d datagrams=%d gro_packets=%d gro_segments=%d truncated=%d",
			receive.Listener, receive.GROEnabled, receive.BatchSize, receive.ReadBuffer, receive.KernelDrops,
			receive.ReadBatches, receive.FullBatches, receive.PartialBatches, receive.MaxBatch, receive.ReceivedMessages, receive.Datagrams,
			receive.GROPackets, receive.GROSegments, receive.Truncated,
		))
	}
	lines = append(lines, fmt.Sprintf("UDP relay writes: calls=%d batches=%d packets=%d busy_drops=%d too_large=%d reply_rejected=%d", d.UDP.NAT.WriteCalls, d.UDP.NAT.WriteBatches, d.UDP.NAT.WritePackets, d.UDP.NAT.SendBusyDrops, d.UDP.NAT.SendTooLargeDrops, d.UDP.NAT.ReplyRejectedDrops))
	lines = append(lines, fmt.Sprintf(
		"UDP NAT: active=%d created=%d capacity_evictions=%d queue_depth=%d queue_bytes=%d/%d queue_drops=%d socket_release_events=%d socket_release_matched=%d pending_release_capacity_rejected=%d redirect_admission_failures=%d udp_token_admission_failures=%d udp_token_reverse_failures=%d udp_peer_admission_failures=%d tcp_peer_admission_failures=%d udp_recovery_admission_failures=%d",
		d.UDP.NAT.ActiveSessions, d.UDP.NAT.CreatedSessions, d.UDP.NAT.CapacityEvictions,
		d.UDP.NAT.QueueDepth, d.UDP.NAT.QueueBytes, d.UDP.NAT.QueueByteCapacity, d.UDP.NAT.QueueDrops,
		d.UDP.NAT.SocketReleaseEvents, d.UDP.NAT.SocketReleaseMatched,
		d.UDP.NAT.PendingReleaseCapacityRejected,
		d.UDP.NAT.RedirectAdmissionFailures, d.UDP.NAT.UDPTokenAdmissionFailures,
		d.UDP.NAT.UDPTokenReverseFailures, d.UDP.NAT.UDPPeerAdmissionFailures,
		d.UDP.NAT.TCPPeerAdmissionFailures, d.UDP.NAT.UDPRecoveryAdmissionFailures,
	))
	if d.Local.DataPlane == "cgroup" {
		lines = append(lines, fmt.Sprintf(
			"Cgroup UDP recovery: kernel_ringbuf_drops=%d userspace_queue_overflows=%d",
			d.Recovery.CgroupRingbufDrops, d.Recovery.CgroupQueueOverflows,
		))
		if reclaim := d.Recovery.CgroupReclaim; reclaim != nil {
			lines = append(lines, fmt.Sprintf(
				"Cgroup UDP maintenance: backend=%s reconcile_interval=%s namespace_checks=%d socket_dumps=%d dump_cookies=%d namespace_time=%s dump_time=%s",
				reclaim.Backend, time.Duration(reclaim.ReconcileIntervalNS), reclaim.NamespaceChecks,
				reclaim.SocketDumps, reclaim.DumpCookies, time.Duration(reclaim.NamespaceTimeNS), time.Duration(reclaim.DumpTimeNS),
			))
			lines = append(lines, fmt.Sprintf(
				"Cgroup UDP reclaim: scans=%d scanned_entries=%d candidate_duplicates=%d reclaimed_sockets=%d skipped_scans=%d last_skip_reason=%s failures=%d pressure=%t pressure_activations=%d",
				reclaim.Scans, reclaim.ScannedEntries, reclaim.CandidateDuplicates, reclaim.ReclaimedSockets,
				reclaim.SkippedScans, reclaim.LastSkipReason, reclaim.Failures, reclaim.Pressure, reclaim.PressureActivations,
			))
		}
	}
	lines = append(lines, fmt.Sprintf(
		"UDP reply sockets: count=%d peak=%d evicted=%d capacity_rejected=%d",
		d.UDP.ReplySockets.Count, d.UDP.ReplySockets.Peak, d.UDP.ReplySockets.Evicted, d.UDP.ReplySockets.CapacityRejected,
	))
	lines = append(lines, fmt.Sprintf(
		"Counters: assignment_lookup_failures=%d tc_socket_lookup_failures=%d tc_sk_assign_failures=%d tc_assignment_update_failures=%d tc_return_update_failures=%d tc_return_conflicts=%d tc_return_lookup_failures=%d tc_local_fragment_passes=%d tc_shared_fragment_passes=%d token_reservation_failures=%d rewrite_failures=%d "+
			"shared_ingress_fragment_passes=%d shared_egress_fragment_passes=%d "+
			"shared_reconcile_failures=%d recovery_attempts=%d recovery_successes=%d recovery_failures=%d",
		d.Counters.AssignmentLookupFailures, d.Counters.TCSocketLookupFailures, d.Counters.TCSKAssignFailures, d.Counters.TCAssignmentUpdateFailures,
		d.Counters.TCReturnUpdateFailures, d.Counters.TCReturnConflicts, d.Counters.TCReturnLookupFailures,
		d.Counters.TCLocalFragmentPasses, d.Counters.TCSharedFragmentPasses,
		d.Counters.TokenReservationFailures, d.Counters.RewriteFailures,
		d.Counters.SharedIngressFragmentPasses, d.Counters.SharedEgressFragmentPasses,
		d.Counters.SharedReconcileFailures, d.Counters.RecoveryAttempts, d.Counters.RecoverySuccesses, d.Counters.RecoveryFailures,
	))
	lines = append(lines, fmt.Sprintf(
		"fakeip_icmp counters: replies=%d pass_through=%d rewrite_failure_drops=%d",
		d.Counters.FakeIPICMPReplies, d.Counters.FakeIPICMPPassThrough, d.Counters.FakeIPICMPRewriteFailureDrops,
	))
	for _, line := range lines {
		if _, err := io.WriteString(w, line+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// logStartupSummary is startInbound's item-9 deliverable: a brief, always-
// visible Info statement of which paths are enabled, what each
// actually mounted as (interface and mechanism, not just the configured
// data plane -- a config can ask for TCX and still land on clsact), which
// configured paths have no interface to attach to yet, and which
// attachments fakeip_icmp actually covers. It is built from the same
// Diagnostics this inbound already computes for external queries, so the
// summary can never say something the API diagnostics would disagree
// with a moment later.
//
// The detailed tc_runtime and cgroup_runtime events remain Debug-level and
// are emitted separately by startInbound. This Info event is intentionally a
// small lifecycle summary suitable for normal operation logs.
func (i *Inbound) logStartupSummary() {
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	i.logStartupSummaryLocked()
}

func (i *Inbound) logStartupSummaryLocked() {
	diagnostics := i.diagnosticsLocked()

	paths := make([]string, 0, 2)
	if diagnostics.Local.Enabled {
		paths = append(paths, "local="+diagnostics.Local.DataPlane)
	}
	if diagnostics.Shared.Enabled {
		paths = append(paths, "shared="+diagnostics.Shared.DataPlane)
	}
	if paths == nil {
		paths = []string{}
	}
	activeAttachments := make([]ebpfAttachmentLogSummary, 0, len(diagnostics.Attachments))
	for _, attachment := range diagnostics.Attachments {
		activeAttachments = append(activeAttachments, ebpfAttachmentLogSummary{
			Interface: attachment.InterfaceName,
			Role:      attachment.Role,
			Mechanism: attachment.Mechanism,
		})
	}

	waiting := diagnostics.WaitingRoles
	if waiting == nil {
		waiting = []string{}
	}
	waitingInterfaces := diagnostics.WaitingInterfaces
	if waitingInterfaces == nil {
		waitingInterfaces = []string{}
	}
	fakeIPICMPSummary := "off"
	if diagnostics.FakeIPICMPReply {
		covered := make([]string, 0, len(diagnostics.Attachments))
		for _, attachment := range diagnostics.Attachments {
			if attachment.ICMPEchoReply {
				covered = append(covered, attachment.InterfaceName+"("+attachment.Role+")")
			}
		}
		fakeIPICMPSummary = "enabled, not yet covering any attachment"
		if len(covered) > 0 {
			fakeIPICMPSummary = strings.Join(covered, ", ")
		}
	}

	i.logger.Info("eBPF ", ebpfStructuredEvent("inbound_start", map[string]any{
		"state":              diagnostics.State,
		"configured_paths":   paths,
		"active_attachments": activeAttachments,
		"waiting_paths":      waiting,
		"waiting_interfaces": waitingInterfaces,
		"fakeip_icmp":        fakeIPICMPSummary,
	}))
}
