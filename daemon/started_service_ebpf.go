package daemon

import (
	"context"
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func (s *StartedService) GetEBPFDiagnostics(ctx context.Context, request *EBPFDiagnosticsRequest) (*EBPFDiagnosticsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	if s.serviceStatus.Status != ServiceStatus_STARTED || s.instance == nil {
		return nil, os.ErrInvalid
	}
	response := &EBPFDiagnosticsResponse{SchemaVersion: adapter.EBPFDiagnosticsSchemaVersion}
	if s.instance.inboundManager == nil {
		return response, nil
	}
	for _, inbound := range s.instance.inboundManager.Inbounds() {
		provider, loaded := inbound.(adapter.EBPFDiagnosticsProvider)
		if !loaded {
			continue
		}
		entry := marshalEBPFDiagnostics(provider.EBPFDiagnostics())
		if request.GetDeep() {
			entry.KernelRuntime = marshalEBPFKernelRuntime(provider.EBPFKernelRuntime(ctx))
			response.KernelRuntime = mergeEBPFKernelRuntime(response.KernelRuntime, entry.KernelRuntime)
		}
		response.Inbounds = append(response.Inbounds, entry)
	}
	return response, nil
}

func marshalEBPFKernelRuntime(source adapter.EBPFKernelRuntimeDiagnostics) *EBPFKernelRuntimeDiagnostics {
	destination := &EBPFKernelRuntimeDiagnostics{
		ObservedAt:    source.ObservedAt.UnixMilli(),
		ProgramsError: source.ProgramsError,
		MapOccupancy: &EBPFMapOccupancyDiagnostics{
			Status: source.MapOccupancy.Status,
			Error:  source.MapOccupancy.Error,
		},
	}
	for _, program := range source.Programs {
		destination.Programs = append(destination.Programs, &EBPFProgramDiagnostics{
			Id: program.ID, Name: program.Name, Type: program.Type,
			MapCount: int32(program.MapCount), MapIDs: program.MapIDs,
		})
	}
	for _, item := range source.MapOccupancy.Maps {
		destinationMap := &EBPFMapDiagnostics{
			Metadata: &EBPFMapSemantics{
				Purpose: item.Metadata.Purpose, Lifecycle: item.Metadata.Lifecycle,
				Observable: item.Metadata.Observable, Observation: item.Metadata.Observation,
				WarningPercent: item.Metadata.WarningPercent, CriticalPercent: item.Metadata.CriticalPercent,
			},
			Id: item.ID, Name: item.Name, Category: item.Category, Type: item.Type,
			MaxEntries: item.MaxEntries, KeySize: item.KeySize, ValueSize: item.ValueSize,
			Flags: item.Flags, Entries: item.Entries, Pressure: item.Pressure,
			Supported: item.Supported, Error: item.Error, OccupancyMode: item.OccupancyMode,
			EvictionMode: item.EvictionMode, AdmissionCritical: item.AdmissionCritical,
			AllocationMode: item.AllocationMode, OccupancyReason: item.OccupancyReason,
			ObservationFallback: item.ObservationFallback,
		}
		for _, count := range item.EntryBreakdown {
			destinationMap.EntryBreakdown = append(destinationMap.EntryBreakdown, &EBPFMapEntryCount{Kind: count.Kind, Entries: count.Entries})
		}
		destination.MapOccupancy.Maps = append(destination.MapOccupancy.Maps, destinationMap)
	}
	return destination
}

func marshalEBPFDiagnostics(source adapter.EBPFRuntimeDiagnostics) *EBPFInboundDiagnostics {
	var reclaim *EBPFCgroupReclaimDiagnostics
	if state := source.Recovery.CgroupReclaim; state != nil {
		reclaim = &EBPFCgroupReclaimDiagnostics{
			Scans: state.Scans, ScannedEntries: state.ScannedEntries,
			CandidateDuplicates: state.CandidateDuplicates, ReclaimedSockets: state.ReclaimedSockets,
			SkippedScans: state.SkippedScans, LastSkipReason: state.LastSkipReason,
			Failures: state.Failures, Pressure: state.Pressure, PressureActivations: state.PressureActivations,
			NamespaceChecks: state.NamespaceChecks, SocketDumps: state.SocketDumps,
			DumpCookies: state.DumpCookies, NamespaceTimeNS: state.NamespaceTimeNS, DumpTimeNS: state.DumpTimeNS,
			Backend: state.Backend, FallbackReason: state.FallbackReason, ReconcileIntervalNS: state.ReconcileIntervalNS,
			DestroyEvents: state.DestroyEvents, DestroyReclaimed: state.DestroyReclaimed,
			DestroyLossIncidents: state.DestroyLossIncidents, DestroyQueueOverflows: state.DestroyQueueOverflows,
			DestroyReaderFailures: state.DestroyReaderFailures,
		}
	}
	udpReceive := make([]*EBPFUDPReceiveDiagnostics, 0, len(source.UDP.Receive))
	for _, receive := range source.UDP.Receive {
		udpReceive = append(udpReceive, &EBPFUDPReceiveDiagnostics{
			Listener: receive.Listener, GroEnabled: receive.GROEnabled, ReadBuffer: int64(receive.ReadBuffer),
			BatchSize: int64(receive.BatchSize), MaxBatch: receive.MaxBatch, PartialBatches: receive.PartialBatches,
			KernelDrops: receive.KernelDrops, ReadBatches: receive.ReadBatches, FullBatches: receive.FullBatches,
			ReceivedMessages: receive.ReceivedMessages, Datagrams: receive.Datagrams,
			GroPackets: receive.GROPackets, GroSegments: receive.GROSegments, Truncated: receive.Truncated,
		})
	}
	destination := &EBPFInboundDiagnostics{
		Selections: marshalEBPFSelections(source.Selections),
		InstanceID: source.InstanceID,
		ObservedAt: source.ObservedAt.UnixMilli(),
		Tag:        source.Tag,
		State:      source.State,
		Local: &EBPFPathDiagnostics{
			Enabled: source.Local.Enabled, DataPlane: source.Local.DataPlane,
			CgroupAttachMode: source.Local.CgroupAttachMode,
			BypassRuleSet:    marshalEBPFBypassRuleSetDiagnostics(source.Local.BypassRuleSet),
		},
		Shared: &EBPFPathDiagnostics{
			Enabled: source.Shared.Enabled, DataPlane: source.Shared.DataPlane,
			BypassRuleSet: marshalEBPFBypassRuleSetDiagnostics(source.Shared.BypassRuleSet),
		},
		SelfBypass: &EBPFSelfBypassDiagnostics{
			Decision: source.SelfBypass.Decision, Producer: source.SelfBypass.Producer,
			Visibility: source.SelfBypass.Visibility, Cleanup: source.SelfBypass.Cleanup,
			Reclaim: source.SelfBypass.Reclaim, Attachment: source.SelfBypass.Attachment,
			FallbackReason:   source.SelfBypass.FallbackReason,
			ReclaimAttempts:  source.SelfBypass.ReclaimAttempts,
			ReclaimedSockets: source.SelfBypass.ReclaimedSockets,
			ReclaimFailures:  source.SelfBypass.ReclaimFailures,
			ReclaimLastAt:    optionalUnixMillis(source.SelfBypass.ReclaimLastAt),
			StorageFailures:  source.SelfBypass.StorageFailures,
			CookieFallbacks:  source.SelfBypass.CookieFallbacks,
		},
		Tc: &EBPFTCStatus{
			BackendMode: source.TC.BackendMode, ListenerLookupMode: source.TC.ListenerLookupMode, UdpListenerLookupMode: source.TC.UDPListenerLookupMode, UdpListenerLookupFallback: source.TC.UDPListenerLookupFallback,
			AttachmentMode: source.TC.AttachmentMode, DeliveryInterface: source.TC.DeliveryInterface,
			DeliveryInterfaceIndex: int32(source.TC.DeliveryInterfaceIndex), NetworkNamespace: source.TC.NetworkNamespace,
			RoutingMark: source.TC.RoutingMark, RoutingTable: int32(source.TC.RoutingTable),
			RoutingPriority: int32(source.TC.RoutingPriority), RoutingSlot: int32(source.TC.RoutingSlot),
			AttachmentCount: int32(source.TC.AttachmentCount), RetiredAttachmentCount: int32(source.TC.RetiredAttachmentCount),
			RetiredDeliveryCount: int32(source.TC.RetiredDeliveryCount), RequiresRebuild: source.TC.RequiresRebuild,
			HealthStatus: source.TC.HealthStatus, LastHealthCheckAt: optionalUnixMillis(source.TC.LastHealthCheckAt),
			LastReconcileAt: optionalUnixMillis(source.TC.LastReconcileAt), NetworkGeneration: source.TC.NetworkGeneration,
			Assignment: &EBPFTCAssignmentStatus{
				UsageKnown: source.TC.Assignment.UsageKnown, Entries: source.TC.Assignment.Entries,
				Capacity: source.TC.Assignment.Capacity, SampledPeak: source.TC.Assignment.SampledPeak,
				Pressure: source.TC.Assignment.Pressure, Runs: source.TC.Assignment.Runs,
				Partial: source.TC.Assignment.Partial, Scanned: source.TC.Assignment.Scanned,
				Removed: source.TC.Assignment.Removed, Missing: source.TC.Assignment.Missing,
				Superseded: source.TC.Assignment.Superseded, InFlight: source.TC.Assignment.InFlight,
				Complete: source.TC.Assignment.Complete, Failure: source.TC.Assignment.Failure,
				FailureMap: source.TC.Assignment.FailureMap, LastAt: optionalUnixMillis(source.TC.Assignment.LastAt),
				PartialAt: optionalUnixMillis(source.TC.Assignment.PartialAt),
			},
			Returns: &EBPFTCReturnStatus{
				UsageKnown: source.TC.Returns.UsageKnown, Entries: source.TC.Returns.Entries,
				Capacity: source.TC.Returns.Capacity, SampledPeak: source.TC.Returns.SampledPeak,
				Scanned: source.TC.Returns.Scanned, Removed: source.TC.Returns.Removed,
			},
		},
		Udp: &EBPFUDPStatus{
			SessionCount: int64(source.UDP.SessionCount), CleanupMode: source.UDP.CleanupMode,
			UserspaceCleanupMode: source.UDP.UserspaceCleanupMode, StorageMode: source.UDP.StorageMode,
			TimeMode: source.UDP.TimeMode, State: source.UDP.State,
			RecoveryMode: source.UDP.RecoveryMode, MapPressure: source.UDP.MapPressure,
			NetworkGeneration: source.UDP.NetworkGeneration, ReleaseObserver: source.UDP.ReleaseObserver,
			ReleaseFallbackReason: source.UDP.ReleaseFallbackReason, ReleaseProgram: source.UDP.ReleaseProgram,
			Receive: udpReceive,
			Nat: &EBPFUDPNATDiagnostics{
				ActiveSessions: int64(source.UDP.NAT.ActiveSessions), CreatedSessions: source.UDP.NAT.CreatedSessions,
				CapacityEvictions: source.UDP.NAT.CapacityEvictions, QueueDrops: source.UDP.NAT.QueueDrops,
				QueueDepth: int64(source.UDP.NAT.QueueDepth), QueueCapacity: int64(source.UDP.NAT.QueueCapacity),
				QueueBytes: int64(source.UDP.NAT.QueueBytes), QueueByteCapacity: int64(source.UDP.NAT.QueueByteCapacity),
				WriteCalls: source.UDP.NAT.WriteCalls, WriteBatches: source.UDP.NAT.WriteBatches, WritePackets: source.UDP.NAT.WritePackets,
				SocketReleaseEvents: source.UDP.NAT.SocketReleaseEvents, SocketReleaseMatched: source.UDP.NAT.SocketReleaseMatched,
				PendingReleaseCapacityRejected: source.UDP.NAT.PendingReleaseCapacityRejected,
				RedirectAdmissionFailures:      source.UDP.NAT.RedirectAdmissionFailures,
				UdpTokenAdmissionFailures:      source.UDP.NAT.UDPTokenAdmissionFailures,
				UdpTokenReverseFailures:        source.UDP.NAT.UDPTokenReverseFailures,
				UdpPeerAdmissionFailures:       source.UDP.NAT.UDPPeerAdmissionFailures,
				TcpPeerAdmissionFailures:       source.UDP.NAT.TCPPeerAdmissionFailures,
				UdpRecoveryAdmissionFailures:   source.UDP.NAT.UDPRecoveryAdmissionFailures,
				SendBusyDrops:                  source.UDP.NAT.SendBusyDrops,
				SendTooLargeDrops:              source.UDP.NAT.SendTooLargeDrops,
				ReplyRejectedDrops:             source.UDP.NAT.ReplyRejectedDrops,
			},
			ReplySockets: &EBPFUDPReplySocketDiagnostics{
				Count: source.UDP.ReplySockets.Count, Peak: source.UDP.ReplySockets.Peak,
				Evicted: source.UDP.ReplySockets.Evicted, CapacityRejected: source.UDP.ReplySockets.CapacityRejected,
			},
		},
		Recovery: &EBPFRecoveryStatus{
			CgroupReclaim:           reclaim,
			CgroupRingbufDropsKnown: source.Recovery.CgroupRingbufDropsKnown,
			CgroupDeadlineOverflows: source.Recovery.CgroupDeadlineOverflows,
			CgroupReaderFailures:    source.Recovery.CgroupReaderFailures,
			CgroupSweeps:            source.Recovery.CgroupSweeps,
			CgroupPartialSweeps:     source.Recovery.CgroupPartialSweeps,
			CgroupSweepFailures:     source.Recovery.CgroupSweepFailures,
			LastError:               source.Recovery.LastError, CurrentIssue: source.Recovery.CurrentIssue,
			LastErrorAt: optionalUnixMillis(source.Recovery.LastErrorAt), LastRecoveryAt: optionalUnixMillis(source.Recovery.LastRecoveryAt),
			Pending: source.Recovery.Pending, Unrecoverable: source.Recovery.Unrecoverable,
			NextRetryAt: optionalUnixMillis(source.Recovery.NextRetryAt), CgroupRingbufDrops: source.Recovery.CgroupRingbufDrops,
			CgroupQueueOverflows:  source.Recovery.CgroupQueueOverflows,
			CgroupQueueOverflowAt: optionalUnixMillis(source.Recovery.CgroupQueueOverflowAt),
		},
		Policy: &EBPFPolicyStatus{Epoch: &EBPFPolicyEpochDiagnostics{
			LocalConfirmed: source.Policy.Epoch.LocalConfirmed, LocalExpected: source.Policy.Epoch.LocalExpected,
			SharedConfirmed: source.Policy.Epoch.SharedConfirmed, SharedExpected: source.Policy.Epoch.SharedExpected,
			Converged: source.Policy.Epoch.Converged,
		}},
		FakeIPICMPReply:   source.FakeIPICMPReply,
		WaitingRoles:      source.WaitingRoles,
		WaitingInterfaces: source.WaitingInterfaces,
		Counters: &EBPFCounters{
			AssignmentLookupFailures:      source.Counters.AssignmentLookupFailures,
			AssignmentLookupMissing:       source.Counters.AssignmentLookupMissing,
			AssignmentLookupStale:         source.Counters.AssignmentLookupStale,
			TcSocketLookupFailures:        source.Counters.TCSocketLookupFailures,
			TcSKAssignFailures:            source.Counters.TCSKAssignFailures,
			TcAssignmentUpdateFailures:    source.Counters.TCAssignmentUpdateFailures,
			TcReturnUpdateFailures:        source.Counters.TCReturnUpdateFailures,
			TcReturnConflicts:             source.Counters.TCReturnConflicts,
			TcReturnLookupFailures:        source.Counters.TCReturnLookupFailures,
			TcReturnFlowMissing:           source.Counters.TCReturnFlowMissing,
			TcReturnGenerationMismatch:    source.Counters.TCReturnGenerationMismatch,
			TcReturnFragmentMissing:       source.Counters.TCReturnFragmentMissing,
			TcReturnFragmentExpired:       source.Counters.TCReturnFragmentExpired,
			ProcessOwnerUpdateFailures:    source.Counters.ProcessOwnerUpdateFailures,
			ProcessMetadataUpdateFailures: source.Counters.ProcessMetadataUpdateFailures,
			TcLocalFragmentPasses:         source.Counters.TCLocalFragmentPasses,
			TcSharedFragmentPasses:        source.Counters.TCSharedFragmentPasses,
			TokenReservationFailures:      source.Counters.TokenReservationFailures,
			RewriteFailures:               source.Counters.RewriteFailures,
			SharedIngressFragmentPasses:   source.Counters.SharedIngressFragmentPasses,
			SharedEgressFragmentPasses:    source.Counters.SharedEgressFragmentPasses,
			SharedReconcileFailures:       source.Counters.SharedReconcileFailures,
			RecoveryAttempts:              source.Counters.RecoveryAttempts, RecoverySuccesses: source.Counters.RecoverySuccesses,
			RecoveryFailures: source.Counters.RecoveryFailures, FakeIPICMPReplies: source.Counters.FakeIPICMPReplies,
			FakeIPICMPPassThrough:         source.Counters.FakeIPICMPPassThrough,
			FakeIPICMPRewriteFailureDrops: source.Counters.FakeIPICMPRewriteFailureDrops,
		},
	}
	for _, attempt := range source.SelfBypass.FallbackAttempts {
		destination.SelfBypass.FallbackAttempts = append(destination.SelfBypass.FallbackAttempts, &EBPFSelfBypassFallbackAttempt{
			Candidate: attempt.Candidate, Stage: attempt.Stage, Reason: attempt.Reason, Detail: attempt.Detail,
		})
	}
	for _, attachment := range source.Attachments {
		destination.Attachments = append(destination.Attachments, &EBPFAttachmentDiagnostics{
			Selections:    marshalEBPFSelections(attachment.Selections),
			InterfaceName: attachment.InterfaceName, InterfaceIndex: int32(attachment.InterfaceIndex),
			Role: attachment.Role, Framing: attachment.Framing, Mechanism: attachment.Mechanism,
			IcmpEchoReply: attachment.ICMPEchoReply, Slot: int32(attachment.Slot),
		})
	}
	for _, sample := range source.CounterSamples {
		destination.CounterSamples = append(destination.CounterSamples, &EBPFCounterSample{
			Source: sample.Source, Available: sample.Available, ObservedAt: sample.ObservedAt.UnixMilli(),
			Error: sample.Error, InstanceID: sample.InstanceID,
		})
	}
	return destination
}

func marshalEBPFSelections(states map[string]adapter.EBPFBackendSelection) map[string]*EBPFBackendSelection {
	result := make(map[string]*EBPFBackendSelection, len(states))
	for name, state := range states {
		entry := &EBPFBackendSelection{
			Requested: state.Requested, Probed: state.Probed, Verified: state.Verified,
			Selected: state.Selected, Stage: state.Stage, FallbackReason: state.FallbackReason,
		}
		for _, attempt := range state.FallbackAttempts {
			entry.FallbackAttempts = append(entry.FallbackAttempts, &EBPFSelfBypassFallbackAttempt{
				Candidate: attempt.Candidate, Stage: attempt.Stage, Reason: attempt.Reason, Detail: attempt.Detail,
			})
		}
		result[name] = entry
	}
	return result
}

func marshalEBPFBypassRuleSetDiagnostics(source adapter.EBPFBypassRuleSetDiagnostics) *EBPFBypassRuleSetDiagnostics {
	destination := &EBPFBypassRuleSetDiagnostics{
		Consistent: source.Consistent, Pending: source.Pending, PolicyVersion: source.PolicyVersion,
		ExpectedPolicyVersion: source.ExpectedPolicyVersion, RetryCount: source.RetryCount,
		BackendState: make(map[string]*EBPFBypassRuleSetBackendState, len(source.BackendState)),
	}
	for name, state := range source.BackendState {
		destination.BackendState[name] = &EBPFBypassRuleSetBackendState{Version: state.Version, Known: state.Known}
	}
	return destination
}

func optionalUnixMillis(value *time.Time) *int64 {
	if value == nil {
		return nil
	}
	milliseconds := value.UnixMilli()
	return &milliseconds
}

func mergeEBPFKernelRuntime(aggregate, current *EBPFKernelRuntimeDiagnostics) *EBPFKernelRuntimeDiagnostics {
	if aggregate == nil {
		aggregate = &EBPFKernelRuntimeDiagnostics{ObservedAt: current.ObservedAt, MapOccupancy: &EBPFMapOccupancyDiagnostics{Status: "pass"}}
	}
	aggregate.ObservedAt = max(aggregate.ObservedAt, current.ObservedAt)
	programs := make(map[uint32]bool)
	for _, program := range aggregate.Programs {
		programs[program.Id] = true
	}
	for _, program := range current.Programs {
		if !programs[program.Id] {
			aggregate.Programs = append(aggregate.Programs, program)
			programs[program.Id] = true
		}
	}
	maps := make(map[uint32]bool)
	for _, item := range aggregate.MapOccupancy.Maps {
		maps[item.Id] = true
	}
	if current.MapOccupancy != nil {
		for _, item := range current.MapOccupancy.Maps {
			if !maps[item.Id] {
				aggregate.MapOccupancy.Maps = append(aggregate.MapOccupancy.Maps, item)
				maps[item.Id] = true
			}
		}
		if current.MapOccupancy.Error != "" {
			aggregate.MapOccupancy.Error = current.MapOccupancy.Error
		}
		rank := map[string]int{"pass": 0, "unknown": 1, "warning": 2, "degraded": 3}
		if rank[current.MapOccupancy.Status] > rank[aggregate.MapOccupancy.Status] {
			aggregate.MapOccupancy.Status = current.MapOccupancy.Status
		}
	}
	if current.ProgramsError != "" {
		aggregate.ProgramsError = current.ProgramsError
	}
	return aggregate
}
