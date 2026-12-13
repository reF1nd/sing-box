//go:build with_ebpf && (linux || android)

package ebpf

import (
	"crypto/rand"
	"errors"
	"sort"
	"time"

	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// inboundRuntimeSnapshot captures resource owners while the inbound lifecycle
// lock is held. Diagnostics then observes a stable set of runtime pointers
// without holding lifecycle locks while querying kernel-backed state.
type inboundRuntimeSnapshot struct {
	selfBypass        *commonEBPF.SelfBypass
	cgroupBackend     *commonEBPF.CgroupBackend
	tcDataPlane       tcRuntime
	sharedRewrite     *sharedRewrite
	networkGeneration uint64
}

func (i *Inbound) runtimeSnapshotLocked() inboundRuntimeSnapshot {
	return inboundRuntimeSnapshot{
		selfBypass:        i.selfBypass,
		cgroupBackend:     i.cgroupBackendInstance(),
		tcDataPlane:       i.tcDataPlaneInstance(),
		sharedRewrite:     i.sharedRewriteInstance(),
		networkGeneration: i.currentNetworkGeneration(),
	}
}

func (s inboundRuntimeSnapshot) tcBackend() *commonEBPF.TCBackend {
	if s.tcDataPlane == nil {
		return nil
	}
	return s.tcDataPlane.Backend()
}

func (i *Inbound) Diagnostics() EBPFDiagnostics {
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	return i.diagnosticsLocked()
}

// diagnosticsLocked builds a snapshot while the caller owns lifecycleAccess.
// Keeping this separate lets startup emit its summary without recursively
// acquiring the lifecycle lock it already holds.
func (i *Inbound) diagnosticsLocked() EBPFDiagnostics {
	if i.diagnosticsInstanceID == "" {
		i.diagnosticsInstanceID = rand.Text()
	}
	// Keep runtime owners alive while their kernel-backed diagnostics are read.
	runtime := i.runtimeSnapshotLocked()
	tcBackend := runtime.tcBackend()
	diagnostics := EBPFDiagnostics{
		Selections:      make(map[string]adapter.EBPFBackendSelection),
		InstanceID:      i.diagnosticsInstanceID,
		SchemaVersion:   adapter.EBPFDiagnosticsSchemaVersion,
		ObservedAt:      time.Now(),
		Tag:             i.Tag(),
		Local:           adapter.EBPFPathDiagnostics{Enabled: i.dataPlanes.localEnabled()},
		Shared:          adapter.EBPFPathDiagnostics{Enabled: i.dataPlanes.sharedEnabled()},
		FakeIPICMPReply: i.fakeIPICMPReply,
	}
	if i.dataPlanes.localEnabled() {
		diagnostics.Local.DataPlane = i.dataPlanes.local.String()
		if runtime.selfBypass != nil {
			selfBypass := runtime.selfBypass.Diagnostics()
			appendBackendSelections(diagnostics.Selections, "self.", selfBypass.Selections)
			diagnostics.SelfBypass.Decision = selfBypass.DecisionBackend
			diagnostics.SelfBypass.Producer = selfBypass.ProducerBackend
			diagnostics.SelfBypass.Visibility = selfBypass.VisibilityBackend
			diagnostics.SelfBypass.Cleanup = selfBypass.CleanupBackend
			diagnostics.SelfBypass.Attachment = selfBypass.AttachmentBackend
			diagnostics.SelfBypass.Reclaim = selfBypass.ReclaimBackend
			diagnostics.SelfBypass.FallbackReason = selfBypass.FallbackReason
			diagnostics.SelfBypass.FallbackAttempts = make([]adapter.EBPFSelfBypassFallbackAttempt, 0, len(selfBypass.FallbackAttempts))
			for _, attempt := range selfBypass.FallbackAttempts {
				diagnostics.SelfBypass.FallbackAttempts = append(diagnostics.SelfBypass.FallbackAttempts, adapter.EBPFSelfBypassFallbackAttempt{
					Candidate: attempt.Candidate,
					Stage:     attempt.Stage,
					Reason:    attempt.Reason,
					Detail:    attempt.Detail,
				})
			}
			diagnostics.SelfBypass.ReclaimAttempts = selfBypass.ReclaimAttempts
			diagnostics.SelfBypass.ReclaimedSockets = selfBypass.ReclaimedSockets
			diagnostics.SelfBypass.ReclaimFailures = selfBypass.ReclaimFailures
			diagnostics.SelfBypass.StorageFailures = selfBypass.StorageWriteFails
			diagnostics.SelfBypass.CookieFallbacks = selfBypass.CookieFallbacks
			if selfBypass.ReclaimLastAt != 0 {
				lastAt := time.Unix(0, selfBypass.ReclaimLastAt)
				diagnostics.SelfBypass.ReclaimLastAt = &lastAt
			}
		}
	}
	cgroup := runtime.cgroupBackend.Diagnostics()
	appendBackendSelections(diagnostics.Selections, "cgroup.", cgroup.Selections)
	if !cgroup.Closed {
		diagnostics.Local.CgroupAttachMode = cgroup.AttachMode
		diagnostics.UDP.CleanupMode = cgroup.UDP.CleanupMode
		diagnostics.UDP.UserspaceCleanupMode = cgroup.UDP.UserspaceCleanupMode
		diagnostics.UDP.StorageMode = cgroup.UDPStorage
		diagnostics.UDP.TimeMode = cgroup.UDPTime
		udpState := cgroup.UDP
		diagnostics.UDP.State = udpState.State
		diagnostics.UDP.RecoveryMode = udpState.RecoveryMode
		diagnostics.UDP.MapPressure = udpState.MapPressure
		diagnostics.UDP.NetworkGeneration = udpState.NetworkGeneration
		diagnostics.UDP.ReleaseObserver = udpState.ReleaseObserver
		diagnostics.UDP.ReleaseFallbackReason = udpState.ReleaseFallbackReason
		diagnostics.UDP.ReleaseProgram = udpState.ReleaseProgram
	}
	if i.dataPlanes.sharedEnabled() {
		diagnostics.Shared.DataPlane = i.dataPlanes.shared.String()
	}

	tcDataPlane := runtime.tcDataPlane
	if tcDataPlane != nil {
		diagnostics.Attachments = appendAttachmentDiagnostics(diagnostics.Attachments, tcDataPlane.AttachmentDiagnostics())
		tc := tcDataPlane.TCDiagnostics()
		appendBackendSelections(diagnostics.Selections, "tc.", tc.Selections)
		diagnostics.TC.ListenerLookupMode = tc.ListenerLookupMode
		diagnostics.TC.UDPListenerLookupMode = tc.UDPListenerLookupMode
		diagnostics.TC.UDPListenerLookupFallback = tc.UDPListenerLookupFallback
		diagnostics.TC.AttachmentMode = tc.AttachmentMode
		diagnostics.TC.DeliveryInterface = tc.NetworkInfo.DeliveryInterface
		diagnostics.TC.NetworkNamespace = tc.NetworkInfo.Namespace
		diagnostics.TC.DeliveryInterfaceIndex = tc.NetworkInfo.DeliveryInterfaceIndex
		diagnostics.TC.RoutingMark = tc.NetworkInfo.RoutingMark
		diagnostics.TC.RoutingTable = tc.NetworkInfo.RoutingTable
		diagnostics.TC.RoutingPriority = tc.NetworkInfo.RoutingPriority
		diagnostics.TC.RoutingSlot = tc.NetworkInfo.RoutingSlot
		diagnostics.TC.AttachmentCount = tc.AttachmentCount
		diagnostics.TC.RetiredAttachmentCount = tc.RetiredAttachmentCount
		diagnostics.TC.RetiredDeliveryCount = tc.RetiredDeliveryCount
		diagnostics.TC.RequiresRebuild = tc.RequiresRebuild
		diagnostics.TC.BackendMode = "socket_assign"
		if tc.RequiresRebuild {
			diagnostics.TC.HealthStatus = "needs_reconcile"
		} else if tc.AttachmentCount == 0 {
			diagnostics.TC.HealthStatus = "waiting_for_interface"
		} else {
			diagnostics.TC.HealthStatus = "attached"
		}
	}
	if shared := runtime.sharedRewrite; shared != nil {
		if sharedDataPlane := shared.dataPlaneInstance(); sharedDataPlane != nil {
			diagnostics.Attachments = appendAttachmentDiagnostics(diagnostics.Attachments, sharedDataPlane.AttachmentDiagnostics())
		}
	}
	if i.localCgroupEnabled() {
		if !cgroup.Closed {
			diagnostics.Attachments = append(diagnostics.Attachments, EBPFAttachmentDiagnostics{
				InterfaceName: cgroup.Path,
				Role:          "local",
				Mechanism:     "cgroup",
			})
		}
	}
	sort.Slice(diagnostics.Attachments, func(a, b int) bool {
		return diagnostics.Attachments[a].InterfaceName < diagnostics.Attachments[b].InterfaceName
	})
	diagnostics.WaitingRoles, diagnostics.WaitingInterfaces = i.waitingAttachmentDiagnostics(diagnostics.Attachments)

	var lastErrorAt time.Time
	limiters := []*warningLimiter{
		&i.interfaceWarnings.inventory,
		&i.interfaceWarnings.defaultInterface,
		&i.interfaceWarnings.topology,
		&i.interfaceWarnings.infrastructure,
		&i.interfaceWarnings.hostPolicy,
		&i.interfaceWarnings.reconcile,
		&i.interfaceWarnings.fakeIPICMPRoute,
		&i.policyWarnings,
		&i.tcpWarnings,
		&i.udpWarnings.packetInfo,
		&i.udpWarnings.originalDestination,
		&i.udpWarnings.cleanup,
		&i.udpWarnings.replySocketCapacity,
	}
	if shared := runtime.sharedRewrite; shared != nil {
		limiters = append(limiters,
			&shared.tcpWarnings,
			&shared.janitorWarnings,
			&shared.udpWarnings.packetInfo,
			&shared.udpWarnings.originalDestination,
			&shared.udpWarnings.cleanup,
			&shared.udpWarnings.replySocketCapacity,
		)
	}
	for _, limiter := range limiters {
		message, at := limiter.last()
		if at.After(lastErrorAt) {
			lastErrorAt = at
			diagnostics.Recovery.LastError = message
		}
	}
	if !lastErrorAt.IsZero() {
		diagnostics.Recovery.LastErrorAt = &lastErrorAt
	}

	i.diagnostics.access.Lock()
	if !i.diagnostics.lastHealthCheckAt.IsZero() {
		healthAt := i.diagnostics.lastHealthCheckAt
		diagnostics.TC.LastHealthCheckAt = &healthAt
		if !i.diagnostics.lastHealthHealthy && diagnostics.TC.HealthStatus == "attached" {
			diagnostics.TC.HealthStatus = "degraded"
		}
	}
	if !i.diagnostics.lastReconcileAt.IsZero() {
		reconcileAt := i.diagnostics.lastReconcileAt
		diagnostics.TC.LastReconcileAt = &reconcileAt
	}
	diagnostics.TC.NetworkGeneration = runtime.networkGeneration
	diagnostics.TC.Assignment.Scanned = i.tcAssignmentSweepScanned.Load()
	diagnostics.TC.Assignment.Removed = i.tcAssignmentSweepRemoved.Load()
	diagnostics.TC.Assignment.Missing = i.tcAssignmentSweepMissing.Load()
	diagnostics.TC.Assignment.Superseded = i.tcAssignmentSweepSuperseded.Load()
	diagnostics.TC.Assignment.InFlight = i.tcAssignmentSweepInFlight.Load()
	diagnostics.TC.Assignment.Complete = i.tcAssignmentSweepComplete.Load()
	diagnostics.TC.Assignment.Entries = i.tcAssignmentSweepEntries.Load()
	diagnostics.TC.Returns.Entries = i.tcReturnSweepEntries.Load()
	diagnostics.TC.Assignment.SampledPeak = i.tcAssignmentSampledPeak.Load()
	diagnostics.TC.Returns.SampledPeak = i.tcReturnSampledPeak.Load()
	diagnostics.TC.Returns.Capacity = i.tcReturnSweepCapacity.Load()
	diagnostics.TC.Returns.Scanned = i.tcReturnSweepScanned.Load()
	diagnostics.TC.Returns.Removed = i.tcReturnSweepRemoved.Load()
	diagnostics.TC.Assignment.UsageKnown = i.tcAssignmentSweepUsageKnown.Load()
	diagnostics.TC.Returns.UsageKnown = i.tcReturnSweepUsageKnown.Load()
	diagnostics.TC.Assignment.FailureMap, _ = i.tcAssignmentSweepFailureMap.Load().(string)
	diagnostics.TC.Assignment.Capacity = i.tcAssignmentSweepCapacity.Load()
	diagnostics.TC.Assignment.Pressure = i.tcAssignmentSweepPressure.Load()
	diagnostics.TC.Assignment.Runs = i.tcAssignmentSweepRuns.Load()
	diagnostics.TC.Assignment.Partial = i.tcAssignmentSweepPartial.Load()
	if failure, ok := i.tcAssignmentSweepFailure.Load().(string); ok {
		diagnostics.TC.Assignment.Failure = failure
	}
	if at := i.tcAssignmentSweepLastAt.Load(); at != 0 {
		t := time.Unix(0, at)
		diagnostics.TC.Assignment.LastAt = &t
	}
	if at := i.tcAssignmentSweepPartialAt.Load(); at != 0 {
		t := time.Unix(0, at)
		diagnostics.TC.Assignment.PartialAt = &t
	}
	diagnostics.Recovery.CgroupQueueOverflows = i.cgroupRecoveryQueueOverflows.Load()
	if at := i.cgroupRecoveryQueueOverflowAt.Load(); at != 0 {
		t := time.Unix(0, at)
		diagnostics.Recovery.CgroupQueueOverflowAt = &t
	}
	if i.diagnostics.haveOutcome {
		diagnostics.Recovery.Pending = i.diagnostics.lastOutcome.general == tcSharedRewriteRecoverable ||
			i.diagnostics.lastOutcome.sharedRewrite == tcSharedRewriteRecoverable ||
			i.diagnostics.lastOutcome.bypassRuleSet == tcSharedRewriteRecoverable
		diagnostics.Recovery.Unrecoverable = i.diagnostics.lastOutcome.general == tcSharedRewriteUnrecoverable ||
			i.diagnostics.lastOutcome.sharedRewrite == tcSharedRewriteUnrecoverable ||
			i.diagnostics.lastOutcome.bypassRuleSet == tcSharedRewriteUnrecoverable
	}
	if diagnostics.TC.HealthStatus != "" {
		if diagnostics.Recovery.Unrecoverable {
			diagnostics.TC.HealthStatus = "needs_reconcile"
		} else if diagnostics.Recovery.Pending {
			diagnostics.TC.HealthStatus = "recovering"
		}
	}
	if !i.diagnostics.lastRecoveryAt.IsZero() {
		recoveryAt := i.diagnostics.lastRecoveryAt
		diagnostics.Recovery.LastRecoveryAt = &recoveryAt
	}
	if !i.diagnostics.nextRetryAt.IsZero() {
		nextRetryAt := i.diagnostics.nextRetryAt
		diagnostics.Recovery.NextRetryAt = &nextRetryAt
	}
	i.diagnostics.access.Unlock()

	i.bypassRuleSetAccess.Lock()
	localState := scopedBypassRuleSetDiagnostics{
		Consistent:            !i.localBypassRules.inconsistent,
		Pending:               i.localBypassRules.needsRetry,
		PolicyVersion:         i.localBypassRules.policyVersion,
		ExpectedPolicyVersion: i.localBypassRules.expectedVersion,
		RetryCount:            i.localBypassRules.retryCount,
		BackendState:          make(map[string]BypassRuleSetBackendState, 2),
	}
	if i.localSocketAssignEnabled() && tcBackend != nil {
		localState.BackendState["TC"] = BypassRuleSetBackendState{Version: i.localBypassRules.tc.version, Known: i.localBypassRules.tc.known}
	}
	if runtime.cgroupBackend != nil {
		localState.BackendState["cgroup"] = BypassRuleSetBackendState{Version: i.localBypassRules.cgroup.version, Known: i.localBypassRules.cgroup.known}
	}
	sharedState := scopedBypassRuleSetDiagnostics{
		Consistent:            !i.sharedBypassRules.inconsistent,
		Pending:               i.sharedBypassRules.needsRetry,
		PolicyVersion:         i.sharedBypassRules.policyVersion,
		ExpectedPolicyVersion: i.sharedBypassRules.expectedVersion,
		RetryCount:            i.sharedBypassRules.retryCount,
		BackendState:          make(map[string]BypassRuleSetBackendState, 2),
	}
	if shared := runtime.sharedRewrite; shared != nil && shared.sharedBackendInstance() != nil {
		sharedState.BackendState["packet_rewrite"] = BypassRuleSetBackendState{Version: i.sharedBypassRules.shared.version, Known: i.sharedBypassRules.shared.known}
	}
	if i.sharedSocketAssignEnabled() && tcBackend != nil {
		sharedState.BackendState["TC"] = BypassRuleSetBackendState{Version: i.sharedBypassRules.tc.version, Known: i.sharedBypassRules.tc.known}
	}
	diagnostics.Local.BypassRuleSet = localState
	diagnostics.Shared.BypassRuleSet = sharedState
	diagnostics.Policy.Epoch = EBPFPolicyEpochDiagnostics{
		LocalConfirmed:  localState.PolicyVersion,
		LocalExpected:   localState.ExpectedPolicyVersion,
		SharedConfirmed: sharedState.PolicyVersion,
		SharedExpected:  sharedState.ExpectedPolicyVersion,
		Converged: localState.Consistent && sharedState.Consistent &&
			!localState.Pending && !sharedState.Pending &&
			localState.PolicyVersion == localState.ExpectedPolicyVersion &&
			sharedState.PolicyVersion == sharedState.ExpectedPolicyVersion,
	}
	i.bypassRuleSetAccess.Unlock()

	diagnostics.UDP.SessionCount = i.udpClientTable.count()
	diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, i.listeners.udpReadDiagnostics("cgroup")...)
	diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, i.tcListeners.udpReadDiagnostics("socket_assign")...)
	addUDPNATDiagnostics(&diagnostics.UDP.NAT, i.udpNat.diagnostics())
	if shared := runtime.sharedRewrite; shared != nil {
		diagnostics.UDP.SessionCount += shared.sharedUDPClientTable.count()
		diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, shared.listeners.udpReadDiagnostics("packet_rewrite")...)
		addUDPNATDiagnostics(&diagnostics.UDP.NAT, shared.udpNat.diagnostics())
	}
	if backend := runtime.cgroupBackend; backend != nil {
		var sampleError error
		if scheduler := i.cgroupRecovery(); scheduler != nil {
			state := scheduler.Diagnostics()
			diagnostics.Recovery.CgroupReclaim = &adapter.EBPFCgroupReclaimDiagnostics{
				Scans: state.ReleasedSocketScans, ScannedEntries: state.ReleasedSocketEntriesScanned,
				CandidateDuplicates: state.ReleasedSocketDuplicates, ReclaimedSockets: state.ReleasedSocketsReclaimed,
				SkippedScans: state.ReleasedSocketScanSkips, LastSkipReason: state.ReleasedSocketSkipReason,
				Failures: state.ReleasedSocketScanFailures, Pressure: state.ReleasedSocketPressure,
				PressureActivations: state.ReleasedSocketPressures,
				NamespaceChecks:     state.LivenessNamespaceChecks, SocketDumps: state.LivenessDumps,
				DumpCookies: state.LivenessCookies, NamespaceTimeNS: state.LivenessNamespaceTimeNS,
				DumpTimeNS: state.LivenessDumpTimeNS, Backend: state.ReclaimBackend,
				FallbackReason: state.DestroyFallbackReason, ReconcileIntervalNS: state.ReconcileIntervalNS,
				DestroyEvents: state.DestroyEvents, DestroyReclaimed: state.DestroyReclaimed,
				DestroyLossIncidents: state.DestroyLossIncidents, DestroyQueueOverflows: state.DestroyQueueOverflows,
				DestroyReaderFailures: state.DestroyReaderFailures,
			}
			diagnostics.Recovery.CgroupRingbufDropsKnown = state.KernelEventDropsKnown
			diagnostics.Recovery.CgroupRingbufDrops = state.KernelEventDrops
			diagnostics.Recovery.CgroupDeadlineOverflows = state.DeadlineOverflows
			diagnostics.Recovery.CgroupReaderFailures = state.ReaderFailures
			diagnostics.Recovery.CgroupSweeps = state.Sweeps
			diagnostics.Recovery.CgroupPartialSweeps = state.PartialSweeps
			diagnostics.Recovery.CgroupSweepFailures = state.SweepFailures
		}
		readStat := func(stat commonEBPF.CgroupUDPStat) uint64 {
			value, err := backend.UDPReleaseStat(stat)
			if err != nil {
				sampleError = errors.Join(sampleError, err)
				return 0
			}
			return value
		}
		diagnostics.UDP.NAT.RedirectAdmissionFailures = readStat(commonEBPF.CgroupUDPStatTCPRedirectFailure) + readStat(commonEBPF.CgroupUDPStatUDPRedirectFailure)
		diagnostics.UDP.NAT.UDPTokenAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPTokenFailure)
		diagnostics.UDP.NAT.UDPTokenReverseFailures = readStat(commonEBPF.CgroupUDPStatUDPTokenReverseFailure)
		diagnostics.UDP.NAT.UDPPeerAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPPeerFailure)
		diagnostics.UDP.NAT.TCPPeerAdmissionFailures = readStat(commonEBPF.CgroupUDPStatTCPPeerFailure)
		diagnostics.UDP.NAT.UDPRecoveryAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPRecoveryFailure)
		i.recordCounterSample(&diagnostics, "cgroup", backend, sampleError)
	}
	diagnostics.UDP.ReplySockets = i.udpReplySockets.snapshot()

	diagnostics.Counters = i.counters.snapshot()
	var sharedRewriteBackend *commonEBPF.SharedPacketRewriteBackend
	if shared := runtime.sharedRewrite; shared != nil {
		sharedRewriteBackend = shared.sharedBackendInstance()
	}
	if sharedRewriteBackend != nil {
		appendBackendSelections(diagnostics.Selections, "shared_rewrite.", sharedRewriteBackend.Selections())
		var sampleError error
		if failures, err := sharedRewriteBackend.TokenReservationFailures(); err == nil {
			diagnostics.Counters.TokenReservationFailures = failures
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if failures, err := sharedRewriteBackend.RewriteFailures(); err == nil {
			diagnostics.Counters.RewriteFailures = failures
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if passes, err := sharedRewriteBackend.IngressFragmentPasses(); err == nil {
			diagnostics.Counters.SharedIngressFragmentPasses = passes
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if passes, err := sharedRewriteBackend.EgressFragmentPasses(); err == nil {
			diagnostics.Counters.SharedEgressFragmentPasses = passes
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		i.recordCounterSample(&diagnostics, "shared_rewrite", sharedRewriteBackend, sampleError)
	}
	// fakeip_icmp can be hosted independently by the TC backend (local TC,
	// shared socket_assign) and by the shared packet-rewrite backend at the
	// same time -- each loads its own copy of the object -- so their counts
	// are summed rather than one overwriting the other.
	if (tcBackend != nil && tcBackend.ICMPEchoReplyEnabled()) ||
		(sharedRewriteBackend != nil && sharedRewriteBackend.ICMPEchoReplyEnabled()) {
		owners := struct {
			tc     *commonEBPF.TCBackend
			shared *commonEBPF.SharedPacketRewriteBackend
		}{tcBackend, sharedRewriteBackend}
		i.recordCounterSample(&diagnostics, "fakeip_icmp", owners, addFakeIPICMPCounters(&diagnostics.Counters, owners.tc, owners.shared))
	}
	if tcBackend != nil {
		stats, err := tcBackend.Stats()
		i.recordCounterSample(&diagnostics, "tc", tcBackend, err)
		if err == nil {
			diagnostics.Counters.TCSocketLookupFailures = stats.SocketLookupFailures
			diagnostics.Counters.TCSKAssignFailures = stats.SKAssignFailures
			diagnostics.Counters.TCAssignmentUpdateFailures = stats.AssignmentUpdateFailures
			diagnostics.Counters.TCReturnUpdateFailures = stats.ReturnUpdateFailures
			diagnostics.Counters.TCReturnConflicts = stats.ReturnConflicts
			diagnostics.Counters.TCReturnLookupFailures = stats.ReturnLookupFailures
			diagnostics.Counters.TCReturnFlowMissing = stats.ReturnFlowMissing
			diagnostics.Counters.TCReturnGenerationMismatch = stats.ReturnGenerationMismatch
			diagnostics.Counters.TCReturnFragmentMissing = stats.ReturnFragmentMissing
			diagnostics.Counters.TCReturnFragmentExpired = stats.ReturnFragmentExpired
			diagnostics.Counters.TCLocalFragmentPasses = stats.LocalFragmentPasses
			diagnostics.Counters.TCSharedFragmentPasses = stats.SharedFragmentPasses
		}
	}
	if tracker, ok := i.processTracker.(interface {
		Stats() (commonEBPF.ProcessTrackerStats, error)
	}); ok {
		stats, err := tracker.Stats()
		i.recordCounterSample(&diagnostics, "process", tracker, err)
		if err == nil {
			diagnostics.Counters.ProcessOwnerUpdateFailures = stats.OwnerUpdateFailures
			diagnostics.Counters.ProcessMetadataUpdateFailures = stats.MetadataUpdateFailures
		}
	}

	diagnostics.State = deriveDiagnosticsState(diagnostics)
	diagnostics.Recovery.CurrentIssue = deriveCurrentIssue(diagnostics)
	return diagnostics
}

func appendAttachmentDiagnostics(target []EBPFAttachmentDiagnostics, attachments []commonEBPF.AttachmentInfo) []EBPFAttachmentDiagnostics {
	for _, attachment := range attachments {
		selections := make(map[string]adapter.EBPFBackendSelection, len(attachment.Selections))
		appendBackendSelections(selections, "", attachment.Selections)
		target = append(target, EBPFAttachmentDiagnostics{
			Selections:     selections,
			InterfaceName:  attachment.InterfaceName,
			InterfaceIndex: attachment.InterfaceIndex,
			Role:           attachment.Role,
			Framing:        attachment.Framing,
			Mechanism:      attachment.Mechanism,
			ICMPEchoReply:  attachment.ICMPEchoReply,
			Slot:           attachment.Slot,
		})
	}
	return target
}

func appendBackendSelections(target map[string]adapter.EBPFBackendSelection, prefix string, states commonEBPF.BackendSelections) {
	for name, state := range states {
		attempts := make([]adapter.EBPFSelfBypassFallbackAttempt, len(state.FallbackAttempts))
		for n, attempt := range state.FallbackAttempts {
			attempts[n] = adapter.EBPFSelfBypassFallbackAttempt(attempt)
		}
		target[prefix+name] = adapter.EBPFBackendSelection{
			Requested: state.Requested, Probed: state.Probed, Verified: state.Verified,
			Selected: state.Selected, Stage: state.Stage, FallbackReason: state.FallbackReason,
			FallbackAttempts: attempts,
		}
	}
}

type counterSourceIdentity struct {
	owner      any // Comparable runtime-owner pointers, or a tuple of those pointers.
	instanceID string
}

// Called under lifecycleAccess. Interface reconciliation may replace a source
// and reset its counter maps without replacing the inbound itself.
func (i *Inbound) recordCounterSample(d *EBPFDiagnostics, source string, owner any, err error) {
	if i.diagnosticsCounterSources == nil {
		i.diagnosticsCounterSources = make(map[string]counterSourceIdentity)
	}
	identity := i.diagnosticsCounterSources[source]
	if identity.owner != owner {
		identity = counterSourceIdentity{owner: owner, instanceID: rand.Text()}
		i.diagnosticsCounterSources[source] = identity
	}
	sample := adapter.EBPFCounterSample{InstanceID: identity.instanceID, Source: source, Available: err == nil, ObservedAt: time.Now()}
	if err != nil {
		sample.Error = err.Error()
	}
	d.CounterSamples = append(d.CounterSamples, sample)
}

func deriveCurrentIssue(d EBPFDiagnostics) string {
	switch {
	case d.Recovery.Unrecoverable:
		return "backend_rebuild_required"
	case !d.Local.BypassRuleSet.Consistent || !d.Shared.BypassRuleSet.Consistent:
		return "policy_inconsistent"
	case d.State == EBPFDiagnosticsStateNeedsAttention:
		return "data_plane_unavailable"
	case d.TC.RequiresRebuild || d.TC.HealthStatus == "degraded":
		return "tc_attachment_degraded"
	case d.Recovery.Pending:
		return "recovery_pending"
	case d.Local.BypassRuleSet.Pending || d.Shared.BypassRuleSet.Pending || !d.Policy.Epoch.Converged:
		return "policy_pending"
	case d.UDP.State == "recovery_degraded":
		return "udp_recovery_degraded"
	case d.TC.Assignment.Failure != "":
		return "tc_maintenance_failed"
	case d.TC.Assignment.Pressure || d.UDP.State == "map_pressure":
		return "map_pressure"
	default:
		return ""
	}
}

func (i *Inbound) waitingAttachmentDiagnostics(attachments []EBPFAttachmentDiagnostics) ([]string, []string) {
	roles := make([]string, 0, 2)
	interfaces := make([]string, 0, 2)
	add := func(role, interfaceName string) {
		roleKnown := false
		for _, existing := range roles {
			if existing == role {
				roleKnown = true
				break
			}
		}
		if !roleKnown {
			roles = append(roles, role)
		}
		if interfaceName != "" {
			for _, existing := range interfaces {
				if existing == interfaceName {
					return
				}
			}
			interfaces = append(interfaces, interfaceName)
		}
	}
	if i.localSocketAssignEnabled() && !attachmentHasRole(attachments, "local") {
		defaultInterface := i.monitoredDefaultInterfaceName()
		if defaultInterface == "" {
			defaultInterface = "default"
		}
		add("local", defaultInterface)
	}
	if i.dataPlanes.sharedEnabled() && !attachmentHasRole(attachments, "shared") {
		configured := activeSharedInterfaces(i.sharedOptions.Interface, i.monitoredDefaultInterfaceName(), i.sharedOptions.AllowDefaultUpstreamInterface)
		if len(configured) == 0 {
			add("shared", "configured interface")
		} else {
			for _, interfaceName := range configured {
				if !attachmentHasInterface(attachments, interfaceName, "shared") {
					add("shared", interfaceName)
				}
			}
		}
	}
	return roles, interfaces
}

func attachmentHasInterface(attachments []EBPFAttachmentDiagnostics, interfaceName, role string) bool {
	for _, attachment := range attachments {
		if attachment.InterfaceName == interfaceName && (attachment.Role == role || attachment.Role == "local+shared") {
			return true
		}
	}
	return false
}

type fakeIPICMPCounterSource interface {
	ICMPEchoReplyEnabled() bool
	ICMPEchoReplyCount() (uint64, error)
	ICMPEchoPassThroughCount() (uint64, error)
	ICMPEchoRewriteFailureCount() (uint64, error)
}

func addFakeIPICMPCounters(counters *EBPFCounters, sources ...fakeIPICMPCounterSource) error {
	var sampleError error
	for _, source := range sources {
		if source == nil || !source.ICMPEchoReplyEnabled() {
			continue
		}
		replies, replyErr := source.ICMPEchoReplyCount()
		passThrough, passErr := source.ICMPEchoPassThroughCount()
		rewriteFailures, rewriteErr := source.ICMPEchoRewriteFailureCount()
		sampleError = errors.Join(sampleError, replyErr, passErr, rewriteErr)
		counters.FakeIPICMPReplies += replies
		counters.FakeIPICMPPassThrough += passThrough
		counters.FakeIPICMPRewriteFailureDrops += rewriteFailures
	}
	return sampleError
}

// deriveDiagnosticsState computes EBPFDiagnostics.State from the rest of the
// struct.
func deriveDiagnosticsState(d EBPFDiagnostics) string {
	// Checked first, ahead of waiting_for_interface: an unrecoverable
	// component or an inconsistent bypass_rule_set both mean an operator
	// has to act, regardless of whether every configured data plane
	// happens to also have an attachment recorded right now. Reporting
	// waiting_for_interface here (as an attachment lingering in
	// EBPFDiagnostics.Attachments from before the backend gave up on it
	// would otherwise let through) would suggest the fix is "wait", when it
	// is not.
	if d.Recovery.Unrecoverable || !d.Local.BypassRuleSet.Consistent || !d.Shared.BypassRuleSet.Consistent {
		return EBPFDiagnosticsStateNeedsAttention
	}
	if d.Local.Enabled && d.Local.DataPlane == "cgroup" && d.Local.CgroupAttachMode == "" {
		return EBPFDiagnosticsStateNeedsAttention
	}
	if d.Local.Enabled && d.Local.DataPlane != "cgroup" && !attachmentHasRole(d.Attachments, "local") {
		return EBPFDiagnosticsStateWaitingForInterface
	}
	if d.Shared.Enabled && !attachmentHasRole(d.Attachments, "shared") {
		return EBPFDiagnosticsStateWaitingForInterface
	}
	if d.Recovery.Pending || d.Local.BypassRuleSet.Pending || d.Shared.BypassRuleSet.Pending {
		return EBPFDiagnosticsStateRecovering
	}
	return EBPFDiagnosticsStateNormal
}

func attachmentHasRole(attachments []EBPFAttachmentDiagnostics, role string) bool {
	for _, attachment := range attachments {
		if attachment.Role == role || attachment.Role == "local+shared" {
			return true
		}
	}
	return false
}

// WriteJSON writes d as JSON, matching the shape sing-ebpf's kernel-probe
// report already uses for `sing-box tools ebpf status --json`.
