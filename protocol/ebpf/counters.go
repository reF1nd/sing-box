//go:build with_ebpf && (linux || android)

package ebpf

import (
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
)

// ebpfCounters contains cumulative process-side diagnostics. Counters are
// incremented only where the event is already observed and never per packet
// solely for reporting.
type ebpfCounters struct {
	// assignmentLookupFailures counts redirected packets whose assignment
	// could not be recovered in userspace.
	assignmentLookupFailures atomic.Uint64
	// sharedReconcileFailures counts failed packet-rewrite reconcile passes.
	sharedReconcileFailures atomic.Uint64
	// Recovery counts cover TC, packet-rewrite, and bypass-rule-set components.
	recoveryAttempts  atomic.Uint64
	recoverySuccesses atomic.Uint64
	recoveryFailures  atomic.Uint64
}

// EBPFCounters merges process-side atomics with native map counters. FakeIP
// counters are summed across every backend hosting the responder.
type EBPFCounters = adapter.EBPFCounters

func (c *ebpfCounters) snapshot() EBPFCounters {
	return EBPFCounters{
		AssignmentLookupFailures: c.assignmentLookupFailures.Load(),
		SharedReconcileFailures:  c.sharedReconcileFailures.Load(),
		RecoveryAttempts:         c.recoveryAttempts.Load(),
		RecoverySuccesses:        c.recoverySuccesses.Load(),
		RecoveryFailures:         c.recoveryFailures.Load(),
	}
}
