//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"sync/atomic"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
)

// ebpfCounters contains cumulative process-side diagnostics. Counters are
// incremented only where the event is already observed and never per packet
// solely for reporting.
type ebpfCounters struct {
	// assignmentLookupFailures counts redirected packets whose assignment
	// could not be recovered in userspace.
	assignmentLookupFailures atomic.Uint64
	assignmentLookupMissing  atomic.Uint64
	assignmentLookupStale    atomic.Uint64
	// sharedReconcileFailures counts failed packet-rewrite reconcile passes.
	sharedReconcileFailures atomic.Uint64
	// Recovery counts cover TC, packet-rewrite, and bypass-rule-set components.
	recoveryAttempts  atomic.Uint64
	recoverySuccesses atomic.Uint64
	recoveryFailures  atomic.Uint64
}

func (c *ebpfCounters) recordAssignmentLookupFailure(err error) {
	c.assignmentLookupFailures.Add(1)
	switch {
	case errors.Is(err, commonEBPF.ErrTCAssignmentNotFound):
		c.assignmentLookupMissing.Add(1)
	case errors.Is(err, commonEBPF.ErrTCAssignmentStale):
		c.assignmentLookupStale.Add(1)
	}
}

// EBPFCounters merges process-side atomics with native map counters. FakeIP
// counters are summed across every backend hosting the responder.
type EBPFCounters = adapter.EBPFCounters

func (c *ebpfCounters) snapshot() EBPFCounters {
	return EBPFCounters{
		AssignmentLookupFailures: c.assignmentLookupFailures.Load(),
		AssignmentLookupMissing:  c.assignmentLookupMissing.Load(),
		AssignmentLookupStale:    c.assignmentLookupStale.Load(),
		SharedReconcileFailures:  c.sharedReconcileFailures.Load(),
		RecoveryAttempts:         c.recoveryAttempts.Load(),
		RecoverySuccesses:        c.recoverySuccesses.Load(),
		RecoveryFailures:         c.recoveryFailures.Load(),
	}
}
