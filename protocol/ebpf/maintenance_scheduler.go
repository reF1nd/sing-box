//go:build with_ebpf && (linux || android)

package ebpf

import (
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
)

const maintenanceMaxFailures = 5

var dataPlaneMaintenanceSchedule = ebpfRuntime.MaintenanceSchedule{
	Watchdog:     time.Minute,
	Continuation: 100 * time.Millisecond,
	Cooldown:     5 * time.Second,
	Pressure:     time.Second,
	MaxFailures:  maintenanceMaxFailures,
}

// Keep the scheduling state in sing-ebpf. This alias leaves the consumer
// package responsible only for choosing the schedule and interpreting the
// result; it does not duplicate timer, retry, or pressure state here.
type maintenanceJob = ebpfRuntime.MaintenanceJob

func newMaintenanceJob(config ebpfRuntime.MaintenanceSchedule) *maintenanceJob {
	return ebpfRuntime.NewMaintenanceJob(config)
}

func updateMapPressure(
	active bool,
	belowExitRounds uint32,
	usage commonEBPF.MapUsage,
	enterPercent uint64,
	exitPercent uint64,
	exitRounds uint32,
) (bool, uint32, bool, bool) {
	return ebpfRuntime.UpdateMapPressure(active, belowExitRounds, usage, ebpfRuntime.MapPressureHysteresis{
		EnterPercent: enterPercent,
		ExitPercent:  exitPercent,
		ExitRounds:   exitRounds,
	})
}
