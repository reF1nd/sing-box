//go:build with_ebpf && (linux || android)

package ebpf

import (
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
)

const cgroupRecoveryMaxIdle = 30 * time.Second

func (i *Inbound) startCgroupRecoveryScheduler(backend *commonEBPF.CgroupBackend) {
	if backend == nil || i.udpTimeout <= 0 {
		return
	}
	scheduler := ebpfRuntime.NewUDPRecoveryScheduler(
		backend,
		ebpfRuntime.UDPRecoverySchedule{
			MaxIdle:                    cgroupRecoveryMaxIdle,
			EnableDestroyNotifications: true,
		},
		ebpfRuntime.UDPRecoveryHooks{
			Debug: func(operation string, err error) {
				i.logger.Debug(operation, ": ", err)
			},
			QueueOverflow: func(at time.Time) {
				i.cgroupRecoveryQueueOverflows.Add(1)
				i.cgroupRecoveryQueueOverflowAt.Store(at.UnixNano())
			},
		},
	)
	i.cgroupRecoveryAccess.Lock()
	if i.cgroupRecoveryScheduler != nil {
		i.cgroupRecoveryAccess.Unlock()
		return
	}
	pendingExpiry := i.cgroupRecoveryExpiryPending
	i.cgroupRecoveryExpiryPending = false
	if pendingExpiry {
		scheduler.RequestExpirySweep()
	}
	scheduler.Start(i.ctx, backend.UDPUserspaceCleanupMode() == "ringbuf")
	i.cgroupRecoveryScheduler = scheduler
	i.cgroupRecoveryAccess.Unlock()
}

func (i *Inbound) stopCgroupRecoveryScheduler() {
	i.cgroupRecoveryAccess.Lock()
	scheduler := i.cgroupRecoveryScheduler
	i.cgroupRecoveryScheduler = nil
	i.cgroupRecoveryExpiryPending = false
	i.cgroupRecoveryAccess.Unlock()
	if scheduler != nil {
		scheduler.Stop()
	}
}

func (i *Inbound) enqueueCgroupRecoveryEvent(event commonEBPF.UDPReleaseEvent) {
	if scheduler := i.cgroupRecovery(); scheduler != nil {
		scheduler.Enqueue(event)
	}
}

func (i *Inbound) requestCgroupRecoverySweep() {
	if scheduler := i.cgroupRecovery(); scheduler != nil {
		scheduler.RequestSweep()
	}
}

func (i *Inbound) requestCgroupRecoveryExpirySweep() {
	i.cgroupRecoveryAccess.Lock()
	scheduler := i.cgroupRecoveryScheduler
	if scheduler == nil {
		i.cgroupRecoveryExpiryPending = true
		i.cgroupRecoveryAccess.Unlock()
		return
	}
	i.cgroupRecoveryAccess.Unlock()
	scheduler.RequestExpirySweep()
}

func (i *Inbound) signalCgroupRecoveryReaderError() {
	if scheduler := i.cgroupRecovery(); scheduler != nil {
		scheduler.ReaderFailed()
	}
}

func (i *Inbound) cgroupRecovery() *ebpfRuntime.UDPRecoveryScheduler {
	i.cgroupRecoveryAccess.Lock()
	defer i.cgroupRecoveryAccess.Unlock()
	return i.cgroupRecoveryScheduler
}
