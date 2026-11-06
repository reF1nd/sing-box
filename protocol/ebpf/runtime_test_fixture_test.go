//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
)

type testTCRuntime struct {
	backend     *commonEBPF.TCBackend
	networkInfo commonEBPF.TCNetworkInfo
	attachments []commonEBPF.AttachmentInfo
	closed      bool
}

func (r *testTCRuntime) Backend() *commonEBPF.TCBackend { return r.backend }
func (r *testTCRuntime) TCDiagnostics() commonEBPF.TCDiagnostics {
	return commonEBPF.TCDiagnostics{NetworkInfo: r.networkInfo}
}
func (r *testTCRuntime) Reconcile(string, []string, []netip.Addr) error { return nil }
func (r *testTCRuntime) HealthCheck(string, []string, []netip.Addr) (bool, error) {
	return true, nil
}
func (r *testTCRuntime) RepairInfrastructure() (bool, error)                   { return false, nil }
func (r *testTCRuntime) AttachmentStateChanged(string, []string) (bool, error) { return false, nil }
func (r *testTCRuntime) AttachmentDiagnostics() []commonEBPF.AttachmentInfo {
	return append([]commonEBPF.AttachmentInfo(nil), r.attachments...)
}
func (r *testTCRuntime) UpdateHostAddresses([]netip.Addr) error { return nil }
func (r *testTCRuntime) Disable() error                         { return nil }
func (r *testTCRuntime) IsClosed() bool                         { return r.closed }
func (r *testTCRuntime) Close() error                           { r.closed = true; return nil }

type testSharedKernelRuntime struct {
	backend     *commonEBPF.SharedPacketRewriteBackend
	attachments []commonEBPF.AttachmentInfo
	enabled     bool
	closed      bool
	rebuild     bool
}

func (r *testSharedKernelRuntime) Backend() *commonEBPF.SharedPacketRewriteBackend { return r.backend }
func (r *testSharedKernelRuntime) Reconcile([]string, []netip.Addr) error          { return nil }
func (r *testSharedKernelRuntime) HealthCheck([]string, []netip.Addr) (bool, error) {
	return true, nil
}
func (r *testSharedKernelRuntime) State() ebpfRuntime.SharedPacketRewriteState {
	return ebpfRuntime.SharedPacketRewriteState{
		Enabled: r.enabled, Closed: r.closed,
		BackendClosed: r.backend == nil || r.backend.IsClosed(), RequiresRebuild: r.rebuild,
	}
}
func (r *testSharedKernelRuntime) AttachmentDiagnostics() []commonEBPF.AttachmentInfo {
	return append([]commonEBPF.AttachmentInfo(nil), r.attachments...)
}
func (r *testSharedKernelRuntime) IsClosed() bool { return r.closed }
func (r *testSharedKernelRuntime) Close() error   { r.closed = true; return nil }
