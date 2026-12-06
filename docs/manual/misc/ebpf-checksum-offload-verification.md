---
icon: material/check-decagram
---

# eBPF checksum/offload verification

A sending-side capture can show an incomplete checksum before the NIC finishes
hardware offload. Check the receiving payload and a remote capture before
attributing this to eBPF.

For a reproducible report, record the interface, MTU, kernel, NIC driver and
firmware, inbound data plane and whether the problem affects local or shared
traffic. Compare a bypassed flow with an intercepted flow and save diagnostics
before and after the test.

The physical-NIC test procedure and tool options are maintained in
[sing-ebpf](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.4/docs/checksum-offload.md).
It is a developer test that changes NIC offload settings. Virtual links alone
cannot validate physical firmware behavior.

For general report collection, see
[Troubleshooting](/manual/misc/ebpf-troubleshooting/).
