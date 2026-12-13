---
icon: material/stethoscope
---

# eBPF troubleshooting

Collect logs and diagnostics from startup through reproduction and graceful
shutdown. A startup log alone rarely explains intermittent loss or resource
growth.

## Report checklist

Include:

1. Full `sing-box version` output, commit and build tags.
2. The eBPF configuration and relevant route/DNS rules, with credentials removed.
3. Device, OS and full kernel release. On Android, include the build fingerprint
   and relevant SELinux denials; on OpenWrt, include `ubus call system board`.
4. Debug logs covering startup, the first error, reproduction and shutdown.
5. The affected protocol, local/shared scope, source UID or client, reproduction
   steps and whether restarting changes the result.
6. A capability report matching the configured data planes and a runtime report
   before and after the failure.

Use the same privileges and service environment for the probe:

```sh
sing-box tools ebpf status --local-data-plane cgroup --network tcp,udp --json
sing-box tools ebpf status --shared-data-plane packet_rewrite --interface br-lan --json
```

Pass both data-plane flags for a combined configuration. Add `--ipv6=false` when
appropriate. The probe loads objects but does not attach traffic hooks or check
the full inbound policy; successful preflight is not a traffic test.

With the [sing-box API service](/configuration/service/api/) enabled:

```sh
sing-box api ebpf --url http://127.0.0.1:9090
sing-box api ebpf --url http://127.0.0.1:9090 --deep
```

Use `--secret` or `BOX_API_SECRET` if authentication is enabled. Use the API
service address, which is not necessarily the Clash API address.
Deep inspection enumerates owned kernel resources on demand and may reuse a
result for up to five seconds. Repeated deep polling is unnecessary for normal
status monitoring.

## Runtime status

| State | Meaning | Action |
| --- | --- | --- |
| `normal` | Configured paths are attached and no recovery is pending. | Compare counters around a controlled flow. |
| `waiting_for_interface` | A configured TC path has no eligible interface. | Check interface names and default-interface policy. |
| `recovering` | A recoverable change failed and retry is scheduled. | Save the error and another report after `nextRetryAt`. |
| `needs_attention` | Safe reconciliation or rollback cannot continue. | Save evidence and restart the inbound. |

`recovery.currentIssue` describes an outstanding issue. `lastError` may remain
after recovery and is not proof of a current failure. A local cgroup backend
missing from a running inbound is not an interface-wait condition.

Startup emits a brief Info event. Debug events such as `tc_runtime` and
`cgroup_runtime` include the effective path. Attachment changes record previous
and current resources. Missing-default-interface warnings occur on state
transitions, rather than every retry.

`selections` describes requested and effective backends. A successful preliminary
probe alone does not indicate use: check `verified`, `selected` and the actual
attachment. A fallback reason explains selection; it does not necessarily mean
the selected fallback is failing.

### Maps and counters

- A non-observable map, including socket storage, is not unhealthy merely because
  occupancy is unavailable. Configured policy maps may legitimately be full.
- Partial or failed inspection is not zero occupancy and cannot prove recovery.
  Sampled peaks can miss short spikes.
- Compare cumulative counters only between available samples with unchanged
  `instanceID` and source identity. Missing samples are not zero.
- Kernel release-event loss, userspace queue overflow and reader failure are
  separate conditions. Preserve the report rather than grouping them all as
  map corruption.
- `recovery.cgroupReclaim`, when present, reports released-socket scan work,
  reclaimed sockets, skipped scans, failures and current reclaim pressure.
  A missing group is not a measured zero. The last skip reason is historical;
  pressure mode indicates accelerated maintenance, not necessarily packet loss.
- Increasing UDP queue drops indicate queue pressure. Queues are byte-limited:
  208 KiB per session and 32 MiB per eBPF UDP NAT service, without user tuning.
- `sendBusyDrops` counts replies dropped under socket pressure;
  `sendTooLargeDrops` counts oversized replies. These differ from receive drops
  and session setup failures. Check MTU and socket pressure if they keep rising.

The API includes `schemaVersion`; use matching server/dashboard versions.
API JSON uses names such as `counterSamples` and `recovery.currentIssue`.
Standalone library JSON has a different field naming convention.
Detailed developer contracts are in
[sing-ebpf diagnostics](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.7/docs/diagnostics.md).

## Startup failures

Check [Kernel requirements](/manual/misc/ebpf-kernel-requirements/) and retain the
complete error, including verifier output.

| Failure | Check |
| --- | --- |
| Object load denied | BPF capabilities, verifier, lockdown and SELinux/LSM policy |
| Cgroup attach denied or occupied | Selected subtree, existing hook owner and service permissions |
| TC attach fails after successful preflight | Actual interface framing, TC state, ownership and netlink error |
| Namespace/delivery setup fails | Namespace permissions, netkit/veth, routes and writable sysctls |
| LPM policy refused | Full kernel release and the documented LPM safety restriction |

Do not remove vendor policy/accounting programs to bypass an occupied-hook error.
A denied optional release, listener fast path or process-tracking hook may
legitimately select a supported fallback.

## Interface and network changes

Local cgroup follows its cgroup subtree. Local socket assignment follows the
default interface. Shared follows configured client interfaces, retrying missing
ones. A shared interface becoming the default upstream is excluded unless
`shared.allow_default_upstream_interface` is enabled.

Capture interface and route state before and after the event when tools are
available:

```sh
ip -details link show
ip route show table all
ip -6 route show table all
tc -details qdisc show
tc -statistics -details filter show dev wlan0 ingress
tc -statistics -details filter show dev wlan0 egress
```

Replace `wlan0` with the actual interface. TCX attachments are not fully described
by clsact filter output; retain the API attachment report too.
Do not remove internal delivery links or filters while sing-box is running.

Compare network generation and ifindex changes with the first warning. The last
local attachment can remain while a replacement default interface is unavailable.
Recovery does not recreate forwarding, NAT, DHCP, hotspot prefixes or routes
removed by Android. Configure those operating-system services separately.

## UDP errors and bypassed traffic

`lookup TC eBPF UDP assignment: no such file or directory` means no valid
assignment was found for the lookup. Possible causes include expiry, publication
failure or a network-generation change. UDP lookup is not normally a consuming
read. Compare publication, lookup and generation counters around a controlled
flow before attributing this to map failure.

For `bind ...: address already in use`, check the failing socket, its namespace,
the configured data plane and other running instances. Socket assignment uses
isolated TCP/UDP listeners; do not flush host conntrack or delete unrelated
sockets.

For traffic that bypasses, verify the actual attachment and test a destination
that does not match UID/source, port or destination bypass rules. Consider DNS
mode and socket ownership when testing delegated DNS. Packet-based hooks pass
IPv4 fragments and non-atomic IPv6 fragments by design. Input-fragment behavior
is distinct from generated UDP reply fragmentation.

If checksums are suspect, receiving payload and remote captures take precedence:
a sending capture can precede hardware checksum completion.
See [Checksum/offload verification](/manual/misc/ebpf-checksum-offload-verification/).

## CPU and memory

The debug endpoint can provide Go profiles:

```json
{
  "experimental": {
    "debug": {
      "listen": "127.0.0.1:6060"
    }
  }
}
```

```sh
curl -o cpu.pprof 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'
curl -o heap.pprof 'http://127.0.0.1:6060/debug/pprof/heap?gc=1'
curl -o goroutine.txt 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=2'
go tool pprof -top cpu.pprof
go tool pprof -top heap.pprof
```

Go profiles do not include BPF execution or kernel map memory. Include session
counts, queue usage and owned map diagnostics when reporting sustained growth.

## Kernel crashes

After reboot, copy `/sys/fs/pstore` before another crash overwrites it. Include
available `console-ramoops-*`, `dmesg-ramoops-*` and `pmsg-ramoops-*` files, plus
kernel logs and the full kernel release. Userspace logs ending abruptly cannot
identify a kernel fault alone.

## Shutdown

Prefer the service's normal stop or `SIGTERM`. `SIGKILL` skips userspace cleanup;
FD-owned links may disappear, while routes, devices or sysctls can remain.
Do not assume the next start can recover every external resource automatically.

Preserve cleanup errors and exact resource identities. Remove only positively
identified owned state; unrelated filters and vendor programs must remain.
Capture evidence before restarting when a failure is reproducible.

Logs, profiles and captures can contain addresses, domains, package names and
paths. Remove credentials before sharing, while preserving timestamps, errors,
resource IDs and event order.
