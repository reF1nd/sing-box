---
icon: material/chip
---

# eBPF kernel requirements

The [eBPF inbound](/configuration/inbound/ebpf/) requires Linux or root Android
and a build with `with_ebpf`. Kernel version alone does not establish support:
vendor backports, kernel configuration, permissions and security policy matter.

## Data planes

| Requirement | Local `cgroup` | Shared `packet_rewrite` | `socket_assign`, either scope |
| --- | --- | --- | --- |
| BPF syscall and required programs/maps | Required | Required | Required |
| cgroup v2 and `CONFIG_CGROUP_BPF` | Required | Not required | Optional self-bypass/process tracking |
| TC classifier and attachment support | Not required | Required | Required |
| External link | No interface attachment | Ethernet | Ethernet or supported raw-IP, PPP and tunnel links |
| `CONFIG_NET_NS` and namespace permissions | Not required | Not required | Required |
| Netkit or veth delivery | Not required | Not required | Required |
| Socket-assignment helpers | Not required | Not required | Required |

Local and shared choices are independent. Source MAC matching always requires
Ethernet framing. Loopback and unrecognized framing are not supported TC inputs.

Cgroup UDP recvmsg hooks entered mainline in Linux 5.2; the tested 4.19.325
stable kernel contains backports. Socket assignment needs `bpf_sk_assign`,
introduced in mainline 5.7. These are upstream feature boundaries, not blanket
minimum-version promises.

Netkit is optional, available upstream since 6.7 with `CONFIG_NETKIT`. A rejected
netkit setup falls back to veth. TCX is optional at every TC priority and falls
back to clsact. Neither raises the compatibility requirement of the fallback.
A selected netkit link does not by itself prove a performance improvement.

## Standard Linux and OpenWrt

Run sing-box as root. Capability-only setups must permit BPF creation, network
administration and all selected attachment operations. Namespace creation and
entry need `CAP_SYS_ADMIN` even on newer kernels; startup program inspection
and TCX ordering can also need it. Older kernels may require permission to
raise the memlock limit. LSM or lockdown policy can still deny operations.

Enable `CONFIG_BPF`, `CONFIG_BPF_SYSCALL` and the selected path's facilities.
For TC, retain `CONFIG_NET_CLS_BPF`, `CONFIG_NET_SCH_INGRESS` and
`CONFIG_NET_CLS_ACT` for the clsact fallback. Socket assignment also needs
`CONFIG_NET_NS` and a usable `CONFIG_NETKIT` or `CONFIG_VETH` link.
Enable IPv6 facilities when requesting IPv6 interception.
`CONFIG_BPF_JIT` is strongly recommended.

Mount cgroup2 for local cgroup interception. bpffs is needed for pin-based
integration, rather than every deployment. Required route and interface
sysctls must be writable.

On OpenWrt, install modules built for the exact running target kernel and
architecture. Common package names include `kmod-bpf`, `kmod-sched-core` and
`kmod-veth`, but names and provided classifiers vary by release. Verify the
actual kernel facilities rather than installing an unrelated host package.

Normal builds and operation do not need an Android NDK, clang, cgo, libbpf,
`bpftool`, `tc` or `ip`. System inspection commands in the troubleshooting
guide are optional diagnostic tools.

## Root Android

Test with the service's actual root environment and SELinux domain. Root in an
interactive shell does not prove that a managed service can load BPF, attach
hooks or change networking.

Local cgroup needs access to the selected cgroup v2 subtree. Vendor netd programs
can occupy hooks; the runtime preserves accounting and policy programs and
refuses unsafe replacement. A denied optional release/process hook can use its
fallback without making the primary path unsupported.

Socket assignment additionally needs namespace creation/reentry, netkit or veth,
TC, transparent sockets, routes and sysctl permissions. The namespace is used
for TCP and UDP. Failure does not silently select host listeners.
Local cgroup alone needs neither TC nor this delivery namespace.

Record device model, build fingerprint, full kernel release, SELinux denials
and the effective runtime path. Wi-Fi/mobile/hotspot transitions and vendor
raw-IP links require device testing.

## LPM trie safety

Linux 6.6.0 through 6.6.46 contains an LPM trie key-layout defect that can fault
on affected UBSAN/fortify builds during updates. The fix is included in 6.6.47
and may be backported.

Before policy writes, sing-ebpf requires positive evidence of the fixed
`bpf_lpm_trie_key_u8` BTF layout on that release range. Without it, startup or a
policy update is refused before the unsafe write. There is no unsafe override.

The check applies when policy requires LPM writes, including UID/source
selection, private/destination prefix policy, force prefixes, or configured
eBPF bypass rule sets that can later publish CIDRs. Empty maps alone do not
require writes. A FakeIP range may be omitted from force policy when it is
redundant; enabling lower-priority bypass or an ICMP responder can make it
necessary. Ordinary routing rule sets are not eBPF bypass rule sets.

The standalone status command does not parse the inbound configuration and
cannot certify its LPM policy. Real startup validates the configured policy.

## Probe and deploy

Run a probe for the intended path with the same privileges as the service:

```sh
sing-box tools ebpf status --local-data-plane cgroup --network tcp,udp --json
sing-box tools ebpf status --shared-data-plane packet_rewrite --interface br-lan --json
sing-box tools ebpf status --local-data-plane socket_assign --shared-data-plane socket_assign --interface br-lan --json
```

An explicit data-plane flag disables the unspecified scope. Without either
flag, `--mode local|shared|all` selects the default mechanisms; the default mode
is `all`. Add `--ipv6=false` when appropriate.

`--cgroup-path` inspects a selected cgroup; its probe default is the current
process cgroup, while the inbound's default interception scope is the visible
root. `--local-interface` inspects a local TC interface. `--process-tracking`
and `--fakeip-icmp` include those optional checks.

The command loads and closes objects but does not attach programs, create
delivery links, configure routes or change sysctls. Required `FAIL` or
`UNKNOWN` results cause a nonzero exit. Successful preflight still needs a real
startup, TCP/UDP traffic test and graceful shutdown.

For shared operation, configure OS forwarding, firewall, NAT and client
addressing separately. Interfaces becoming the default upstream are excluded
unless `shared.allow_default_upstream_interface` is enabled. Multiple runtimes can share an
interface, subject to ownership and hook constraints; sing-box still permits
only one local eBPF inbound per process.

Packet-based hooks pass external IPv4 fragments and non-atomic IPv6 fragments;
atomic IPv6 fragments are processed. `udp_fragment` concerns generated replies,
not input-fragment interception.

For implementation details and the current compatibility test matrix, see
[sing-ebpf platform requirements](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.7/docs/platforms.md).
For failure collection, see [Troubleshooting](/manual/misc/ebpf-troubleshooting/).
