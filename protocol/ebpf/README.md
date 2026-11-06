# eBPF inbound

This package adapts sing-ebpf mechanisms to sing-box. User options and traffic
semantics are documented in `docs/configuration/inbound/ebpf.md`.

## Ownership

- `config.go` validates options and builds the data-plane plan. The plan is
  fixed for the inbound lifetime; changing attachments does not change it.
- `lifecycle_*.go` constructs listeners and connects the selected runtimes.
  `interface_*.go` translates network-manager events into reconciliation.
- sing-ebpf owns programs, maps, attachment mechanisms, kernel compatibility,
  routing resources and generic maintenance scheduling. Its runtime snapshots
  describe effective resources without exposing kernel handles.
- sing-box owns DNS/FakeIP integration, rule-set and package policy translation,
  listener metadata, routing, NAT sessions, application logs and API encoding.

Local cgroup/socket assignment and shared packet rewrite/socket assignment
remain independent choices. A lifecycle helper must not require an unrelated
data plane or change the meaning of a user's configuration.

## UDP state

`udp_session_registry.go` provides sharded lookup and generation ownership for
both client tables. The payloads remain separate: cgroup/TC bindings and shared
rewrite flows have different return handles and cleanup obligations.

Acquire a registry shard before a payload lock. Generation claiming, payload
transfer and retirement are serialized by the shard. An old NAT close callback
may retire its own payload but must not remove a replacement generation. Keep
redirect reference updates within that ownership boundary; perform backend
cleanup after collecting the retired handles.

`cgroup_recovery.go` connects the application release reader to sing-ebpf's
`runtime.UDPRecoveryScheduler`. The scheduler owns recovery deadlines, loss
follow-up and bounded scan continuation. NAT notifications remain here. Stop
the reader and join the scheduler before closing the cgroup backend.

`udp_nat.go` implements sing's `canceler.PacketConn` contract: `Timeout` returns
the configured idle interval, and `SetTimeout` updates that interval. Uplink
activity and successful single or batched replies refresh the same cache entry
and LRU position. Batch writers must retain this wrapper. The cleanup heap checks
the cache's current deadline when due; packet writes do not reschedule the heap.
Cache renewal uses the expected connection value so a late write cannot renew a
replacement generation. Session creation counts exclude lifetime updates.

Reply writers classify errors only after a datagram send. `EMSGSIZE` drops the
oversized datagram; `ENOBUFS` and `ENOMEM` drop the datagram under pressure.
`EAGAIN` stays with Go's network poller. A batch keeps its unsent suffix across
poll waits and continues after a packet-local failure without replaying its
successful prefix. Buffer ownership follows sing's `PacketWriter` and
`PacketBatchWriter` contracts, including on errors.

`udpio.DatagramWriteDrops` carries explicit packet-loss counts back to the NAT
wrapper. Only that report is recoverable; setup errors and fatal siblings in a
joined error still terminate the session. A wholly dropped batch does not renew
the idle deadline. sing's existing copier, counters and timeout selection remain
in use; no fork or dependency change is required.

TC replies retain UDP_SEGMENT grouping equivalent to sing's batch writer.
The local sender is needed because that writer's public API does not return
partial progress. A successful GSO prefix is translated to its original
datagram count; unsupported offload falls back to sendmmsg. Congestion or a
too-large GSO message retries only its unsent datagrams without disabling
offload for future batches. OOB replies retain their packet-info controls.

External fragment interception is a separate design described in
[`fragment-design.md`](fragment-design.md). It is not enabled by these changes.

## Diagnostics

`adapter/ebpf.go` defines the application diagnostic values once. This package
collects and renders those values; `daemon/started_service_ebpf.go` encodes them
for the API. The daemon and dashboard use the same protobuf schema.

Schema 36 groups path, self-bypass, TC, UDP, recovery and policy state, and adds
`udp.nat.sendBusyDrops` and `udp.nat.sendTooLargeDrops` for reply losses. Removed
protobuf field numbers are reserved. Update the server and dashboard together
when changing the wire contract. Unknown or missing measurements must not be
displayed as healthy zeroes, disabled features or successful recovery.

UDP NAT admission is byte-based: each session is limited to 208 KiB and the
service as a whole to 32 MiB. Diagnostics expose current and maximum queued
bytes; the legacy packet-depth fields remain for wire compatibility and are not
used as an admission limit.

Lightweight snapshots must not enumerate maps. Deep inspection is cancellable,
uses owned resource IDs and reports collection failures separately from empty
state. Keep packet-path diagnostics free of scans and logs.

## Verification

Run the package and daemon tests with `with_ebpf`, including race checks for
session handover, cleanup and recovery. Also test daemon/dialer builds without
the tag and cross-build Android. For runtime changes, run sing-ebpf's privileged
integration tests and retain Android device coverage for vendor-specific hooks.

After changing the protobuf schema, regenerate Go and dashboard bindings, then
run dashboard tests, type checks, lint and its production build. Generated BPF
objects need regeneration only when their native sources or build inputs change.
