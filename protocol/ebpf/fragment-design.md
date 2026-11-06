# External fragment interception

This is a design proposal, not an implemented capability. External fragments
currently follow the existing pass-through policy. Private-namespace reply
fragment handling is a separate capability and does not imply input coverage.

## Boundaries

sing-ebpf owns parsing, bounded fragment state, capability selection and packet
delivery. sing-box supplies generic policy inputs and reports the effective
coverage. Neither the library nor its fragment keys should depend on DNS,
FakeIP or sing-box routing rules. Do not change existing user configuration or
silently turn the current pass-through policy into a drop policy.

## Packet rewrite

Investigate recording the first fragment's selected flow and rewrite action,
then applying it to later fragments. Keys must distinguish address family,
source, destination, fragment ID, protocol and ingress scope. Interfaces and
runtime generations must prevent stale decisions from crossing network resets.
The implementation must bound entry count and lifetime, and account for ID
reuse, out-of-order fragments, cache pressure and policy changes. A cache miss
must have a documented policy; dropping unknown tails is not a harmless default.

## Socket assignment

A verdict cache alone is insufficient. Socket lookup needs a transport tuple,
and a later fragment does not contain the transport header. Establish where
reassembly occurs relative to redirection, private namespaces and assignment,
then prove that the original tuple and local/shared policy remain intact. Do
not translate this path into packet rewrite as an implicit fallback.

## Acceptance

Before enabling interception, test IPv4 and IPv6 first/tail fragments,
extensions, reordering, duplicate IDs, missing first fragments, capacity and
timeout, policy updates, interface recreation and namespace teardown. Include
MTU changes and large UDP replies, checksums, UID/MAC/CIDR policy, verifier
loads on supported older kernels and Android vendor kernels. Measure state
memory and per-packet helper cost. Diagnostics must distinguish input fragment
coverage, reply fragment coverage, cache misses and drops.
