# MASQUE Server

!!! question "Since sing-box 1.15.0"

`masque-server` endpoint is an IP proxying over HTTP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484), CONNECT-IP) server.

## Structure

```json
{
  "type": "masque-server",
  "tag": "masque-server",

  ... // Listen Fields

  "version": [],
  // "h3_congestion_control": "bbr",
  "users": [
    {
      "username": "",
      "password": "",
      "address": []
    }
  ],
  "tls": {},
  "path": "",
  "address": [],
  "advertise_routes": [],
  // "tcp_congestion_control": "bbr",
  "system": false,
  "gso": false,
  "inner_domain_resolver": "", // or {}
  "name": "",
  "mtu": 1280,

  ... // HTTP2 Fields / QUIC Fields
  ... // UDP NAT Fields
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

## Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details. `udp_timeout` is part of the [UDP NAT Fields](#udp-nat-fields) below.

## Fields

### version

List of HTTP versions to serve.

Available values: `1`, `2`, `3`.

All versions are used by default.

TLS is required for `3`.

### users

HTTP users, verified by the `Authorization` header.

No authentication required if empty.

Each entry supports an optional `address` field (a bare IP string or a list of bare IPs, at most one IPv4 and one IPv6) to reserve fixed tunnel IP address(es) for that authenticated username. Omitting `address` or setting it to `[]` preserves the existing dynamic pool allocation behavior.

- A user with reserved `address` must have a non-empty `username` that does not collide with any other entry in `users`.
- Each reserved address must be a bare IP (CIDR prefixes such as `10.80.1.8/24` belong on the client) belonging to and assignable within a configured top-level `address` pool of the same IP family, and must be unique across all users.
- Reserved addresses are skipped by the dynamic allocator and cannot be claimed by other peers via `advertise_routes`, even while the owner is offline. If a reserved address is already occupied by an active or handshaking session, the new session is rejected with `503 Service Unavailable` for the client to retry.
- For authenticated dynamic users without a reservation for an IP family (and in anonymous mode when `users` is empty), if a client sends an explicit RFC 9484 `ADDRESS_REQUEST` for a host IP that is assignable within the matching pool, currently unoccupied, and not reserved for another user, the server adopts that IP for the session; otherwise the server rejects the request per RFC 9484 without switching addresses. Unlike `users[].address`, a client-requested IP is not permanently reserved after the session disconnects.
- In dual-stack configurations, reserving only one IP family (for example IPv4) keeps existing dynamic allocation for the other family.

Example with reserved IPv4, dual-stack, and dynamic users:

```json
"address": ["10.80.1.1/24", "fd00::1/64"],
"users": [
  { "username": "b", "password": "<password>", "address": "10.80.1.8" },
  { "username": "c", "password": "<password>", "address": ["10.80.1.9", "fd00::9"] },
  { "username": "other", "password": "<password>" }
]
```

### h3_congestion_control

Selects the local sender congestion controller for HTTP/3 connections. Applies only to HTTP/3.

Available values: `new_reno`, `cubic`, `bbr`, `none`.

Omitting the field preserves the existing defaults: NewReno on the client and BBR on the server. BBR uses the Standard profile; profile and bandwidth parameters are not exposed. The setting affects only local sending, so the two peers may select different algorithms.

When configured, `version` must include `3`. The default version list includes `3`. Builds without QUIC support reject this setting.

This field does not change version fallback. Client fallback remains controlled by `disable_version_fallback`; the setting has no effect after fallback to HTTP/1 or HTTP/2.

`none` bypasses the outer congestion window and pacing only for QUIC DATAGRAM packets carrying IP traffic. Control streams, the handshake, and reliable capsules retain normal congestion control. Capsule fallback remains available when DATAGRAM is unsupported. Exempt packets retain ACK/loss tracking, path MTU and resource limits, and use Not-ECT.

Before using `none`, ensure tunneled traffic has appropriate congestion control or that the deployment provides suitable traffic management. UDP or KCP alone does not establish this. Lower latency is not guaranteed. Configure both peers to exempt both sending directions.

### tls

TLS configuration, see [TLS](/configuration/shared/tls/#inbound).

IP proxying must be operated over TLS or QUIC. Leave it disabled only when the server is placed behind an HTTP intermediary that terminates TLS.

### path

URI template path of the IP proxying resource, may contain the `target` and `ipproto` variables.

`/.well-known/masque/ip/{target}/{ipproto}/` is used by default.

### address

==Required==

List of IP prefixes of the tunnel network, at most one for each IP version.

The address of the prefix is used by the server itself, other addresses in the prefix are assigned to clients.

### advertise_routes

List of IP prefixes to advertise to clients, in addition to the tunnel network.

Traffic from clients to other destinations is rejected.

All addresses are advertised by default.

### tcp_congestion_control

Selects the congestion controller for the local sender in this endpoint's internal Go TCP stack.

Available values: `reno`, `cubic`, `bbr`. Omitting the field preserves the default, CUBIC. Empty values and `none` are not supported.

Only affects TCP connections terminated or initiated by this endpoint's internal Go TCP stack. It does not affect kernel TCP, TCP forwarded at L3, UDP, or inner QUIC. Peers may select different algorithms; for example, configure this field on the server to control TCP download data sent by its internal stack to the client.

Allowed with either `system: false` or `system: true`, but only applies to connections handled by the internal Go TCP stack. Enabling the system interface does not make this setting affect kernel TCP.

Applies to HTTP/1, HTTP/2, and HTTP/3, including after version fallback. Does not require a build with QUIC support. This field is independent of `h3_congestion_control`, which controls outer HTTP/3 congestion, and can be combined with its `none` value.

Changing algorithms does not guarantee higher throughput; test on the actual network path.

### system

Use system interface.

Requires privilege and cannot conflict with existing system interfaces.

If disabled, sing-box uses the internal network stack.

### gso

!!! quote ""

    Only supported on Linux.

Attempt to enable generic segmentation offload for the system interface.

Enabled by default when `system` is `true`. Set to `false` to disable.

This option has no effect when `system` is `false`.

### inner_domain_resolver

Set the DNS resolver used for destination domain names when this endpoint is selected as an outbound. Applies to TCP and UDP.

It is also used to resolve unresolved domain destinations when this endpoint is selected for L3 forwarding.

This option uses the same format as [domain_resolver](/configuration/shared/dial/#domain_resolver).

When unset, existing DNS routing rules and the default DNS apply. IP destinations do not require domain resolution.

This resolver also resolves domain names in the CONNECT-IP request path's `target`. The resolved addresses remain subject to `advertise_routes`.

### name

Custom interface name for system interface.

An automatically generated `masque` interface name is used by default.

### mtu

Tunnel MTU.

`1280` will be used by default.

## HTTP2 Fields

When `version` contains `2`.

See [HTTP2 Fields](/configuration/shared/http2/) for details.

## QUIC Fields

When `version` contains `3` (default), [HTTP2 Fields](#http2-fields) are replaced by QUIC Fields.

See [QUIC Fields](/configuration/shared/quic/) for details.

## UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.
