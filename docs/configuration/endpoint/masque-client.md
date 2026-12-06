# MASQUE Client

!!! question "Since sing-box 1.15.0"

`masque-client` endpoint is an IP proxying over HTTP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484), CONNECT-IP) client.

## Structure

```json
{
  "type": "masque-client",
  "tag": "masque-client",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "",
  "password": "",
  "path": "",
  "headers": {},
  "version": 0,
  // "h3_congestion_control": "bbr",
  "disable_version_fallback": false,
  "tls": {},
  "address": [],
  "advertise_routes": [],
  "warp": {
    "enabled": false,
    "private_key": "",
    "peer_public_key": ""
  },
  // "tcp_congestion_control": "bbr",
  "system": false,
  "gso": false,
  "inner_domain_resolver": "", // or {}
  "name": "",
  "mtu": 1280,
  "on_demand": false,

  ... // HTTP2 Fields / QUIC Fields
  ... // UDP NAT Fields
  ... // Dial Fields
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

## Fields

### server

==Required==

The server address.

### server_port

==Required==

The server port.

### username

Basic authorization username.

### password

Basic authorization password.

### path

URI template path of the IP proxying resource, may contain the `target` and `ipproto` variables.

`/.well-known/masque/ip/{target}/{ipproto}/` is used by default.

### headers

Extra headers of HTTP request.

### version

HTTP version.

Available values: `1`, `2`, `3`.

`3` is used by default.

When `2`, [QUIC Fields](#quic-fields) are replaced by [HTTP2 Fields](#http2-fields).

### disable_version_fallback

Disable automatic fallback to lower HTTP version.

### h3_congestion_control

Selects the local sender congestion controller for HTTP/3 connections. Applies only to HTTP/3.

Available values: `new_reno`, `cubic`, `bbr`, `none`.

Omitting the field preserves the existing defaults: NewReno on the client and BBR on the server. BBR uses the Standard profile; profile and bandwidth parameters are not exposed. The setting affects only local sending, so the two peers may select different algorithms.

When configured, `version` must be `3` or omitted; `0` resolves to the default version `3`. Builds without QUIC support reject this setting.

This field does not change version fallback. Client fallback remains controlled by `disable_version_fallback`; the setting has no effect after fallback to HTTP/1 or HTTP/2.

`none` bypasses the outer congestion window and pacing only for QUIC DATAGRAM packets carrying IP traffic. Control streams, the handshake, and reliable capsules retain normal congestion control. Capsule fallback remains available when DATAGRAM is unsupported. Exempt packets retain ACK/loss tracking, path MTU and resource limits, and use Not-ECT.

Before using `none`, ensure tunneled traffic has appropriate congestion control or that the deployment provides suitable traffic management. UDP or KCP alone does not establish this. Lower latency is not guaranteed. Configure both peers to exempt both sending directions.

### tls

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

Required for HTTP/3.

### address

Optional list of static tunnel IP prefixes (for example `10.0.0.2/24` or `172.16.0.2/32`).

When configured, the local tunnel device is initialized and started with these addresses during endpoint startup (allowing local inbounds to bind the address when `system` is `true` before the tunnel connects).

In standard CONNECT-IP mode (`warp.enabled` is `false`, at most one IPv4 and one IPv6 prefix):

- When omitted or empty, the client performs standard wildcard `ADDRESS_REQUEST` negotiation and receives dynamic or server-reserved host addresses (`/32` or `/128`).
- When configured, the client sends explicit RFC 9484 `ADDRESS_REQUEST` host entries (for example `10.80.1.8/32` while preserving the local interface prefix `10.80.1.8/24`) and waits for the server to confirm every configured address before marking the session ready, forwarding tunnel traffic, or advertising routes.
- If the server account has a matching `users[].address` reservation, or has no reservation for that family and the requested IP is assignable and currently unoccupied in the server's pool (not reserved for another user), the server adopts the requested IP.
- If any requested address is rejected, occupied, reserved for another user, out of range, or assigned a different IP (such as by an official server that ignores explicit requests), the client fails without falling back to another IP or downgrading HTTP versions, and retries with reconnect backoff.
- Configuring only one IP family enables only that family locally even when the server is dual-stack; configuring both IPv4 and IPv6 requires both families to be confirmed.

In Cloudflare WARP mode (`warp.enabled` is `true`), `address` remains purely static: once the WARP tunnel is established, the client uses these addresses for tunnel traffic, skips `ADDRESS_REQUEST`, and ignores server address capsules.

### advertise_routes

List of IP prefixes to advertise to the server.

The server will route traffic for these prefixes into this endpoint, where it is handled as inbound traffic.

In Cloudflare WARP mode, `advertise_routes` is rejected when `version` is explicitly `2`. When `version` is omitted/`0` or `3`, routes are advertised on HTTP/3 sessions and skipped with a warning if the session falls back to (or starts without QUIC on) WARP HTTP/2.

### warp

Cloudflare WARP MASQUE compatibility mode (`cf-connect-ip` over HTTP/3 or HTTP/2).

When `warp.enabled` is `true`:

- `address` and `warp.private_key` are required. `warp.peer_public_key` is required unless `tls.insecure` is `true` or `tls.certificate_public_key_sha256` / `tls.certificate_sha256` is configured.
- Only `version` `0` (omitted, defaults to `3`), `3`, and `2` are supported; WARP never falls back to HTTP/1 or standard RFC 9484 HTTP/2.
- When `version` is omitted/`0` or `3` and `disable_version_fallback` is `false` (default), HTTP/3 unavailability falls back to same-endpoint WARP HTTP/2 (`server`/`server_port` must accept both QUIC/UDP and WARP HTTP/2/TCP, such as Cloudflare's `.2:443` dual-protocol endpoints). Active HTTP/2 sessions stay established and probe HTTP/3 again on the next reconnect after backoff expires or upon network change. Set `disable_version_fallback` to `true` to lock to HTTP/3 only; explicit `version: 2` is locked to WARP HTTP/2 only.
- In builds without QUIC support (`!with_quic`), omitting `version` (or setting `0`) automatically uses WARP HTTP/2 regardless of `disable_version_fallback`, while explicit `version: 3` fails with QUIC-not-included.
- TLS is enabled automatically with default SNI `consumer-masque.cloudflareclient.com` (override via `tls.server_name`, for example `zt-masque.cloudflareclient.com` for Zero Trust). Default HTTP authority is `cloudflareaccess.com` (`cloudflareaccess.com:443` for HTTP/2) and default HTTP/3 path is `/`.
- `username`, `password`, system TLS engines (`apple` / `windows`), `tls.reality`, `tls.utls` when `version` is omitted/`0` or `3`, and `advertise_routes` with explicit `version: 2` are not supported.

#### warp.enabled

Enable Cloudflare WARP MASQUE compatibility mode.

#### warp.private_key

Enrolled ECDSA P-256 client private key (base64 SEC1/PKCS#8 DER or PEM).

An ephemeral self-signed client certificate is generated on demand and automatically rotated before expiration. Conflicts with static `tls.client_certificate` / `tls.client_key`.

#### warp.peer_public_key

Cloudflare WARP endpoint public key for certificate public-key pinning (PEM `PUBLIC KEY` or base64 PKIX SPKI DER). Conflicts with custom `tls.certificate` or other certificate pin options.

#### Generating a WARP MASQUE configuration

You can register a device and print a ready-to-use `masque-client` endpoint JSON snippet via CLI:

```bash
sing-box generate warp-masque --accept-tos
```

For HTTP/2 (`--version 2`), IPv6 outer endpoint (`--ipv6`), WARP+ license (`--license <key>`), or Cloudflare Zero Trust (`--jwt <token>`, mutually exclusive with `--license`):

```bash
sing-box generate warp-masque --version 2 --accept-tos
sing-box generate warp-masque --license <warp-plus-license> --accept-tos
sing-box generate warp-masque --jwt <team-jwt> --name MyDevice --accept-tos
```

By default registration is stateless. Pass `--account-file <path>` (saved with `0600` permissions on Unix and an owner-only protected DACL on Windows) to persist `device_id`, management `token`, and client private key so you can reuse the device later without creating a new registration:

```bash
# Register and save credentials
sing-box generate warp-masque --account-file warp.json --accept-tos

# Reuse saved account to switch to HTTP/2, IPv6, bind/change WARP+ license, or rename
sing-box generate warp-masque --account-file warp.json --version 2
sing-box generate warp-masque --account-file warp.json --ipv6
sing-box generate warp-masque --account-file warp.json --license <warp-plus-license> --name MyDevice

# Rotate device key (or switch an existing WireGuard account file to MASQUE)
sing-box generate warp-masque --account-file warp.json --re-enroll

# Unregister the device on Cloudflare and delete the local account file
sing-box generate warp-masque --account-file warp.json --delete
```

`stdout` prints the endpoint configuration containing the client private key; the optional `--account-file` additionally stores the Cloudflare management bearer token—keep both confidential. If a fresh registration fails during MASQUE enrollment after the initial device is created, the saved account file retains the valid initial WireGuard checkpoint and can be completed with `sing-box generate warp-masque --account-file <path> --re-enroll`.

Generated `--version 3` configurations explicitly emit `"version": 3` and the registration API's HTTP/3 endpoint (commonly `.1`). To enable same-endpoint HTTP/3 → HTTP/2 fallback, set `server` and `server_port` to an endpoint supporting both QUIC/UDP and WARP HTTP/2/TCP (for example `162.159.198.2` / `443` for Consumer or `162.159.197.2` / `443` for Zero Trust, printed on `stderr`); to also allow builds without QUIC support to run on WARP HTTP/2, omit `version` or set it to `0`.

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

This option does not affect MASQUE server address resolution, which continues to use `domain_resolver` from the dial fields.

### name

Custom interface name for system interface.

An automatically generated `masque` interface name is used by default.

### mtu

Tunnel MTU.

`1280` will be used by default.

### on_demand

Allow the endpoint to be disconnected when necessary.

## HTTP2 Fields

When `version` is `2`.

See [HTTP2 Fields](/configuration/shared/http2/) for details.

## QUIC Fields

When `version` is `3` (default).

See [QUIC Fields](/configuration/shared/quic/) for details.

## UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.

## Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
