!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [udp_mapping](/configuration/shared/udp-nat/#udp_mapping)  
    :material-plus: [udp_filtering](/configuration/shared/udp-nat/#udp_filtering)  
    :material-plus: [udp_nat_max](/configuration/shared/udp-nat/#udp_nat_max)

!!! question "Since sing-box 1.11.0"

### Structure

```json
{
  "type": "wireguard",
  "tag": "wg-ep",
  
  "system": false,
  "name": "",
  "gso": false,
  "mtu": 1408,
  "address": [],
  "private_key": "",
  "listen_port": 10000,
  "peers": [
    {
      "address": "127.0.0.1",
      "port": 10001,
      "public_key": "",
      "pre_shared_key": "",
      "allowed_ips": [],
      "persistent_keepalive_interval": 0,
      "reserved": [0, 0, 0]
    }
  ],

  ... // UDP NAT Fields

  "workers": 0,
  "inner_domain_resolver": "", // or {}
 
  ... // Dial Fields
}
```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

### Fields

#### system

Use system interface.

Requires privilege and cannot conflict with exists system interfaces.

#### name

Custom interface name for system interface.

#### gso

!!! quote ""

    Only supported on Linux.

Try to enable generic segmentation offload.

Enabled by default when `system` is true.

#### mtu

WireGuard MTU.

`1408` will be used by default.

#### address

==Required==

List of IP (v4 or v6) address prefixes to be assigned to the interface.

#### private_key

==Required==

WireGuard requires base64-encoded public and private keys. These can be generated using the wg(8) utility:

```shell
wg genkey
echo "private key" || wg pubkey
```

or `sing-box generate wg-keypair`.

#### peers

==Required==

List of WireGuard peers.

#### peers.address

WireGuard peer address.

#### peers.port

WireGuard peer port.

#### peers.public_key

==Required==

WireGuard peer public key.

#### peers.pre_shared_key

WireGuard peer pre-shared key.

#### peers.allowed_ips

==Required==

WireGuard allowed IPs.

#### peers.persistent_keepalive_interval

WireGuard persistent keepalive interval, in seconds.

Disabled by default.

#### peers.reserved

WireGuard reserved field bytes.

#### workers

WireGuard worker count.

CPU count is used by default.

### UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.

#### inner_domain_resolver

Set domain resolver for resolving domain names of connections passing through the WireGuard tunnel.

It is also used to resolve unresolved domain destinations when this endpoint is selected for L3 forwarding.

This option uses the same format as [domain_resolver](/configuration/shared/dial/#domain_resolver).

When not set, the default DNS is used.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.

### Generating a Cloudflare WARP WireGuard configuration

You can register a Cloudflare WARP device and print a ready-to-use `wireguard` endpoint JSON snippet via CLI (explicitly setting `mtu: 1280`, default peer port `2408`, `allowed_ips: ["0.0.0.0/0", "::/0"]`, and decoding `reserved` bytes from `client_id` when provided):

```bash
sing-box generate warp-wireguard --accept-tos
```

For IPv6 outer endpoint (`-6`/`--ipv6`), WARP+ license (`--license <key>`), or Cloudflare Zero Trust (`--jwt <token>`, mutually exclusive with `--license`):

```bash
sing-box generate warp-wireguard -6 --accept-tos
sing-box generate warp-wireguard --license <warp-plus-license> --accept-tos
sing-box generate warp-wireguard --jwt <team-jwt> --name MyDevice --accept-tos
```

By default, the command is completely stateless and writes no credential files to disk. Pass `--account-file <path>` (saved with `0600` permissions on Unix and an owner-only protected DACL on Windows) to reuse an existing device for config refresh, WARP+ license binding, key rotation (`--re-enroll`), or device deletion (`--delete`):

```bash
# Initial registration with persisted account credentials
sing-box generate warp-wireguard --account-file warp.json --accept-tos

# Reuse the saved device to switch outer endpoint family, bind WARP+, or rename
sing-box generate warp-wireguard --account-file warp.json -6
sing-box generate warp-wireguard --account-file warp.json --license <warp-plus-license> --name MyDevice

# Rotate the WireGuard device key
sing-box generate warp-wireguard --account-file warp.json --re-enroll

# Delete the device from Cloudflare and remove the local account file
sing-box generate warp-wireguard --account-file warp.json --delete
```

`stdout` contains the endpoint private key and `--account-file` additionally contains the Cloudflare management bearer token—keep both confidential. When Cloudflare assigns only IPv4 or only IPv6 local addresses, `allowed_ips` still includes both `0.0.0.0/0` and `::/0`; dialing the unassigned address family on the userspace stack will report a missing local address.
