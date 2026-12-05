!!! quote "sing-box 1.14.0 中的更改"

    :material-plus: [udp_mapping](/zh/configuration/shared/udp-nat/#udp_mapping)  
    :material-plus: [udp_filtering](/zh/configuration/shared/udp-nat/#udp_filtering)  
    :material-plus: [udp_nat_max](/zh/configuration/shared/udp-nat/#udp_nat_max)

!!! question "自 sing-box 1.11.0 起"

### 结构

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

  ... // UDP NAT 字段

  "workers": 0,
  "inner_domain_resolver": "", // 或 {}

  ... // 拨号字段
}
```

!!! note ""

    当内容只有一项时，可以忽略 JSON 数组 [] 标签

### 字段

#### system

使用系统设备。

需要特权且不能与已有系统接口冲突。

#### name

为系统接口自定义设备名称。

#### gso

!!! quote ""

    仅支持 Linux。

尝试启用通用分段卸载。

当 `system` 为 true 时，默认启用。

#### mtu

WireGuard MTU。

默认使用 1408。

#### address

==必填==

接口的 IPv4/IPv6 地址或地址段的列表。

要分配给接口的 IP（v4 或 v6）地址段列表。

#### private_key

==必填==

WireGuard 需要 base64 编码的公钥和私钥。 这些可以使用 wg(8) 实用程序生成：

```shell
wg genkey
echo "private key" || wg pubkey
```

或 `sing-box generate wg-keypair`.

#### peers

==必填==

WireGuard 对等方的列表。

#### peers.address

对等方的 IP 地址。

#### peers.port

对等方的 WireGuard 端口。

#### peers.public_key

==必填==

对等方的 WireGuard 公钥。

#### peers.pre_shared_key

对等方的预共享密钥。

#### peers.allowed_ips

==必填==

对等方的允许 IP 地址。

#### peers.persistent_keepalive_interval

对等方的持久性保持活动间隔，以秒为单位。

默认禁用。

#### peers.reserved

对等方的保留字段字节。

#### workers

WireGuard worker 数量。

默认使用 CPU 数量。

### UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。

#### inner_domain_resolver

设置用于解析通过 WireGuard 隧道的连接的域名解析器。

当此端点被选中用于 L3 转发时，它也用于解析尚未解析的域名目标。

此选项与 [domain_resolver](/zh/configuration/shared/dial/#domain_resolver) 格式相同。

未设置时使用默认 DNS。

### 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。

### 生成 Cloudflare WARP WireGuard 配置

可通过 CLI 注册 Cloudflare WARP 设备并直接输出可粘贴进 `endpoints` 的 `wireguard` JSON 片段（显式设置 `mtu: 1280`、默认对端端口 `2408`、`allowed_ips: ["0.0.0.0/0", "::/0"]`，并在接口返回 `client_id` 时解码写入 `reserved`）：

```bash
sing-box generate warp-wireguard --accept-tos
```

支持 IPv6 外层端点（`-6`/`--ipv6`）、绑定 WARP+ 许可证（`--license <key>`）或 Cloudflare Zero Trust（`--jwt <token>`，与 `--license` 互斥）：

```bash
sing-box generate warp-wireguard -6 --accept-tos
sing-box generate warp-wireguard --license <warp-plus-license> --accept-tos
sing-box generate warp-wireguard --jwt <team-jwt> --name MyDevice --accept-tos
```

默认完全无状态、不落盘凭据。传入 `--account-file <path>`（Unix 上自动以 `0600` 权限保存，Windows 上使用仅限当前用户的受保护 DACL）可复用已有设备刷新配置、换绑 WARP+、轮换密钥（`--re-enroll`）或注销云端设备（`--delete`）：

```bash
# 首次注册并保存凭据
sing-box generate warp-wireguard --account-file warp.json --accept-tos

# 复用已有设备切换外层地址族、绑定 WARP+ 许可证或修改设备名
sing-box generate warp-wireguard --account-file warp.json -6
sing-box generate warp-wireguard --account-file warp.json --license <warp-plus-license> --name MyDevice

# 轮换 WireGuard 设备密钥
sing-box generate warp-wireguard --account-file warp.json --re-enroll

# 从 Cloudflare 注销该设备并删除本地账号文件
sing-box generate warp-wireguard --account-file warp.json --delete
```

`stdout` 包含端点私钥，`--account-file` 额外保存了 Cloudflare 管理 `token`，均须妥善保管。当接口仅分配单栈内网地址时，`allowed_ips` 仍固定包含 `0.0.0.0/0` 与 `::/0`，用户态网络栈拨号未分配地址族时会返回缺少本地地址错误。
