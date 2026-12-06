# MASQUE 客户端

!!! question "自 sing-box 1.15.0 起"

`masque-client` endpoint 是一个基于 HTTP 的 IP 代理（[RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)，CONNECT-IP）客户端。

## 结构

```json
{
  "type": "masque-client",
  "tag": "masque-client",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "",
  "password": "",
  "protocol": "connect-ip",
  "path": "",
  "headers": {},
  "version": 0,
  // "h3_congestion_control": "bbr",
  "disable_version_fallback": false,
  "http2_connect_mode": "extended",
  "capsule_include_context_id": true,
  "tls": {},
  "address": [],
  // "address_mode": "static",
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

  ... // HTTP2 字段 / QUIC 字段
  ... // UDP NAT 字段
  ... // 拨号字段
}
```

!!! note ""

    当内容只有一项时，可以忽略 JSON 数组 [] 标签

## 字段

### server

==必填==

服务器地址。

### server_port

==必填==

服务器端口。

### username

Basic 认证用户名。

### password

Basic 认证密码。

### protocol

HTTP/1.1 的 `Upgrade` 标头或 HTTP/2、HTTP/3 扩展 CONNECT 请求的 `:protocol` 伪标头中使用的协议标识。

默认使用 `connect-ip`。

### path

IP 代理资源的 URI 模板路径，可以包含 `target` 和 `ipproto` 变量。

默认使用 `/.well-known/masque/ip/{target}/{ipproto}/`。

### headers

HTTP 请求的额外标头。

### version

HTTP 版本。

可用值：`1`、`2`、`3`。

默认使用 `3`。

当为 `2` 时，[QUIC 字段](#quic-字段) 替换为 [HTTP2 字段](#http2-字段)。

### disable_version_fallback

禁用自动回退到更低的 HTTP 版本。

### h3_congestion_control

HTTP/3 连接的本端发送拥塞控制算法。仅在 HTTP/3 生效。

支持 `new_reno`、`cubic`、`bbr`、`none`。

省略时保留现有行为：客户端使用 NewReno，服务端使用 BBR。BBR 使用 Standard profile，不提供 profile 或带宽参数。配置仅影响本端发送，两端可以使用不同算法。

配置本字段时，`version` 必须为 `3` 或省略；`0` 按默认版本 `3` 处理。不包含 QUIC 支持的构建拒绝此配置。

本字段不改变版本回退策略。客户端是否允许回退仍由 `disable_version_fallback` 控制；回退到 HTTP/1 或 HTTP/2 后，本字段不生效。

`none` 仅免除承载 IP 的 QUIC DATAGRAM 包的外层拥塞窗口和 pacing。控制流、握手和可靠 Capsule 仍受正常拥塞控制；DATAGRAM 不可用时仍允许 Capsule 回退。豁免包保留 ACK、丢包追踪、路径 MTU 和资源限制，并使用 Not-ECT。

使用 `none` 前应确认被代理流量具有适当的拥塞控制或部署环境具备相应的流量管理；仅知道内层是 UDP 或 KCP 并不足以判断。此选项不保证更低延迟。双向豁免需要两端分别配置。

### http2_connect_mode

选择 HTTP/2 的 CONNECT 请求格式，从 HTTP/3 回退到 HTTP/2 时也生效。

- `extended`（默认）使用扩展 CONNECT，包含 [protocol](#protocol) 和 [path](#path)。
- `plain` 向指定主机和端口发送普通 CONNECT 请求，省略 `:protocol`、`:scheme` 和 `:path`，也不会自动添加 `Capsule-Protocol` 标头。
  可通过 [headers](#headers) 设置服务器要求的额外标头。

### capsule_include_context_id

在 DATAGRAM 胶囊内的 IP 包前包含值为 0 的上下文 ID。默认启用。

如果服务器在 DATAGRAM 胶囊内直接收发原始 IP 包，请禁用此选项。
HTTP/3 原生数据报始终包含上下文 ID。

### tls

TLS 配置，参阅 [TLS](/zh/configuration/shared/tls/#出站)。

HTTP/3 需要 TLS。

### address

以 CIDR 格式指定的本地静态隧道地址，例如 `192.0.2.2/32` 和 `2001:db8::2/128`。

留空或设为 `[]` 时，客户端发送标准通配 `ADDRESS_REQUEST` 协商，自动接收动态或服务端通过 `users[].address` 保留的主机地址（`/32` 或 `/128`），并在获得有效地址后启动本地隧道设备。
在 `static` 模式（省略 `address_mode` 时的默认模式）或 Cloudflare WARP 模式（`warp.enabled` 为 `true`）下，本地隧道设备会在 endpoint 启动阶段即使用这些地址创建并启动（`system` 为 `true` 时允许本机入站在隧道建连前直接监听该地址）。
在 `address_mode` 为 `request` 时，本地隧道设备延后至初始地址协商确定最终地址后再启动。

普通连接下配置地址的协商方式由 [address_mode](#address_mode) 控制（省略时默认为 `static`，与官方 sing-box 行为一致）。
在 Cloudflare WARP 模式（`warp.enabled` 为 `true`）下，`address` 始终保持纯静态行为：WARP 隧道建立后直接使用这些地址转发流量、跳过 `ADDRESS_REQUEST` 并忽略服务端地址 capsule。

### address_mode

选择普通（非 WARP）连接下 [address](#address) 的处理模式。要求 `address` 非空，且在 `warp.enabled` 为 `true` 时不可设置。

可用值：

- `static`（省略时的默认值）：不退让的纯静态模式，行为与官方 sing-box 一致。每次连接直接使用配置的前缀，跳过 `ADDRESS_REQUEST`，忽略服务端下发的 `ADDRESS_ASSIGN`，接收目标地址属于这些前缀或 [advertise_routes](#advertise_routes) 的数据包，允许同一地址族配置多个前缀，并在 endpoint 启动阶段提前启动本地隧道设备（使本机入站在隧道建连前即可监听这些地址）。需要固定地址且绝不接受其他 IP 时请使用 `static`（并确保服务端已预留或配置对应地址）。
- `request`：RFC 9484 优先地址协商与回退模式（每个地址族最多一个前缀，不支持 IPv4 映射的 IPv6）。仅请求并启用配置中出现的地址族（未配置族的服务端地址、路由与数据包会被过滤）；本地设备延后至初始地址协商收口后再启动。若服务端确认了请求的主机 IP，保留客户端配置的前缀长度（例如 `10.80.1.8/24`）；若服务端回退分配了其他 IP 或网段（例如请求的 IP 已被占用、该账号服务端另有预留，或连接不接受显式请求的官方服务端），客户端会输出警告日志并严格按服务端返回的地址与网段配置本地设备。若某请求族被显式拒绝且当前无该族可用分配，客户端会自动为该族补发一次通配 `ADDRESS_REQUEST`（`0.0.0.0/32` 或 `::/128`）。双栈配置只要至少有一个允许族拿到有效地址即可打警告并就绪；协商超时时优先回退采用已收到的有效分配，完全无有效地址时才断开重连。会话就绪后继续动态接受服务端的地址改派与撤回（全撤回时暂停就绪等待新分配，不主动断开会话）。

示例：

```json
{
  "address": ["10.80.1.8/24"],
  "address_mode": "static"
}
```

```json
{
  "address": ["10.80.1.8/24", "fd80::8/64"],
  "address_mode": "request"
}
```

### advertise_routes

向服务器声明的 IP 前缀列表。

服务器会把发往这些前缀的流量路由到此 endpoint，并在此作为入站流量处理。

在 `address_mode: "request"` 下，路由会在初始地址协商成功后按当前生效的地址族过滤发送，并在生效地址族变化或地址全撤回时自动更新或撤销。
在 Cloudflare WARP 模式下，显式配置 `version: 2` 时不允许设置 `advertise_routes`；省略 `version`（或 `0`）或设为 `3` 时允许配置，HTTP/3 会话正常发送，降级到（或在无 QUIC 构建下启动于）WARP HTTP/2 时跳过发送并输出警告日志。

### warp

Cloudflare WARP MASQUE 兼容模式（基于 HTTP/3 或 HTTP/2 的 `cf-connect-ip`）。

当 `warp.enabled` 为 `true` 时：

- 必须配置 `address` 和 `warp.private_key`；除非设置了 `tls.insecure: true` 或配置了 `tls.certificate_public_key_sha256` / `tls.certificate_sha256`，否则也必须配置 `warp.peer_public_key`。
- 仅支持 `version` 为 `0`（省略，默认按 `3` 解析）、`3` 或 `2`；WARP 绝不会回退到 HTTP/1 或标准 RFC 9484 HTTP/2。
- 当 `version` 省略/`0` 或设为 `3` 且 `disable_version_fallback` 为 `false`（默认）时，HTTP/3 不可用会自动回退到**同端点**的 WARP HTTP/2（要求 `server`/`server_port` 同时支持 QUIC/UDP 与 WARP HTTP/2/TCP，例如 Cloudflare 的 `.2:443` 双协议端点）。已建连的 HTTP/2 会话保持稳定，待下次重连且退避到期或网络切换后重新探测 HTTP/3。设为 `disable_version_fallback: true` 可锁定纯 HTTP/3；显式 `version: 2` 始终锁定纯 WARP HTTP/2。
- 在不包含 QUIC 的构建（`!with_quic`）中，省略 `version`（或设为 `0`）会无视 `disable_version_fallback` 自动落到 WARP HTTP/2；显式 `version: 3` 仍会报不支持 QUIC 错误。
- 自动启用 TLS，默认 SNI 为 `consumer-masque.cloudflareclient.com`（Zero Trust 可通过 `tls.server_name` 覆写为 `zt-masque.cloudflareclient.com`）；默认 HTTP authority 为 `cloudflareaccess.com`（HTTP/2 为 `cloudflareaccess.com:443`），HTTP/3 默认路径为 `/`。
- 不支持 `username`、`password`、`protocol`、`http2_connect_mode`、`capsule_include_context_id`、`address_mode`、系统 TLS 引擎（`apple` / `windows`）、`tls.reality`、`version` 省略/`0`/`3` 下的 `tls.utls` 以及显式 `version: 2` 下的 `advertise_routes`。

#### warp.enabled

启用 Cloudflare WARP MASQUE 兼容模式。

#### warp.private_key

已在 Cloudflare 注册 enroll 的 ECDSA P-256 客户端私钥（兼容裸 base64 SEC1/PKCS#8 DER 与 PEM）。

客户端会按需生成自签名 mTLS 证书并在临期前自动轮换。与静态 `tls.client_certificate` / `tls.client_key` 互斥。

#### warp.peer_public_key

用于固定校验 Cloudflare WARP 边缘证书的服务端公钥（兼容 PEM `PUBLIC KEY` 与裸 base64 PKIX SPKI DER）。与自定义 `tls.certificate` 或其他证书固定选项互斥。

#### 生成 WARP MASQUE 配置

可通过 CLI 注册设备并直接输出可粘贴进 `endpoints` 的 `masque-client` JSON 片段：

```bash
sing-box generate warp-masque --accept-tos
```

支持切换 HTTP/2（`--version 2`）、IPv6 外层端点（`--ipv6`）、绑定 WARP+ 许可证（`--license <key>`）或 Cloudflare Zero Trust（`--jwt <token>`，与 `--license` 互斥）：

```bash
sing-box generate warp-masque --version 2 --accept-tos
sing-box generate warp-masque --license <warp-plus-license> --accept-tos
sing-box generate warp-masque --jwt <team-jwt> --name MyDevice --accept-tos
```

默认完全无状态、不落盘凭据。传入 `--account-file <path>`（Unix 上自动以 `0600` 权限保存，Windows 上使用仅限当前用户的受保护 DACL）可保存 `device_id`、管理 `token` 与客户端私钥，便于后续复用同一设备而不消耗新设备配额：

```bash
# 首次注册并保存凭据
sing-box generate warp-masque --account-file warp.json --accept-tos

# 复用已有设备切换 HTTP/2、IPv6、绑定/更换 WARP+ 许可证或修改设备名
sing-box generate warp-masque --account-file warp.json --version 2
sing-box generate warp-masque --account-file warp.json --ipv6
sing-box generate warp-masque --account-file warp.json --license <warp-plus-license> --name MyDevice

# 轮换设备密钥（或将已有 WireGuard 账号文件显式切换为 MASQUE）
sing-box generate warp-masque --account-file warp.json --re-enroll

# 从 Cloudflare 注销该设备并删除本地账号文件
sing-box generate warp-masque --account-file warp.json --delete
```

`stdout` 输出的端点配置包含客户端私钥，`--account-file` 额外保存了 Cloudflare 管理 `token`，均须妥善保管。若首次注册在创建设备后、MASQUE enroll 阶段失败，账号文件会保留已注册的初始 WireGuard 检查点，可直接运行 `sing-box generate warp-masque --account-file <path> --re-enroll` 完成切换。

默认 `--version 3` 生成的 JSON 会显式写入 `"version": 3` 及注册 API 返回的 HTTP/3 端点（通常为 `.1`）。如需启用同端点 HTTP/3 → HTTP/2 自动回退，请将 `server` 和 `server_port` 改为同时支持 QUIC/UDP 与 WARP HTTP/2/TCP 的端点（例如 Consumer 的 `162.159.198.2` / `443` 或 Zero Trust 的 `162.159.197.2` / `443`，具体地址见 `stderr` 提示）；若还希望在无 QUIC 构建下自动降级到 WARP HTTP/2，可省略 `version` 或设为 `0`。

### tcp_congestion_control

选择此端点内部 Go TCP 栈发送方向的拥塞控制算法。

可选值：`reno`、`cubic`、`bbr`。省略时保留默认值 CUBIC；不支持空值或 `none`。

仅影响由此端点内部 Go TCP 栈终结或发起的 TCP 连接，不影响系统内核 TCP、纯 L3 转发的 TCP、UDP 或内层 QUIC。两端可以选择不同的算法；例如，服务端向客户端发送 TCP 下载数据时，需要配置服务端的此字段。

`system` 为 `false` 或 `true` 时均可配置，但只对经过内部 Go TCP 栈的连接生效。启用系统接口不会使此设置影响内核 TCP。

适用于 HTTP/1、HTTP/2 和 HTTP/3，版本回退后仍然有效；不要求构建包含 QUIC 支持。此字段独立于控制外层 HTTP/3 拥塞控制的 `h3_congestion_control`，可与其 `none` 值组合使用。

切换算法不保证提高吞吐量，应结合实际链路测试。

### system

使用系统接口。

需要特权且不能与已有系统接口冲突。

如果禁用，sing-box 将使用内部网络栈。

### gso

!!! quote ""

    仅支持 Linux。

尝试为系统接口启用通用分段卸载。

当 `system` 为 `true` 时，默认启用。设为 `false` 可禁用。

当 `system` 为 `false` 时，此选项不生效。

### inner_domain_resolver

指定将此 endpoint 用作出站时，解析目标域名所使用的 DNS 解析器。适用于 TCP 和 UDP。

当此端点被选中用于 L3 转发时，也使用此解析器解析尚未解析的目标域名。

此选项使用与 [domain_resolver](/zh/configuration/shared/dial/#domain_resolver) 相同的格式。

未设置时，使用现有 DNS 路由规则及默认 DNS。目标为 IP 地址时不进行域名解析。

此选项不影响 MASQUE 服务器地址的解析，后者仍使用拨号字段中的 `domain_resolver`。

### name

系统接口的自定义接口名称。

默认使用自动生成的 `masque` 接口名称。

### mtu

隧道 MTU。

默认使用 `1280`。

### on_demand

允许该 endpoint 在需要时断开连接。

## HTTP2 字段

当 `version` 为 `2` 时。

参阅 [HTTP2 字段](/zh/configuration/shared/http2/)。

## QUIC 字段

当 `version` 为 `3`（默认）时。

参阅 [QUIC 字段](/zh/configuration/shared/quic/)。

## UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。

## 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
