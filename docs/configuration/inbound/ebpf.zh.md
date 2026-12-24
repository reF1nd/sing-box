---
icon: material/memory
---

# eBPF

!!! question "自 sing-box 1.15.0 起"

    实验性功能。在带有 `with_ebpf` 编译标签的 Linux 和 Android 构建中可用。

eBPF 入站透明接管选中的本机或下游 TCP/UDP 流量。
不使用[监听字段](/zh/configuration/shared/listen/)。

### 结构

```json
{
  "type": "ebpf",
  "tag": "ebpf-in",
  "network": ["tcp", "udp"],
  "udp_timeout": "5m",
  "udp_fragment": false,
  "tc_priority": 1,
  "fakeip_icmp": "off",
  "local": {
    "enabled": true,
    "data_plane": "cgroup",
    "cgroup_path": "",
    "netns_filter": false,
    "bypass_mark": [],
    "dns_mode": "respect_policy",
    "ipv6": true,
    "bypass_private_address": true,
    "bypass_exclude": [],
    "bypass_rule_set": [],
    "include_uid": [],
    "include_uid_range": [],
    "exclude_uid": [],
    "exclude_uid_range": [],
    "include_android_user": [],
    "include_package": [],
    "exclude_package": [],
    "bypass_port": [],
    "bypass_port_range": []
  },
  "shared": {
    "enabled": true,
    "allow_default_upstream_interface": false,
    "data_plane": "packet_rewrite",
    "dns_mode": "respect_policy",
    "interface": ["br-lan"],
    "ipv6": true,
    "bypass_private_address": true,
    "bypass_exclude": [],
    "bypass_rule_set": [],
    "include_source_cidr": [],
    "exclude_source_cidr": [],
    "include_mac_address": [],
    "exclude_mac_address": [],
    "bypass_port": [],
    "bypass_port_range": []
  }
}
```

以上结构展示两个范围，用面向客户端的接口替换 `br-lan`。
禁用范围时应省略其选项，仅设置 `enabled: false`；为禁用路径设置选项会被拒绝。

### 数据面

| 范围 | 值 | 行为 |
| --- | --- | --- |
| 本机 | `cgroup`（默认） | 在 cgroup v2 子树接管 socket 操作。 |
| 本机 | `socket_assign` | 在当前默认接口接管报文，不改变 IP 地址或端口。 |
| 下游 | `packet_rewrite`（默认） | 在以太网帧下游接口改写客户端报文并恢复回复。 |
| 下游 | `socket_assign` | 接管客户端报文，不改变 IP 地址或端口；也支持部分 raw-IP 和隧道链路。 |

可以仅启用任一范围，也可以任意组合 local/shared 数据面。IPv6 和绕过策略相互独立。
`cgroup` 与 `packet_rewrite` 优先考虑兼容性；`socket_assign` 需要更多内核能力，
仍属实验性路径。缺少必需能力时启动失败，不会静默更换配置的数据面。

部署前参阅[内核要求](/zh/manual/misc/ebpf-kernel-requirements/)。

### 字段

#### network

启用的协议：`tcp`、`udp` 或两者，默认同时启用。

#### udp_timeout

UDP 空闲超时，默认 `5m`。

支持时长字符串和以秒为单位的旧式数字。最小值为 `5s`，内核超时向上取整到整秒。

#### udp_fragment

允许超大 UDP 回包分片，默认禁用。

仅作用于生成的回包，不会启用对 TC hook 上已分片报文的接管。

#### tc_priority

TC 优先级，范围 `1` 至 `65535`，默认 `1`。

任一优先级均优先使用可用的 TCX，否则使用 clsact。仅在需要与其他 TC 程序协调时修改。

#### fakeip_icmp

| 值 | 行为 |
| --- | --- |
| `off` | 不响应 FakeIP ICMP Echo Request。默认值。 |
| `reply` | 在本机响应发往已配置 FakeIP 前缀的安全、未分片 Echo Request。 |

需要配置 FakeIP 范围，并启用 local `socket_assign` 或 shared 路径。
local `cgroup` 无法响应 ICMP；与 shared 组合时仅 shared 路径响应。
回复测量的是本机，而不是映射目标。

#### local

本机接管选项。

#### local.enabled

接管本机产生的流量。

两个范围均未显式指定 `enabled` 时，启用 local、禁用 shared。
一旦任一字段显式指定，仅运行显式启用的范围。至少启用一个范围。

同一 sing-box 实例仅允许一个入站启用 local 接管，其他 eBPF 入站必须仅启用 shared。

#### local.data_plane

`cgroup` 或 `socket_assign`，默认 `cgroup`。

cgroup 路径跟随 cgroup v2 子树，socket assignment 跟随当前默认网络接口。

#### local.cgroup_path

需要接管的绝对 cgroup v2 子树路径，要求 `local.data_plane: cgroup`。

留空时使用可见的 cgroup v2 根层级及其子层级。

#### local.netns_filter

将本机接管限定在与内部 eBPF 监听器相同的网络命名空间内，默认禁用。

适用于容器、软路由等与其他网络命名空间共享同一 cgroup 层级的场景。

#### local.bypass_mark

按报文标记绕过本机接管的匹配规则列表（`{"mark": ..., "mask": ...}`），当
`(sk_mark & mask) == mark` 时绕过。支持十进制整数和十六进制字符串（如 `"0x40000000"`）。

`mask` 必须非零，且 `mark` 不能包含 `mask` 之外的位。

#### local.dns_mode

对目标端口 53 的行为：

| 值 | 行为 |
| --- | --- |
| `hijack` | 在 UID/包名筛选前接管。 |
| `respect_policy` | 应用 UID/包名筛选后接管。默认值。 |
| `off` | 绕过。 |

仅影响已启用的 TCP/UDP 协议，不识别 DoH 或 DoT。
选中的 DNS 优先于目标地址绕过规则；服务与安全绕过、强制接管前缀仍保留各自优先级。

例如，`hijack` 与 `include_package` 组合会接管所有符合条件的端口 53 流量，
包名列表仍用于筛选普通流量。UID 策略匹配 socket 所有者；
委托系统解析器发送的 DNS 可能属于解析器 UID。

#### local.ipv6

接管本机 IPv6 流量，默认启用。

#### local.bypass_private_address

绕过私有和特殊用途目标地址，默认启用。

#### local.bypass_exclude

需要在 UID、端口和目标地址绕过策略前强制接管的目标 CIDR 前缀。
支持多个 IPv4 和 IPv6 前缀。

安全、服务流量和自身绕过检查仍然生效。local/shared 前缀集合相互独立。
例如，`100.64.0.0/10` 可让 tailnet 流量进入路由流程，而非交给操作系统直连。

#### local.bypass_rule_set

目标 IP CIDR 命中这些规则集时绕过本机接管，非 IP 规则会被忽略。
更新仅作用于本机路径，与 shared 策略独立。

#### local.include_uid

需要接管的 UID。配置任一 include UID、范围、Android 用户或包名筛选后，
未匹配的 UID 绕过。

#### local.include_uid_range

需要接管的 UID 范围，格式为包含两端的 `start:end`。

#### local.exclude_uid

需要绕过的 UID，在筛选阶段 exclude 优先于 include。

#### local.exclude_uid_range

需要绕过的 UID 范围，格式为包含两端的 `start:end`。

#### local.include_android_user

需要接管的 Android 用户 ID，仅 Android。

#### local.include_package

UID 需要接管的 Android 包名，仅 Android。

#### local.exclude_package

UID 需要绕过的 Android 包名，仅 Android。

无法区分共用 UID 的包。委托其他 UID 完成的操作按该 UID 匹配。

#### local.bypass_port

需要绕过的目标端口。强制接管前缀和 DNS 接管优先；
与端口 53 的接管冲突时会产生告警。

#### local.bypass_port_range

需要绕过的目标端口范围，格式为包含两端的 `start:end`。

#### shared

下游接管选项。

#### shared.enabled

接管从配置的客户端接口进入的流量。

不会启用操作系统的转发、NAT、DHCP、IPv6 路由器通告或热点服务。

#### shared.allow_default_upstream_interface

允许配置的 shared 接口在同时成为当前默认上游接口时继续接管，默认禁用。

客户端与上游路由器位于同一网络的单接口旁路网关可启用本选项，
客户端将网关和 DNS 指向本机。仍须在 `shared.interface` 中列出接口，
本选项不会自动选择接口。本机流量仍由 `local` 管理。

转发和防火墙规则需单独配置。绕过的 IPv4 流量通常需要 SNAT/masquerade，
以确保回包经过本机。无线接入点必须允许客户端之间通信。

以蜂窝网络为上游的 `wlan0` 热点属于普通下游路径，
独立的 `wlan2`/`wlan3` 热点接口也是如此，无需仅因接口名称而启用本选项。

#### shared.data_plane

`packet_rewrite` 或 `socket_assign`，默认 `packet_rewrite`。

packet rewrite 要求以太网帧。socket assignment 还接受受支持的 raw-IP、
PPP 和隧道链路，且需要命名空间权限。local/shared 可以独立选择数据面。

#### shared.dns_mode

取值与 `local.dns_mode` 相同。
`respect_policy` 先应用来源 CIDR/MAC 筛选，再接管端口 53。

#### shared.interface

==启用 shared 接管时必填==

面向客户端的接口名称，支持多个，不接受 loopback。

暂不存在的接口会重试。接口成为默认上游时暂时排除，
除非启用 `shared.allow_default_upstream_interface`。

#### shared.ipv6

接管下游 IPv6 流量，默认启用。

客户端地址、转发和上游 IPv6 路由需要单独配置。

#### shared.bypass_private_address

绕过私有和特殊用途目标地址，默认启用。

#### shared.bypass_exclude

同 `local.bypass_exclude`，但作用于下游流量，与 local 集合独立。

#### shared.bypass_rule_set

目标 IP CIDR 命中这些规则集时绕过下游接管，非 IP 规则会被忽略。
更新与 local 策略独立。

#### shared.include_source_cidr

需要接管的客户端来源 CIDR。配置 CIDR 或 MAC include 列表时，
命中任一列表即可选中客户端，均未匹配时绕过。

#### shared.exclude_source_cidr

需要绕过的客户端来源 CIDR。筛选阶段命中 CIDR 或 MAC exclude 均优先绕过。

#### shared.include_mac_address

需要接管的 48 位客户端来源 MAC 地址，要求以太网帧。

MAC 与 CIDR include 列表为或关系，无需同时满足。

#### shared.exclude_mac_address

需要绕过的 48 位客户端来源 MAC 地址，要求以太网帧。
筛选阶段 exclude 优先于 include。

#### shared.bypass_port

需要绕过的目标端口。强制接管和 DNS 优先级与本机路径相同。

#### shared.bypass_port_range

需要绕过的目标端口范围，格式为包含两端的 `start:end`。

### 诊断

使用 `sing-box tools ebpf status` 执行不挂载的能力和对象加载检查，
使用 `sing-box api ebpf` 查询运行实例。
后者需要启用 [sing-box API 服务](/zh/configuration/service/api/)。

命令、运行状态和报告采集方式参阅[问题排查](/zh/manual/misc/ebpf-troubleshooting/)。

### 静态路由预匹配与动态策略更新

eBPF 入站会将路由表中有序前缀内可静态表达的规则（未指定出站与目标覆写的
`bypass` 规则，以及 TC 路径下基于目标端口且 `method: "drop"` 的 `reject`
规则）编译下发至内核报文策略，并在遇到首条需要用户态判定的规则时停止编译。
当路由规则被临时启停或所引用的规则集在运行时更新时，本分支通过
`reF1nd/sing-ebpf` 提供的动态策略更新接口（`UpdatePolicy`）在原位增量重编译并下发，
失败时按逆序回滚（若回滚无法恢复原状态则标记需重建）。
