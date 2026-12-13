---
icon: material/chip
---

# eBPF 内核要求

[eBPF 入站](/zh/configuration/inbound/ebpf/) 要求 Linux 或 root Android，
以及带 `with_ebpf` 的构建。内核版本本身不能保证兼容；
厂商回移、内核配置、权限和安全策略均会影响支持情况。

## 数据面

| 要求 | 本机 `cgroup` | 下游 `packet_rewrite` | 任一范围的 `socket_assign` |
| --- | --- | --- | --- |
| BPF syscall 与所需程序/map | 必需 | 必需 | 必需 |
| cgroup v2 与 `CONFIG_CGROUP_BPF` | 必需 | 不需要 | 可选自绕过/进程跟踪 |
| TC classifier 与挂载能力 | 不需要 | 必需 | 必需 |
| 外部链路 | 不挂载接口 | 以太网 | 以太网或受支持的 raw-IP、PPP、隧道 |
| `CONFIG_NET_NS` 与命名空间权限 | 不需要 | 不需要 | 必需 |
| netkit 或 veth 交付链路 | 不需要 | 不需要 | 必需 |
| socket assignment helper | 不需要 | 不需要 | 必需 |

local/shared 可以独立选择。来源 MAC 匹配始终要求以太网帧，
TC 输入不支持 loopback 或无法识别的封装。

cgroup UDP recvmsg hook 在主线 Linux 5.2 引入，测试使用的 4.19.325 稳定内核包含回移。
socket assignment 需要主线 5.7 引入的 `bpf_sk_assign`。
这些是上游能力边界，不是统一的最低版本承诺。

netkit 为可选能力，主线 6.7 起可通过 `CONFIG_NETKIT` 提供，配置被拒绝时回退 veth。
TCX 在任一 TC 优先级下均为可选，不可用时回退 clsact。
二者不会提高兼容回退路径的要求，选中 netkit 本身也不能证明性能提升。

## 标准 Linux 与 OpenWrt

建议以 root 运行。仅授予 capability 时，必须允许 BPF 创建、网络管理和所选挂载操作。
命名空间创建与切换即使在新内核也需要 `CAP_SYS_ADMIN`；
启动程序检查、TCX 排序也可能需要它。旧内核还可能需要提高 memlock 上限的权限。
LSM 或 lockdown 策略仍可能拒绝操作。

启用 `CONFIG_BPF`、`CONFIG_BPF_SYSCALL` 和所选路径的能力。
TC 应保留 `CONFIG_NET_CLS_BPF`、`CONFIG_NET_SCH_INGRESS`、
`CONFIG_NET_CLS_ACT`，以支持 clsact 回退。
socket assignment 还需要 `CONFIG_NET_NS`，以及可用的 `CONFIG_NETKIT` 或
`CONFIG_VETH` 链路。接管 IPv6 时需要 IPv6 能力，强烈建议启用 `CONFIG_BPF_JIT`。

本机 cgroup 接管需要挂载 cgroup2。仅基于 pin 的集成需要 bpffs，并非所有部署都需要。
相关路由和接口 sysctl 必须允许修改。

OpenWrt 模块必须与正在运行的目标内核和架构一致。
常见包名包括 `kmod-bpf`、`kmod-sched-core`、`kmod-veth`，
但名称和提供的 classifier 随版本变化。应核实实际内核能力，
而不是安装不匹配的宿主发行版软件包。

普通构建和运行不需要 Android NDK、clang、cgo、libbpf、
`bpftool`、`tc` 或 `ip`。排障指南中的系统检查命令只是可选诊断工具。

## Root Android

应在服务实际使用的 root 环境和 SELinux domain 下测试。
交互 shell 的 root 不代表受管服务能够加载 BPF、挂载 hook 或修改网络。

本机 cgroup 需要访问选中的 cgroup v2 子树。
厂商 netd 可能占用 hook；运行时保留计费和策略程序，并拒绝不安全的替换。
可选 release/进程 hook 被拒绝时可以使用回退，不直接说明主数据面不可用。

socket assignment 还需要创建/切换命名空间、netkit 或 veth、
TC、透明 socket、路由和 sysctl 权限。TCP/UDP 均使用命名空间，
失败不会静默退回宿主监听。本机 cgroup 单独运行不需要 TC 或该交付命名空间。

应记录设备型号、build fingerprint、完整内核版本、SELinux 拒绝日志和实际运行路径。
Wi-Fi、移动数据、热点切换与厂商 raw-IP 链路需要真机测试。

## LPM trie 安全

Linux 6.6.0 至 6.6.46 存在 LPM trie key 布局缺陷，
更新时可能在受影响的 UBSAN/fortify 内核中触发故障。
6.6.47 已包含修复，厂商也可能回移。

对该版本范围写入策略前，sing-ebpf 要求在 BTF 中确认修复后的
`bpf_lpm_trie_key_u8` 布局。无法确认时，在不安全的写入发生前拒绝启动或策略更新，
不提供强制跳过选项。

需要 LPM 写入的策略会触发检查，包括 UID/来源筛选、私网/目标前缀策略、
强制前缀，或配置了后续可发布 CIDR 的 eBPF 绕过规则集。
仅创建空 map 不需要写入。FakeIP 范围冗余时可以省略强制策略，
但低优先级绕过或 ICMP 响应可能使其成为必需。
普通路由规则集不等于 eBPF 绕过规则集。

独立 status 命令不解析入站配置，不能验证其 LPM 策略；
真实启动时才会检查配置产生的策略。

## 探测与部署

以服务相同权限探测计划使用的路径：

```sh
sing-box tools ebpf status --local-data-plane cgroup --network tcp,udp --json
sing-box tools ebpf status --shared-data-plane packet_rewrite --interface br-lan --json
sing-box tools ebpf status --local-data-plane socket_assign --shared-data-plane socket_assign --interface br-lan --json
```

显式传入数据面参数后，未指定的范围禁用。
两者均未指定时，`--mode local|shared|all` 选择默认机制，默认模式为 `all`。
按需添加 `--ipv6=false`。

`--cgroup-path` 检查指定 cgroup，探测默认使用当前进程 cgroup，
而入站的默认接管范围是可见根层级。
`--local-interface` 检查本机 TC 接口；
`--process-tracking` 和 `--fakeip-icmp` 加入相应可选检查。

命令加载并关闭对象，但不挂载程序、创建交付链路、配置路由或修改 sysctl。
必需项出现 `FAIL` 或 `UNKNOWN` 时以非零状态退出。
预检成功仍需真实启动、TCP/UDP 流量测试和正常停止。

shared 运行需要单独配置系统转发、防火墙、NAT 和客户端地址。
接口成为默认上游时会被排除，除非启用 `shared.allow_default_upstream_interface`。
多个 runtime 可以共享接口，但受所有权和 hook 限制；
同一 sing-box 进程仍仅允许一个本机 eBPF 入站。

报文 hook 放行外部 IPv4 分片和非 atomic IPv6 分片，正常处理 IPv6 atomic fragment。
`udp_fragment` 只涉及生成的回包，不启用入站分片接管。

实现细节与兼容性测试矩阵参阅
[sing-ebpf 平台要求](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.7/docs/platforms.md)。
故障材料采集参阅[问题排查](/zh/manual/misc/ebpf-troubleshooting/)。
