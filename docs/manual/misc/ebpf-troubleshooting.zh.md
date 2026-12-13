---
icon: material/stethoscope
---

# eBPF 问题排查

应采集从启动、复现到正常停止的日志与诊断。
仅有启动日志通常无法解释间歇性丢包或资源增长。

## 报告清单

请提供：

1. 完整 `sing-box version` 输出、commit 和编译标签。
2. eBPF 配置及相关路由/DNS 规则，删除凭据。
3. 设备、系统和完整内核版本。Android 还应提供 build fingerprint、
   相关 SELinux 拒绝日志；OpenWrt 提供 `ubus call system board`。
4. 覆盖启动、首次错误、复现和停止的 Debug 日志。
5. 受影响协议、local/shared 范围、来源 UID 或客户端、复现步骤及重启后的变化。
6. 与配置数据面一致的能力报告，以及故障前后的运行报告。

以服务相同权限和环境执行探测：

```sh
sing-box tools ebpf status --local-data-plane cgroup --network tcp,udp --json
sing-box tools ebpf status --shared-data-plane packet_rewrite --interface br-lan --json
```

组合配置应同时传入两个数据面参数，按需添加 `--ipv6=false`。
探测会加载对象，但不挂载流量 hook，也不检查完整入站策略。
预检成功不代表流量测试通过。

启用 [sing-box API 服务](/zh/configuration/service/api/) 后：

```sh
sing-box api ebpf --url http://127.0.0.1:9090
sing-box api ebpf --url http://127.0.0.1:9090 --deep
```

启用认证时使用 `--secret` 或 `BOX_API_SECRET`。
应填写 API 服务地址，不一定是 Clash API 地址。
深度检查按需枚举所属内核资源，结果可能缓存最多五秒；
普通状态监控无需反复执行深度检查。

## 运行状态

| 状态 | 含义 | 操作 |
| --- | --- | --- |
| `normal` | 已配置路径均已挂载，没有待处理恢复。 | 围绕受控流量比较计数。 |
| `waiting_for_interface` | 已配置 TC 路径没有合适接口。 | 检查接口名和默认接口策略。 |
| `recovering` | 可恢复变更失败，已安排重试。 | 保存错误，在 `nextRetryAt` 后再次采集。 |
| `needs_attention` | 无法安全继续协调或回滚。 | 保存材料后重启入站。 |

`recovery.currentIssue` 表示当前问题。
`lastError` 在恢复后可能保留，不能据此认定故障仍在持续。
运行中本机 cgroup 后端缺失不是等待接口的状态。

启动输出简要 Info 事件，`tc_runtime`、`cgroup_runtime` 等 Debug 事件包含实际路径。
挂载变化记录前后资源；默认接口缺失告警按状态变化输出，而非每次重试重复。

`selections` 描述请求和实际后端。初步探测成功不等于已经启用，
应检查 `verified`、`selected` 和实际挂载。
回退原因解释选择过程，并不一定表示当前回退路径异常。

### Map 和计数

- socket storage 等不可观测 map 无法统计占用，不代表不健康。
  配置策略 map 填满也可能是正常状态。
- 部分或失败检查不等于零占用，也不能证明恢复；采样峰值可能遗漏瞬时峰值。
- 仅在测量可用、`instanceID` 和来源身份不变时比较累计计数。
  缺失测量不等于零。
- 内核 release 事件丢失、用户空间队列溢出和 reader 失败是不同情况，
  应保留报告，不要统一归因于 map 损坏。
- `recovery.cgroupReclaim` 存在时，报告已关闭套接字的扫描量、回收量、
  跳过次数、失败次数和当前回收压力。字段组缺失不等于测量为零；
  上次跳过原因属于历史记录，压力模式表示正在加快维护，不一定发生丢包。
- UDP 队列丢包增加表示队列压力。队列按字节限制：
  每会话 208 KiB、每个 eBPF UDP NAT service 共 32 MiB，无需用户调参。
- `sendBusyDrops` 统计 socket 压力下丢弃的回复，
  `sendTooLargeDrops` 统计超大回复，均不同于接收丢包和会话创建失败。
  持续增加时检查 MTU 和 socket 压力。

API 包含 `schemaVersion`，应使用匹配的服务端/dashboard 版本。
API JSON 使用 `counterSamples`、`recovery.currentIssue` 等名称，
独立库诊断 JSON 使用另一套命名。
开发者契约参阅
[sing-ebpf 诊断文档](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.7/docs/diagnostics.md)。

## 启动失败

检查[内核要求](/zh/manual/misc/ebpf-kernel-requirements/)，
保留完整错误和 verifier 输出。

| 故障 | 检查 |
| --- | --- |
| 对象加载被拒绝 | BPF capability、verifier、lockdown、SELinux/LSM 策略 |
| cgroup 挂载被拒绝或已被占用 | 选中的子树、已有 hook owner、服务权限 |
| 预检成功但 TC 挂载失败 | 实际帧类型、TC 状态、所有权和 netlink 错误 |
| 命名空间/交付配置失败 | 命名空间权限、netkit/veth、路由和可写 sysctl |
| LPM 策略被拒绝 | 完整内核版本及已记录的 LPM 安全限制 |

不要删除厂商策略或计费程序来绕过 hook 占用错误。
可选 release、listener 快速路径或进程 hook 被拒绝时，
可以正常选择受支持的回退。

## 接口与网络切换

本机 cgroup 跟随子树，socket assignment 跟随默认接口。
shared 跟随配置的客户端接口，并重试暂不存在的接口。
shared 接口成为默认上游时会被排除，除非启用 `shared.allow_default_upstream_interface`。

工具可用时，在切换前后采集接口和路由状态：

```sh
ip -details link show
ip route show table all
ip -6 route show table all
tc -details qdisc show
tc -statistics -details filter show dev wlan0 ingress
tc -statistics -details filter show dev wlan0 egress
```

用实际接口替换 `wlan0`。clsact filter 输出不能完整描述 TCX 挂载，
也应保存 API 挂载报告。运行期间不要删除内部交付链路或 filter。

结合首次告警比较网络代数和 ifindex 变化。
新默认接口暂不可用时，旧本机挂载可以保留。
恢复不会重建被 Android 撤销的转发、NAT、DHCP、热点前缀或路由，
这些系统服务需要单独配置。

## UDP 错误与流量绕过

`lookup TC eBPF UDP assignment: no such file or directory` 表示查询未找到有效记录，
可能涉及过期、发布失败或网络代数变化。UDP 查询通常不是消费式读取。
应围绕受控流量比较发布、查询和代数计数，再判断是否为 map 故障。

出现 `bind ...: address already in use` 时，检查失败 socket、
所在命名空间、数据面配置和其他运行实例。
socket assignment 使用隔离的 TCP/UDP 监听器，
不要刷新宿主 conntrack 或删除无关 socket。

流量绕过时，先核实实际挂载，再测试明确不命中 UID/来源、端口或目标绕过规则的地址。
测试委托解析器的 DNS 时，应考虑 DNS 模式和 socket 所有者。
报文 hook 按设计放行 IPv4 分片和非 atomic IPv6 分片，
与生成的 UDP 回包分片是两回事。

怀疑校验和时，应以接收 payload 和远端抓包为准；
发送侧抓包可能早于硬件完成校验和。
参阅[校验和/卸载验证](/zh/manual/misc/ebpf-checksum-offload-verification/)。

## CPU 与内存

可通过 debug endpoint 采集 Go profile：

```json
{
  "experimental": {
    "debug": {
      "listen": "127.0.0.1:6060"
    }
  }
}
```

```sh
curl -o cpu.pprof 'http://127.0.0.1:6060/debug/pprof/profile?seconds=30'
curl -o heap.pprof 'http://127.0.0.1:6060/debug/pprof/heap?gc=1'
curl -o goroutine.txt 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=2'
go tool pprof -top cpu.pprof
go tool pprof -top heap.pprof
```

Go profile 不包含 BPF 执行和内核 map 内存。
报告持续增长时，还应提供会话数、队列占用和所属 map 诊断。

## 内核崩溃

重启后应在下一次崩溃覆盖前复制 `/sys/fs/pstore`，
提供存在的 `console-ramoops-*`、`dmesg-ramoops-*`、`pmsg-ramoops-*`，
以及内核日志和完整版本。用户态日志突然中断本身无法定位内核故障。

## 停止

优先使用服务正常停止流程或 `SIGTERM`。`SIGKILL` 跳过用户态清理；
FD 持有的 link 可能释放，但路由、设备或 sysctl 可能保留。
不要假定下一次启动一定能自动恢复所有外部资源。

保留清理错误和准确资源身份，仅删除已明确确认归属的状态，
保留无关 filter 和厂商程序。可复现故障应在重启前采集证据。

日志、profile 和抓包可能包含地址、域名、包名和路径。
分享前删除凭据，但保留时间戳、错误、资源 ID 和事件顺序。
