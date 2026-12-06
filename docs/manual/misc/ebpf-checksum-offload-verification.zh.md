---
icon: material/check-decagram
---

# eBPF 校验和/卸载验证

发送侧抓包可能发生在网卡完成硬件卸载之前，显示尚未完成的校验和。
应先检查接收 payload 和远端抓包，再判断是否为 eBPF 问题。

报告应记录接口、MTU、内核、网卡驱动与固件、入站数据面，
以及受影响的是本机还是下游流量。
对比绕过和接管流量，并保存测试前后的诊断。

物理网卡测试流程和工具参数集中维护在
[sing-ebpf](https://github.com/CHIZI-0618/sing-ebpf/blob/v0.1.0-beta.4/docs/checksum-offload.md)。
该开发者测试会修改网卡卸载设置，仅用虚拟链路无法验证物理固件行为。

通用报告采集参阅[问题排查](/zh/manual/misc/ebpf-troubleshooting/)。
