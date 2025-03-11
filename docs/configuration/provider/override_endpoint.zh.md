### 结构

```json
{
  "on_demand": false
}
```

### 字段

#### on_demand

覆写订阅中受支持客户端端点的 `on_demand` 字段，涵盖 `wireguard`、`tailscale`、`masque-client`、`openvpn-client`、`openconnect` 与 `ikev2-client`。

| 配置 | 生效值 |
| --- | --- |
| 省略或 `{}` | 保留订阅中的 `on_demand` 原值 |
| `true` | 强制将 `on_demand` 设为 `true` |
| `false` | 强制将 `on_demand` 设为 `false` |

不影响服务端端点。
