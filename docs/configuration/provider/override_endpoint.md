### Structure

```json
{
  "on_demand": false
}
```

### Fields

#### on_demand

Overrides the `on_demand` field on supported client endpoints in the provider: `wireguard`, `tailscale`, `masque-client`, `openvpn-client`, `openconnect`, and `ikev2-client`.

| Configuration | Effective value |
| --- | --- |
| Omitted or `{}` | Preserves the subscription's `on_demand` value |
| `true` | Forces `on_demand` to `true` |
| `false` | Forces `on_demand` to `false` |

Server endpoints are not affected.
