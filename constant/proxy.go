package constant

const (
	TypeTun                = "tun"
	TypeEBPF               = "ebpf"
	TypeRedirect           = "redirect"
	TypeTProxy             = "tproxy"
	TypeDirect             = "direct"
	TypeBridge             = "bridge"
	TypeBlock              = "block"
	TypePass               = "pass"
	TypeDNS                = "dns"
	TypeSOCKS              = "socks"
	TypeHTTP               = "http"
	TypeMixed              = "mixed"
	TypeShadowsocks        = "shadowsocks"
	TypeSnell              = "snell"
	TypeVMess              = "vmess"
	TypeTrojan             = "trojan"
	TypeNaive              = "naive"
	TypeWireGuard          = "wireguard"
	TypeHysteria           = "hysteria"
	TypeTor                = "tor"
	TypeSSH                = "ssh"
	TypeShadowTLS          = "shadowtls"
	TypeAnyTLS             = "anytls"
	TypeShadowsocksR       = "shadowsocksr"
	TypeVLESS              = "vless"
	TypeTUIC               = "tuic"
	TypeHysteria2          = "hysteria2"
	TypeIKEv2Client        = "ikev2-client"
	TypeIKEv2Server        = "ikev2-server"
	TypeSSTPClient         = "sstp-client"
	TypeSSTPServer         = "sstp-server"
	TypeOpenConnect        = "openconnect"
	TypeOpenVPNClient      = "openvpn-client"
	TypeOpenVPNServer      = "openvpn-server"
	TypeMASQUEClient       = "masque-client"
	TypeMASQUEServer       = "masque-server"
	TypeTailscale          = "tailscale"
	TypeTailcat            = "tailcat"
	TypeNetBird            = "netbird"
	TypeCloudflared        = "cloudflared"
	TypeDERP               = "derp"
	TypeResolved           = "resolved"
	TypeSSMAPI             = "ssm-api"
	TypeAPI                = "api"
	TypeCCM                = "ccm"
	TypeOCM                = "ocm"
	TypeOOMKiller          = "oom-killer"
	TypeUSBIPServer        = "usbip-server"
	TypeUSBIPClient        = "usbip-client"
	TypeHysteriaRealm      = "hysteria-realm"
	TypeACME               = "acme"
	TypeCloudflareOriginCA = "cloudflare-origin-ca"
)

const (
	TypeSelector    = "selector"
	TypeURLTest     = "urltest"
	TypeLoadBalance = "loadbalance"
)

func ProxyDisplayName(proxyType string) string {
	switch proxyType {
	case TypeTun:
		return "TUN"
	case TypeEBPF:
		return "eBPF"
	case TypeRedirect:
		return "Redirect"
	case TypeTProxy:
		return "TProxy"
	case TypeDirect:
		return "Direct"
	case TypeBridge:
		return "Bridge"
	case TypeBlock:
		return "Block"
	case TypePass:
		return "Pass"
	case TypeDNS:
		return "DNS"
	case TypeSOCKS:
		return "SOCKS"
	case TypeHTTP:
		return "HTTP"
	case TypeMixed:
		return "Mixed"
	case TypeShadowsocks:
		return "Shadowsocks"
	case TypeSnell:
		return "Snell"
	case TypeVMess:
		return "VMess"
	case TypeTrojan:
		return "Trojan"
	case TypeNaive:
		return "Naive"
	case TypeWireGuard:
		return "WireGuard"
	case TypeHysteria:
		return "Hysteria"
	case TypeTor:
		return "Tor"
	case TypeSSH:
		return "SSH"
	case TypeShadowTLS:
		return "ShadowTLS"
	case TypeShadowsocksR:
		return "ShadowsocksR"
	case TypeVLESS:
		return "VLESS"
	case TypeTUIC:
		return "TUIC"
	case TypeHysteria2:
		return "Hysteria2"
	case TypeAnyTLS:
		return "AnyTLS"
	case TypeIKEv2Client:
		return VPNIKEv2 + " Client"
	case TypeIKEv2Server:
		return VPNIKEv2 + " Server"
	case TypeSSTPClient:
		return VPNSSTP + " Client"
	case TypeSSTPServer:
		return VPNSSTP + " Server"
	case TypeOpenConnect:
		return VPNOpenConnect
	case TypeOpenVPNClient:
		return VPNOpenVPN + " Client"
	case TypeOpenVPNServer:
		return VPNOpenVPN + " Server"
	case TypeMASQUEClient:
		return "MASQUE Client"
	case TypeMASQUEServer:
		return "MASQUE Server"
	case TypeTailscale:
		return "Tailscale"
	case TypeTailcat:
		return "Tailcat"
	case TypeNetBird:
		return "NetBird"
	case TypeCloudflared:
		return "Cloudflared"
	case TypeSelector:
		return "Selector"
	case TypeURLTest:
		return "URLTest"
	case TypeLoadBalance:
		return "LoadBalance"
	default:
		return "Unknown"
	}
}
