//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

func normalizeEnablement(localOption, sharedOption *bool) (bool, bool, error) {
	if localOption != nil || sharedOption != nil {
		localEnabled := localOption != nil && *localOption
		sharedEnabled := sharedOption != nil && *sharedOption
		if !localEnabled && !sharedEnabled {
			return false, false, E.New("local.enabled or shared.enabled must be enabled")
		}
		return localEnabled, sharedEnabled, nil
	}
	return true, false, nil
}

type dataPlaneKind uint8

const (
	dataPlaneDisabled dataPlaneKind = iota
	dataPlaneCgroup
	dataPlaneSocketAssign
	dataPlanePacketRewrite
)

func (p dataPlaneKind) String() string {
	switch p {
	case dataPlaneCgroup:
		return localDataPlaneCgroup
	case dataPlaneSocketAssign:
		return localDataPlaneSocketAssign
	case dataPlanePacketRewrite:
		return sharedDataPlanePacketRewrite
	default:
		return "off"
	}
}

type dataPlanePlan struct {
	local      dataPlaneKind
	shared     dataPlaneKind
	cgroupPath string
}

func (p dataPlanePlan) localEnabled() bool  { return p.local != dataPlaneDisabled }
func (p dataPlanePlan) sharedEnabled() bool { return p.shared != dataPlaneDisabled }

func newDataPlanePlan(localEnabled bool, local string, sharedEnabled bool, shared string) dataPlanePlan {
	plan := dataPlanePlan{}
	if localEnabled {
		if local == localDataPlaneCgroup {
			plan.local = dataPlaneCgroup
		} else {
			plan.local = dataPlaneSocketAssign
		}
	}
	if sharedEnabled {
		if shared == sharedDataPlanePacketRewrite {
			plan.shared = dataPlanePacketRewrite
		} else {
			plan.shared = dataPlaneSocketAssign
		}
	}
	return plan
}

func normalizeDataPlanes(options option.EBPFInboundOptions) (dataPlanePlan, error) {
	localEnabled, sharedEnabled, err := normalizeEnablement(options.Local.Enabled, options.Shared.Enabled)
	if err != nil {
		return dataPlanePlan{}, err
	}
	localDataPlane, cgroupPath, err := normalizeLocalDataPlane(options.Local)
	if err != nil {
		return dataPlanePlan{}, err
	}
	sharedDataPlane, err := normalizeSharedDataPlane(options.Shared)
	if err != nil {
		return dataPlanePlan{}, err
	}
	plan := newDataPlanePlan(localEnabled, localDataPlane, sharedEnabled, sharedDataPlane)
	plan.cgroupPath = cgroupPath
	return plan, nil
}

func normalizeSharedDataPlane(options option.EBPFSharedOptions) (string, error) {
	switch options.DataPlane {
	case "", sharedDataPlanePacketRewrite:
		return sharedDataPlanePacketRewrite, nil
	case sharedDataPlaneSocketAssign:
		return sharedDataPlaneSocketAssign, nil
	default:
		return "", E.New("unknown shared.data_plane: ", options.DataPlane)
	}
}

const (
	localDataPlaneSocketAssign = "socket_assign"
	localDataPlaneCgroup       = "cgroup"
)

func normalizeLocalDataPlane(options option.EBPFLocalOptions) (string, string, error) {
	dataPlane := options.DataPlane
	if dataPlane == "" {
		dataPlane = localDataPlaneCgroup
	}
	if dataPlane != localDataPlaneSocketAssign && dataPlane != localDataPlaneCgroup {
		return "", "", E.New("unknown local.data_plane: ", dataPlane)
	}
	if dataPlane != localDataPlaneCgroup && options.CgroupPath != "" {
		return "", "", E.New("local.cgroup_path requires local.data_plane=cgroup")
	}
	if options.CgroupPath == "" {
		return dataPlane, "", nil
	}
	if !filepath.IsAbs(options.CgroupPath) {
		return "", "", E.New("local.cgroup_path must be absolute")
	}
	return dataPlane, filepath.Clean(options.CgroupPath), nil
}

func validateLocalOptions(enabled bool, options option.EBPFLocalOptions) error {
	if enabled {
		return nil
	}
	if options.DataPlane != "" {
		return E.New("local.data_plane requires local interception")
	}
	if options.CgroupPath != "" {
		return E.New("local.cgroup_path requires local interception")
	}
	if options.NetnsFilter != nil && *options.NetnsFilter {
		return E.New("local.netns_filter requires local interception")
	}
	if len(options.BypassMark) > 0 {
		return E.New("local.bypass_mark requires local interception")
	}
	if options.DNSMode != "" {
		return E.New("local.dns_mode requires local interception")
	}
	if options.IPv6 != nil {
		return E.New("local.ipv6 requires local interception")
	}
	if options.BypassPrivateAddress != nil {
		return E.New("local.bypass_private_address requires local interception")
	}
	if len(options.BypassExclude) > 0 {
		return E.New("local.bypass_exclude requires local interception")
	}
	if len(options.IncludeUID) > 0 || len(options.IncludeUIDRange) > 0 ||
		len(options.ExcludeUID) > 0 || len(options.ExcludeUIDRange) > 0 ||
		len(options.IncludeAndroidUser) > 0 || len(options.IncludePackage) > 0 ||
		len(options.ExcludePackage) > 0 || len(options.BypassPort) > 0 || len(options.BypassPortRange) > 0 ||
		len(options.BypassMark) > 0 ||
		len(options.BypassRuleSet) > 0 {
		return E.New("local options require local interception")
	}
	return nil
}

func validateAndroidUIDOptions(goos string, options option.EBPFLocalOptions) error {
	if !hasAndroidUIDOptions(options) {
		return nil
	}
	if goos != "android" {
		return E.New("include_android_user, include_package, and exclude_package are only supported on Android")
	}
	const maxAndroidUserID = (uint64(^uint32(0)-1) - (androidUserRange - 1)) / androidUserRange
	for _, userID := range options.IncludeAndroidUser {
		if userID < 0 || uint64(userID) > maxAndroidUserID {
			return E.New("invalid include_android_user: ", userID)
		}
	}
	return nil
}

func hasAndroidUIDOptions(options option.EBPFLocalOptions) bool {
	return len(options.IncludeAndroidUser) > 0 || len(options.IncludePackage) > 0 || len(options.ExcludePackage) > 0
}

const (
	fakeIPICMPOff   = "off"
	fakeIPICMPReply = "reply"
)

// normalizeFakeIPICMP parses the fakeip_icmp option. It does not know yet
// whether a FakeIP prefix exists or which data planes are active — that
// depends on state (the DNS transport manager's FakeIP store), which
// normalizeFakeIPICMP is not given, so those checks run later in
// validateFakeIPICMP.
func normalizeFakeIPICMP(mode string) (bool, error) {
	switch mode {
	case "", fakeIPICMPOff:
		return false, nil
	case fakeIPICMPReply:
		return true, nil
	default:
		return false, E.New("unknown fakeip_icmp: ", mode)
	}
}

// validateFakeIPICMP is the second half of fakeip_icmp validation, run once
// the FakeIP prefixes are resolved and normalized and the local/shared data
// planes are known. fakeip_icmp=reply needs something to match against and
// somewhere to attach: refusing explicitly here, rather than accepting a
// configuration that can never do anything, is what "确认某种模式无法安全支持时，
// 应在显式开启时返回配置或能力错误" asks for.
//
// Every path with a TC attachment can host the responder: local.data_plane=socket_assign
// and shared.data_plane=socket_assign both attach through commonEBPF.TCBackend,
// while shared.data_plane=packet_rewrite attaches through
// commonEBPF.SharedPacketRewriteBackend. Both library backends receive the
// resolved FakeIP ranges only as generic force-intercept prefixes and attach
// their own ICMP Echo Reply object to the corresponding interfaces.
// Only local.data_plane=cgroup has no attachment at all to answer from: its
// connect()/sendmsg() hooks rewrite a destination before a packet is ever
// built, so there is nothing there that could see or answer an ICMP request.
func validateFakeIPICMP(
	enabled bool,
	fakeIPIPv4, fakeIPIPv6 netip.Prefix,
	localEnabled bool, localDataPlane string,
	sharedEnabled bool, sharedDataPlane string,
) error {
	if !enabled {
		return nil
	}
	if !fakeIPIPv4.IsValid() && !fakeIPIPv6.IsValid() {
		return E.New("fakeip_icmp=reply requires a FakeIP range to be configured (dns fakeip transport)")
	}
	hasLocalTC := localEnabled && localDataPlane == localDataPlaneSocketAssign
	hasSharedAttachment := sharedEnabled && (sharedDataPlane == sharedDataPlaneSocketAssign || sharedDataPlane == sharedDataPlanePacketRewrite)
	if hasLocalTC || hasSharedAttachment {
		return nil
	}
	if localEnabled && localDataPlane == localDataPlaneCgroup && !sharedEnabled {
		return E.New(
			"fakeip_icmp=reply is not supported with local.data_plane=cgroup and no shared interception enabled: ",
			"cgroup's connect()/sendmsg() hooks cannot see or answer ICMP; switch to local.data_plane=socket_assign, or enable shared interception",
		)
	}
	return E.New("fakeip_icmp=reply requires local.data_plane=socket_assign or shared interception (either shared.data_plane) to be enabled")
}

func normalizeDNSMode(mode string) (string, error) {
	switch mode {
	case "", dnsModeRespectPolicy:
		return dnsModeRespectPolicy, nil
	case dnsModeHijack, dnsModeOff:
		return mode, nil
	default:
		return "", E.New("unknown eBPF dns_mode: ", mode)
	}
}

func enabledByDefault(value *bool) bool {
	return value == nil || *value
}

func parseUIDRanges(uidList []uint32, rangeList []string) ([]uidRange, error) {
	uidRanges := make([]uidRange, 0, len(uidList)+len(rangeList))
	for _, uid := range uidList {
		uidRanges = append(uidRanges, uidRange{Start: uid, End: uid})
	}
	for _, value := range rangeList {
		separator := strings.IndexByte(value, ':')
		if separator < 0 {
			return nil, E.New("missing ':' in range: ", value)
		}
		if separator == 0 {
			return nil, E.New("missing range start: ", value)
		}
		if separator == len(value)-1 {
			return nil, E.New("missing range end: ", value)
		}
		start, err := strconv.ParseUint(value[:separator], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range start")
		}
		end, err := strconv.ParseUint(value[separator+1:], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range end")
		}
		if start > end {
			return nil, E.New("range start is greater than range end: ", value)
		}
		uidRanges = append(uidRanges, uidRange{Start: uint32(start), End: uint32(end)})
	}
	return uidRanges, nil
}

func validateSharedOptions(enabled bool, options option.EBPFSharedOptions) error {
	if enabled {
		return nil
	}
	if options.AllowDefaultUpstreamInterface || options.DataPlane != "" || options.DNSMode != "" || len(options.Interface) > 0 || options.IPv6 != nil || options.BypassPrivateAddress != nil ||
		len(options.BypassExclude) > 0 ||
		len(options.IncludeSourceCIDR) > 0 || len(options.ExcludeSourceCIDR) > 0 ||
		len(options.IncludeMACAddress) > 0 || len(options.ExcludeMACAddress) > 0 ||
		len(options.BypassPort) > 0 || len(options.BypassPortRange) > 0 ||
		len(options.BypassRuleSet) > 0 {
		return E.New("shared options require shared interception")
	}
	return nil
}

func validatePortPolicyCapacity(name string, ranges []portRange, dnsMode string, enableTCP, enableUDP bool) error {
	entries := make(map[uint32]struct{})
	add := func(protocol uint8, port uint16) {
		entries[uint32(protocol)<<16|uint32(port)] = struct{}{}
	}
	for _, portRange := range ranges {
		for port := portRange.Start; port <= portRange.End; port++ {
			if port == 53 && dnsMode != dnsModeOff {
				continue
			}
			if enableTCP {
				add(commonEBPF.ProtocolTCP, port)
			}
			if enableUDP {
				add(commonEBPF.ProtocolUDP, port)
			}
			if port == portRange.End {
				break
			}
		}
	}
	if dnsMode == dnsModeHijack || dnsMode == dnsModeRespectPolicy || dnsMode == dnsModeOff {
		if enableTCP {
			add(commonEBPF.ProtocolTCP, 53)
		}
		if enableUDP {
			add(commonEBPF.ProtocolUDP, 53)
		}
	}
	if len(entries) > commonEBPF.TCPolicyPortCapacity {
		return E.New(name, " expands to ", len(entries), " port policy entries, exceeding eBPF TC port policy capacity ", commonEBPF.TCPolicyPortCapacity)
	}
	return nil
}

func parsePortRanges(name string, ports []uint16, ranges []string) ([]portRange, error) {
	result := make([]portRange, 0, len(ports)+len(ranges))
	for _, port := range ports {
		if port == 0 {
			return nil, E.New(name, " contains port 0")
		}
		result = append(result, portRange{Start: port, End: port})
	}
	for _, value := range ranges {
		separator := strings.IndexByte(value, ':')
		if separator <= 0 || separator == len(value)-1 {
			return nil, E.New(name, " invalid range: ", value)
		}
		start, err := strconv.ParseUint(value[:separator], 10, 16)
		if err != nil || start == 0 {
			return nil, E.New(name, " invalid range start: ", value)
		}
		end, err := strconv.ParseUint(value[separator+1:], 10, 16)
		if err != nil || end == 0 || start > end {
			return nil, E.New(name, " invalid range end: ", value)
		}
		result = append(result, portRange{Start: uint16(start), End: uint16(end)})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Start != result[j].Start {
			return result[i].Start < result[j].Start
		}
		return result[i].End < result[j].End
	})
	merged := result[:0]
	for _, current := range result {
		if len(merged) == 0 || uint32(current.Start) > uint32(merged[len(merged)-1].End)+1 {
			merged = append(merged, current)
			continue
		}
		if current.End > merged[len(merged)-1].End {
			merged[len(merged)-1].End = current.End
		}
	}
	return merged, nil
}

func normalizeSharedOptions(options option.EBPFSharedOptions) (option.EBPFSharedOptions, error) {
	if len(options.Interface) == 0 {
		return option.EBPFSharedOptions{}, E.New("shared.interface must not be empty")
	}
	seen := make(map[string]struct{}, len(options.Interface))
	interfaces := make(badoption.Listable[string], 0, len(options.Interface))
	for _, interfaceName := range options.Interface {
		interfaceName = strings.TrimSpace(interfaceName)
		if interfaceName == "" {
			return option.EBPFSharedOptions{}, E.New("shared.interface contains an empty interface name")
		}
		if interfaceName == "lo" {
			return option.EBPFSharedOptions{}, E.New("shared.interface must not contain lo")
		}
		if _, loaded := seen[interfaceName]; loaded {
			continue
		}
		seen[interfaceName] = struct{}{}
		interfaces = append(interfaces, interfaceName)
	}
	options.Interface = interfaces
	var err error
	options.IncludeSourceCIDR, err = normalizeCIDRs("shared.include_source_cidr", options.IncludeSourceCIDR)
	if err != nil {
		return option.EBPFSharedOptions{}, err
	}
	options.ExcludeSourceCIDR, err = normalizeCIDRs("shared.exclude_source_cidr", options.ExcludeSourceCIDR)
	if err != nil {
		return option.EBPFSharedOptions{}, err
	}
	return options, nil
}

func normalizeBypassMarks(rules []option.EBPFMarkMatch) ([]commonEBPF.MarkMatch, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	result := make([]commonEBPF.MarkMatch, 0, len(rules))
	seen := make(map[commonEBPF.MarkMatch]struct{}, len(rules))
	for _, rule := range rules {
		match := commonEBPF.MarkMatch{Mark: uint32(rule.Mark), Mask: uint32(rule.Mask)}
		if match.Mask == 0 {
			return nil, E.New("invalid local.bypass_mark: mask must be non-zero")
		}
		if match.Mark&^match.Mask != 0 {
			return nil, E.New("invalid local.bypass_mark: mark has bits outside mask")
		}
		if _, exists := seen[match]; exists {
			continue
		}
		seen[match] = struct{}{}
		result = append(result, match)
	}
	if len(result) > commonEBPF.MaxBypassMarks {
		return nil, E.New("local.bypass_mark exceeds maximum entries: ", len(result), " > ", commonEBPF.MaxBypassMarks)
	}
	return result, nil
}

func normalizeCIDRs(name string, prefixes []netip.Prefix) (badoption.Listable[netip.Prefix], error) {
	var normalized badoption.Listable[netip.Prefix]
	seen := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			return nil, E.New("invalid ", name, " prefix")
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96).Masked()
		}
		if _, loaded := seen[prefix]; loaded {
			continue
		}
		seen[prefix] = struct{}{}
		normalized = append(normalized, prefix)
	}
	return normalized, nil
}

func parseSharedMACAddresses(name string, addresses []string) ([]commonEBPF.MACAddress, error) {
	parsed := make([]commonEBPF.MACAddress, 0, len(addresses))
	seen := make(map[commonEBPF.MACAddress]struct{}, len(addresses))
	for index, address := range addresses {
		hardwareAddress, err := net.ParseMAC(address)
		if err != nil {
			return nil, E.Cause(err, "parse shared.", name, "[", index, "]")
		}
		if len(hardwareAddress) != len(commonEBPF.MACAddress{}) {
			return nil, E.New("shared.", name, "[", index, "] must be a 48-bit MAC address")
		}
		var mac commonEBPF.MACAddress
		copy(mac[:], hardwareAddress)
		if _, loaded := seen[mac]; loaded {
			continue
		}
		seen[mac] = struct{}{}
		parsed = append(parsed, mac)
	}
	return parsed, nil
}
