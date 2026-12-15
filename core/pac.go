package s5core

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/eoasmxd/s5tunnel/tunnel"
)

type ipRange struct {
	start uint32
	end   uint32
}

type compiledServerPAC struct {
	directDomains map[string]struct{}
	proxyDomains  map[string]struct{}
	defaultProxy  bool
}

type pacMatcher struct {
	localDirectDomains map[string]struct{}
	localProxyDomains  map[string]struct{}
	serverGroups       atomic.Pointer[[]compiledServerPAC]
}

// parseLocalRules 解析本地规则，无分段头时默认视为 [proxy] 规则列表，并清空默认动作以保持服务端优先兜底。
// parseLocalRules parses local rules under [proxy] when no section header is present and clears any default action.
func parseLocalRules(raw string) (tunnel.PACRules, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return tunnel.PACRules{}, nil
	}

	hasSection := false
	for _, line := range strings.Split(trimmed, "\n") {
		clean := strings.TrimSpace(line)
		if clean == "" || strings.HasPrefix(clean, "#") || strings.HasPrefix(clean, ";") {
			continue
		}
		if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
			hasSection = true
		}
		break
	}

	if !hasSection {
		trimmed = "[proxy]\n" + trimmed
	}
	rules, err := tunnel.ParsePACIni(trimmed)
	if err != nil {
		return tunnel.PACRules{}, err
	}
	rules.DefaultAction = ""
	return rules, nil
}

func newPACMatcher(local tunnel.PACRules, groups []tunnel.ServerPACGroup) *pacMatcher {
	matcher := &pacMatcher{
		localDirectDomains: toDomainSet(local.DirectDomains),
		localProxyDomains:  toDomainSet(local.ProxyDomains),
	}
	matcher.updateServerGroups(groups)
	return matcher
}

func (m *pacMatcher) updateServerGroups(groups []tunnel.ServerPACGroup) {
	compiled := compileServerPACGroups(groups)
	m.serverGroups.Store(&compiled)
}

func compileServerPACGroups(groups []tunnel.ServerPACGroup) []compiledServerPAC {
	compiled := make([]compiledServerPAC, 0, len(groups))
	for _, group := range groups {
		compiled = append(compiled, compiledServerPAC{
			directDomains: toDomainSet(group.Rules.DirectDomains),
			proxyDomains:  toDomainSet(group.Rules.ProxyDomains),
			defaultProxy:  group.Rules.DefaultAction == "proxy",
		})
	}
	return compiled
}

func needsDNS(local tunnel.PACRules, groups []tunnel.ServerPACGroup) bool {
	if len(local.ProxyDomains) > 0 {
		return true
	}
	for _, group := range groups {
		if len(group.Rules.ProxyDomains) > 0 || group.Rules.DefaultAction == "proxy" {
			return true
		}
	}
	return false
}

// shouldProxyDomain 按本地规则优先、各在线服务端独立排除并聚合兜底的规则判定域名是否走隧道。
// shouldProxyDomain evaluates whether a domain should enter the tunnel with local precedence and per-server isolation.
func (m *pacMatcher) shouldProxyDomain(host string) bool {
	normalized := normalizeDomain(host)
	if normalized == "" || normalized == "localhost" {
		return false
	}
	if ip := net.ParseIP(normalized); ip != nil && ip.IsLoopback() {
		return false
	}
	if matchDomainSet(normalized, m.localDirectDomains) {
		return false
	}
	if matchDomainSet(normalized, m.localProxyDomains) {
		return true
	}

	serverDefaultProxy := false
	if groupsPtr := m.serverGroups.Load(); groupsPtr != nil {
		for _, group := range *groupsPtr {
			if matchDomainSet(normalized, group.directDomains) {
				continue
			}
			if matchDomainSet(normalized, group.proxyDomains) {
				return true
			}
			if group.defaultProxy {
				serverDefaultProxy = true
			}
		}
	}

	return serverDefaultProxy
}

func toDomainSet(domains []string) map[string]struct{} {
	set := make(map[string]struct{}, len(domains))
	for _, item := range domains {
		if normalized := normalizeDomain(item); normalized != "" {
			set[normalized] = struct{}{}
		}
	}
	return set
}

func matchDomainSet(host string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	current := host
	for current != "" {
		if _, ok := set[current]; ok {
			return true
		}
		dotIdx := strings.IndexByte(current, '.')
		if dotIdx < 0 {
			break
		}
		current = current[dotIdx+1:]
	}
	return false
}

func normalizeDomain(host string) string {
	trimmed := strings.TrimSpace(strings.ToLower(host))
	trimmed = strings.TrimSuffix(trimmed, ".")
	return trimmed
}

func computeIPv4Routes(local tunnel.PACRules, groups []tunnel.ServerPACGroup, profiles []tunnel.ServerProfile) []string {
	reserved := []ipRange{
		mustCIDRRange("127.0.0.0/8"),
		mustCIDRRange(virtualTUNSubnet),
		mustCIDRRange("224.0.0.0/4"),
		mustCIDRRange("255.255.255.255/32"),
	}
	for _, profile := range profiles {
		if host, _, err := net.SplitHostPort(profile.ServerAddr); err == nil {
			if ip := net.ParseIP(host).To4(); ip != nil {
				ipVal := binary.BigEndian.Uint32(ip)
				reserved = append(reserved, ipRange{start: ipVal, end: ipVal})
			}
		}
	}

	allIPv4 := []ipRange{{start: 0, end: 0xFFFFFFFF}}
	localDirect := networksToRanges(local.DirectNetworks)
	localProxy := networksToRanges(local.ProxyNetworks)
	localPart := subtractRanges(localProxy, localDirect)

	var serverParts []ipRange
	for _, group := range groups {
		groupDirect := networksToRanges(group.Rules.DirectNetworks)
		if group.Rules.DefaultAction == "proxy" {
			serverParts = append(serverParts, subtractRanges(allIPv4, groupDirect)...)
		} else {
			groupProxy := networksToRanges(group.Rules.ProxyNetworks)
			serverParts = append(serverParts, subtractRanges(groupProxy, groupDirect)...)
		}
	}
	serverCombined := subtractRanges(mergeRanges(serverParts), localDirect)
	included := mergeRanges(append(serverCombined, localPart...))

	finalRanges := subtractRanges(included, reserved)
	return rangesToCIDRs(finalRanges)
}

func networksToRanges(nets []tunnel.PACNetwork) []ipRange {
	ranges := make([]ipRange, 0, len(nets))
	for _, network := range nets {
		ip4 := net.ParseIP(network.Network).To4()
		mask4 := net.ParseIP(network.Mask).To4()
		if ip4 == nil || mask4 == nil {
			continue
		}
		ipVal := binary.BigEndian.Uint32(ip4)
		maskVal := binary.BigEndian.Uint32(mask4)
		start := ipVal & maskVal
		end := start | ^maskVal
		ranges = append(ranges, ipRange{start: start, end: end})
	}
	return mergeRanges(ranges)
}

func mustCIDRRange(cidr string) ipRange {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	ip4 := ipNet.IP.To4()
	mask4 := net.IP(ipNet.Mask).To4()
	start := binary.BigEndian.Uint32(ip4) & binary.BigEndian.Uint32(mask4)
	end := start | ^binary.BigEndian.Uint32(mask4)
	return ipRange{start: start, end: end}
}

func mergeRanges(ranges []ipRange) []ipRange {
	if len(ranges) == 0 {
		return nil
	}
	sorted := append([]ipRange(nil), ranges...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start < sorted[j].start
		}
		return sorted[i].end < sorted[j].end
	})

	merged := []ipRange{sorted[0]}
	for _, item := range sorted[1:] {
		last := &merged[len(merged)-1]
		if uint64(item.start) <= uint64(last.end)+1 {
			if item.end > last.end {
				last.end = item.end
			}
			continue
		}
		merged = append(merged, item)
	}
	return merged
}

func subtractRanges(base, excludes []ipRange) []ipRange {
	current := mergeRanges(base)
	mergedExcludes := mergeRanges(excludes)
	if len(current) == 0 || len(mergedExcludes) == 0 {
		return current
	}

	for _, excluded := range mergedExcludes {
		next := make([]ipRange, 0, len(current))
		for _, item := range current {
			if excluded.end < item.start || excluded.start > item.end {
				next = append(next, item)
				continue
			}
			if excluded.start > item.start {
				next = append(next, ipRange{start: item.start, end: excluded.start - 1})
			}
			if excluded.end < item.end {
				next = append(next, ipRange{start: excluded.end + 1, end: item.end})
			}
		}
		current = next
		if len(current) == 0 {
			break
		}
	}
	return current
}

func rangesToCIDRs(ranges []ipRange) []string {
	var cidrs []string
	for _, item := range ranges {
		current := uint64(item.start)
		end := uint64(item.end)
		for current <= end {
			maxSize := uint64(1)
			for {
				nextSize := maxSize << 1
				if nextSize > (1<<32) || (current&(nextSize-1)) != 0 || current+nextSize-1 > end {
					break
				}
				maxSize = nextSize
			}
			prefix := 32 - trailingZeros64(maxSize)
			cidrs = append(cidrs, fmt.Sprintf("%s/%d", uint32ToIPv4(uint32(current)), prefix))
			current += maxSize
		}
	}
	return cidrs
}

func trailingZeros64(value uint64) int {
	zeros := 0
	for value > 1 {
		value >>= 1
		zeros++
	}
	return zeros
}

func uint32ToIPv4(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
}