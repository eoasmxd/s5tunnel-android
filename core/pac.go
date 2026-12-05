package s5core

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/eoasmxd/s5tunnel/tunnel"
)

type ipRange struct {
	start uint32
	end   uint32
}

type pacMatcher struct {
	defaultProxy        bool
	localDirectDomains  map[string]struct{}
	localProxyDomains   map[string]struct{}
	serverDirectDomains map[string]struct{}
	serverProxyDomains  map[string]struct{}
}

// parseLocalRules 解析本地规则，无分段头时默认视为 [proxy] 规则列表。
// parseLocalRules parses local rules and wraps bare rule lists under [proxy] when no section header is present.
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
	return tunnel.ParsePACIni(trimmed)
}

func newPACMatcher(local, server tunnel.PACRules) *pacMatcher {
	defaultPolicy := local.DefaultAction
	if defaultPolicy == "" {
		defaultPolicy = server.DefaultAction
	}

	return &pacMatcher{
		defaultProxy:        defaultPolicy == "proxy",
		localDirectDomains:  toDomainSet(local.DirectDomains),
		localProxyDomains:   toDomainSet(local.ProxyDomains),
		serverDirectDomains: toDomainSet(server.DirectDomains),
		serverProxyDomains:  toDomainSet(server.ProxyDomains),
	}
}

func (m *pacMatcher) needsDNS() bool {
	return m.defaultProxy || len(m.localProxyDomains) > 0 || len(m.serverProxyDomains) > 0
}

// shouldProxyDomain 按主仓 PAC 优先级（本地直连 > 本地代理 > 服务端直连 > 服务端代理 > 默认策略）判定域名是否走隧道。
// shouldProxyDomain evaluates whether a domain should use the tunnel following the upstream PAC rule precedence.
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
	if matchDomainSet(normalized, m.serverDirectDomains) {
		return false
	}
	if matchDomainSet(normalized, m.serverProxyDomains) {
		return true
	}
	return m.defaultProxy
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

func computeIPv4Routes(local, server tunnel.PACRules, serverAddr string, defaultProxy bool) []string {
	reserved := []ipRange{
		mustCIDRRange("127.0.0.0/8"),
		mustCIDRRange(virtualTUNSubnet),
		mustCIDRRange("224.0.0.0/4"),
		mustCIDRRange("255.255.255.255/32"),
	}
	if host, _, err := net.SplitHostPort(serverAddr); err == nil {
		if ip := net.ParseIP(host).To4(); ip != nil {
			ipVal := binary.BigEndian.Uint32(ip)
			reserved = append(reserved, ipRange{start: ipVal, end: ipVal})
		}
	}

	localDirect := networksToRanges(local.DirectNetworks)
	serverDirect := networksToRanges(server.DirectNetworks)
	localProxy := networksToRanges(local.ProxyNetworks)
	serverProxy := networksToRanges(server.ProxyNetworks)

	var included []ipRange
	if defaultProxy {
		allIPv4 := []ipRange{{start: 0, end: 0xFFFFFFFF}}
		excluded := append(append([]ipRange{}, localDirect...), serverDirect...)
		included = subtractRanges(allIPv4, excluded)
	} else {
		serverExcluded := append(append([]ipRange{}, serverDirect...), localDirect...)
		serverPart := subtractRanges(serverProxy, serverExcluded)
		localPart := subtractRanges(localProxy, localDirect)
		included = mergeRanges(append(serverPart, localPart...))
	}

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