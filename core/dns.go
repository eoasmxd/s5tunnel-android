package s5core

import (
	"encoding/binary"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	virtualDNSIP       = "10.254.0.1"
	dnsPort            = 53
	dnsHeaderSize      = 12
	dnsTypeA           = 1
	dnsClassIN         = 1
	dnsResponseTTL     = 5
	dnsMaxPacketBytes  = 4096
	dnsUpstreamTimeout = 3 * time.Second
	dnsConnIdleTimeout = 5 * time.Second
	defaultUpstreamDNS = "223.5.5.5,8.8.8.8"
)

type dnsResolver struct {
	mu        sync.RWMutex
	upstreams []string
	matcher   *pacMatcher
	fakeIPs   *fakeIPPool
}

func newDNSResolver(upstreamDNS string, matcher *pacMatcher, fakeIPs *fakeIPPool) *dnsResolver {
	return &dnsResolver{
		upstreams: parseUpstreamDNS(upstreamDNS),
		matcher:   matcher,
		fakeIPs:   fakeIPs,
	}
}

func (r *dnsResolver) setUpstreams(upstreamDNS string) {
	parsed := parseUpstreamDNS(upstreamDNS)
	r.mu.Lock()
	r.upstreams = parsed
	r.mu.Unlock()
	log.Printf("upstream dns updated: %s", strings.Join(parsed, ","))
}

func (r *dnsResolver) snapshotUpstreams() []string {
	r.mu.RLock()
	servers := append([]string(nil), r.upstreams...)
	r.mu.RUnlock()
	return servers
}

// handleUDPForwarderRequest 接管进入 TUN 的 UDP 53 DNS 请求，其余 UDP 交由协议栈返回端口不可达。
// handleUDPForwarderRequest handles incoming TUN UDP port 53 DNS requests and lets the stack reply with port unreachable for other UDP traffic.
func (e *tunnelEngine) handleUDPForwarderRequest(request *udp.ForwarderRequest) bool {
	if e.isStopped() || e.dns == nil {
		return false
	}

	if request.ID().LocalPort != dnsPort {
		return false
	}

	var waitQueue waiter.Queue
	endpoint, tcpipErr := request.CreateEndpoint(&waitQueue)
	if tcpipErr != nil {
		log.Printf("create dns udp endpoint failed: %s", tcpipErr)
		return false
	}

	conn := gonet.NewUDPConn(&waitQueue, endpoint)
	if !e.trackConn(conn) {
		_ = conn.Close()
		return true
	}

	go func() {
		defer e.untrackConn(conn)
		defer conn.Close()
		e.dns.serveConn(conn)
	}()
	return true
}

func (r *dnsResolver) serveConn(conn net.Conn) {
	buf := make([]byte, dnsMaxPacketBytes)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(dnsConnIdleTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		resp, handleErr := r.handleQuery(query)
		if handleErr != nil {
			log.Printf("dns query failed: %v", handleErr)
			continue
		}
		if _, writeErr := conn.Write(resp); writeErr != nil {
			return
		}
	}
}

func (r *dnsResolver) handleQuery(query []byte) ([]byte, error) {
	domain, queryType, queryClass, questionEnd, ok := parseDNSQuestion(query)
	if !ok || !r.matcher.shouldProxyDomain(domain) {
		return r.forwardToUpstream(query)
	}

	if queryType == dnsTypeA && queryClass == dnsClassIN {
		fakeIP := r.fakeIPs.allocate(domain)
		return buildFakeAResponse(query, questionEnd, fakeIP), nil
	}
	return buildEmptyNoErrorResponse(query, questionEnd), nil
}

func (r *dnsResolver) forwardToUpstream(query []byte) ([]byte, error) {
	upstreams := r.snapshotUpstreams()
	var lastErr error
	for _, server := range upstreams {
		resp, err := exchangeUDP(server, query)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream dns configured")
	}
	return nil, lastErr
}

func exchangeUDP(server string, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", server, dnsUpstreamTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(dnsUpstreamTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	buf := make([]byte, dnsMaxPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// parseDNSQuestion 解析标准单问题 DNS 请求，含压缩指针或多问题报文时返回 ok=false 交由上游原样处理。
// parseDNSQuestion parses a standard single-question DNS packet and returns ok=false on compressed or multi-question packets for raw upstream forwarding.
func parseDNSQuestion(packet []byte) (domain string, queryType uint16, queryClass uint16, questionEnd int, ok bool) {
	if len(packet) < dnsHeaderSize+5 {
		return "", 0, 0, 0, false
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 {
		return "", 0, 0, 0, false
	}
	if binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return "", 0, 0, 0, false
	}

	var labels []string
	offset := dnsHeaderSize
	for offset < len(packet) {
		length := int(packet[offset])
		offset++
		if length == 0 {
			break
		}
		if length&0xC0 != 0 || offset+length > len(packet) {
			return "", 0, 0, 0, false
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
	}
	if offset+4 > len(packet) || len(labels) == 0 {
		return "", 0, 0, 0, false
	}

	queryType = binary.BigEndian.Uint16(packet[offset : offset+2])
	queryClass = binary.BigEndian.Uint16(packet[offset+2 : offset+4])
	return strings.Join(labels, "."), queryType, queryClass, offset + 4, true
}

func buildFakeAResponse(query []byte, questionEnd int, ip [4]byte) []byte {
	questionLen := questionEnd - dnsHeaderSize
	resp := make([]byte, dnsHeaderSize+questionLen+16)

	copy(resp[:2], query[:2])
	rdBit := query[2] & 0x01
	resp[2] = 0x80 | rdBit
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	copy(resp[dnsHeaderSize:questionEnd], query[dnsHeaderSize:questionEnd])

	answer := resp[questionEnd:]
	answer[0] = 0xC0
	answer[1] = 0x0C
	binary.BigEndian.PutUint16(answer[2:4], dnsTypeA)
	binary.BigEndian.PutUint16(answer[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(answer[6:10], dnsResponseTTL)
	binary.BigEndian.PutUint16(answer[10:12], 4)
	copy(answer[12:16], ip[:])
	return resp
}

func buildEmptyNoErrorResponse(query []byte, questionEnd int) []byte {
	resp := make([]byte, questionEnd)
	copy(resp[:2], query[:2])
	rdBit := query[2] & 0x01
	resp[2] = 0x80 | rdBit
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	copy(resp[dnsHeaderSize:questionEnd], query[dnsHeaderSize:questionEnd])
	return resp
}

func parseUpstreamDNS(raw string) []string {
	seen := make(map[string]struct{})
	var servers []string

	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, field := range fields {
		addr := normalizeDNSAddr(field)
		if addr == "" {
			continue
		}
		if _, exists := seen[addr]; exists {
			continue
		}
		seen[addr] = struct{}{}
		servers = append(servers, addr)
	}

	if len(servers) == 0 && raw != defaultUpstreamDNS {
		return parseUpstreamDNS(defaultUpstreamDNS)
	}
	return servers
}

func normalizeDNSAddr(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if ip := net.ParseIP(trimmed).To4(); ip != nil {
		return net.JoinHostPort(ip.String(), strconv.Itoa(dnsPort))
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host).To4()
	port, portErr := strconv.Atoi(portStr)
	if ip == nil || portErr != nil || port < 1 || port > 65535 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}
