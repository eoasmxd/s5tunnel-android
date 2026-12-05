package s5core

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/eoasmxd/s5tunnel/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultMTU       = 1500
	nicID            = tcpip.NICID(1)
	maxInFlightTCP   = 1024
	virtualTUNSubnet = "10.254.0.0/30"

	statusOK            = "ok"
	statusErrAuth       = "err_auth"
	statusErrCert       = "err_cert"
	statusErrTLS        = "err_tls"
	statusErrTimeout    = "err_timeout"
	statusErrConnect       = "err_connect"
	statusErrInvalidServer = "err_invalid_server"
	statusErrLocalRules    = "err_local_rules"
	statusErrEmptyRoutes   = "err_empty_routes"
)

// RoutePlan 表示由服务端与本地 PAC 规则融合后生成的 Android VPN 路由方案。
// RoutePlan holds the Android VPN routing plan merged from server and local PAC rules.
type RoutePlan struct {
	Routes     string
	EnableDns  bool
	DnsServer  string
	FakeIpCidr string
	StatusCode string
}

// StatusCallback 向 Android 壳层回传隧道运行状态与诊断码。
// StatusCallback reports tunnel runtime state and diagnostic codes to the Android shell.
type StatusCallback interface {
	OnStateChanged(running bool, message string)
}

type preparedSession struct {
	cfg     tunnel.ClientConfig
	matcher *pacMatcher
	fakeIPs *fakeIPPool
}

var (
	engineMu       sync.Mutex
	pendingSession *preparedSession
	activeEngine   *tunnelEngine
)

// PreparePlan 连接服务端拉取 PAC 并融合本地规则，计算最终路由表；任何校验或连接失败均通过 StatusCode 返回。
// PreparePlan fetches server PAC, merges local rules, and computes the route plan, returning any failure via StatusCode.
func PreparePlan(serverAddr string, token string, tlsVerify bool, localRules string) *RoutePlan {
	normalizedAddr, err := normalizeServerAddr(serverAddr)
	if err != nil {
		log.Printf("prepare plan invalid server address: %v", err)
		return &RoutePlan{StatusCode: statusErrInvalidServer}
	}

	localPAC, err := parseLocalRules(localRules)
	if err != nil {
		log.Printf("prepare plan invalid local rules: %v", err)
		return &RoutePlan{StatusCode: statusErrLocalRules}
	}

	cfg := tunnel.ClientConfig{
		ServerAddr: normalizedAddr,
		Token:      token,
		TLSVerify:  tlsVerify,
	}

	serverPAC, err := tunnel.FetchServerPAC(cfg)
	if err != nil {
		code := classifyStatusCode(err)
		log.Printf("prepare plan fetch server PAC failed %s (%s): %v", normalizedAddr, code, err)
		return &RoutePlan{StatusCode: code}
	}

	matcher := newPACMatcher(localPAC, serverPAC)
	routes := computeIPv4Routes(localPAC, serverPAC, normalizedAddr, matcher.defaultProxy)
	enableDNS := matcher.needsDNS()

	if len(routes) == 0 && !enableDNS {
		log.Printf("prepare plan rejected: no routes or domain rules configured")
		return &RoutePlan{StatusCode: statusErrEmptyRoutes}
	}

	var pool *fakeIPPool
	if enableDNS {
		pool = newFakeIPPool()
	}

	engineMu.Lock()
	pendingSession = &preparedSession{
		cfg:     cfg,
		matcher: matcher,
		fakeIPs: pool,
	}
	engineMu.Unlock()

	log.Printf("prepare plan ready: server=%s routes=%d enable_dns=%t", normalizedAddr, len(routes), enableDNS)
	return &RoutePlan{
		Routes:     strings.Join(routes, ","),
		EnableDns:  enableDNS,
		DnsServer:  virtualDNSIP,
		FakeIpCidr: fakeIPCIDR,
	}
}

// Start 接管 tunFD 并依据 PreparePlan 生成的方案启动 gVisor netstack 与 S5Tunnel 转发循环。
// Start takes ownership of tunFD and starts gVisor netstack and S5Tunnel forwarding using the prepared plan.
func Start(tunFD int32, mtu int32, upstreamDNS string, callback StatusCallback) error {
	fd := int(tunFD)
	if fd < 0 {
		return errors.New("invalid tunFD")
	}

	engineMu.Lock()
	session := pendingSession
	pendingSession = nil
	engineMu.Unlock()

	if session == nil {
		closeRawFD(fd)
		return errors.New("missing prepared route plan")
	}

	if mtu <= 0 {
		mtu = defaultMTU
	}

	linkEP, closeFD, err := newTunLinkEndpoint(fd, uint32(mtu))
	if err != nil {
		return fmt.Errorf("create tun endpoint failed: %w", err)
	}

	engineMu.Lock()
	previousEngine := activeEngine
	activeEngine = nil
	engineMu.Unlock()
	if previousEngine != nil {
		previousEngine.close()
	}

	engine, err := newTunnelEngine(linkEP, closeFD, session, upstreamDNS, callback)
	if err != nil {
		closeFD()
		return err
	}

	engineMu.Lock()
	activeEngine = engine
	engineMu.Unlock()

	log.Printf("s5core started: server=%s mtu=%d tls_verify=%t dns=%t",
		session.cfg.ServerAddr, mtu, session.cfg.TLSVerify, engine.dns != nil)
	engine.reportTunnelStatus(nil)
	return nil
}

// UpdateUpstreamDns 热更新运行中 DNS 分流器的物理网络上游 DNS 地址列表。
// UpdateUpstreamDns updates the active DNS resolver upstream servers on network changes.
func UpdateUpstreamDns(upstreamDNS string) {
	engineMu.Lock()
	engine := activeEngine
	engineMu.Unlock()

	if engine != nil && engine.dns != nil {
		engine.dns.setUpstreams(upstreamDNS)
	}
}

// Stop 幂等关闭当前活跃的 netstack、活跃连接及底层 TUN 文件描述符。
// Stop idempotently shuts down the active netstack, active connections, and underlying TUN file descriptor.
func Stop() {
	engineMu.Lock()
	engine := activeEngine
	activeEngine = nil
	pendingSession = nil
	engineMu.Unlock()

	if engine == nil {
		return
	}

	engine.close()
	log.Printf("s5core stopped")
	notifyState(engine.callback, false, "")
}

func IsRunning() bool {
	engineMu.Lock()
	running := activeEngine != nil
	engineMu.Unlock()
	return running
}

func Version() string {
	return tunnel.Version()
}

type tunnelEngine struct {
	netStack *stack.Stack
	linkEP   stack.LinkEndpoint
	closeFD  func()
	cfg      tunnel.ClientConfig
	callback StatusCallback
	fakeIPs  *fakeIPPool
	dns      *dnsResolver

	mu          sync.Mutex
	stopped     bool
	lastStatus  string
	activeConns map[net.Conn]struct{}
	closeOnce   sync.Once
}

func newTunnelEngine(
	linkEP stack.LinkEndpoint,
	closeFD func(),
	session *preparedSession,
	upstreamDNS string,
	callback StatusCallback,
) (*tunnelEngine, error) {
	if linkEP == nil {
		return nil, errors.New("link endpoint cannot be nil")
	}
	if closeFD == nil {
		closeFD = func() {}
	}

	transportProtocols := []stack.TransportProtocolFactory{tcp.NewProtocol}
	if session.fakeIPs != nil {
		transportProtocols = append(transportProtocols, udp.NewProtocol)
	}

	netStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: transportProtocols,
	})

	moderateOpt := tcpip.TCPModerateReceiveBufferOption(true)
	if tcpipErr := netStack.SetTransportProtocolOption(tcp.ProtocolNumber, &moderateOpt); tcpipErr != nil {
		netStack.Close()
		return nil, fmt.Errorf("enable tcp moderate receive buffer failed: %s", tcpipErr)
	}
	sackOpt := tcpip.TCPSACKEnabled(true)
	if tcpipErr := netStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); tcpipErr != nil {
		netStack.Close()
		return nil, fmt.Errorf("enable tcp sack failed: %s", tcpipErr)
	}

	if tcpipErr := netStack.CreateNIC(nicID, linkEP); tcpipErr != nil {
		netStack.Close()
		return nil, fmt.Errorf("create nic failed: %s", tcpipErr)
	}
	if tcpipErr := netStack.SetPromiscuousMode(nicID, true); tcpipErr != nil {
		netStack.Close()
		return nil, fmt.Errorf("enable promiscuous mode failed: %s", tcpipErr)
	}
	if tcpipErr := netStack.SetSpoofing(nicID, true); tcpipErr != nil {
		netStack.Close()
		return nil, fmt.Errorf("enable spoofing failed: %s", tcpipErr)
	}

	netStack.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	})

	engine := &tunnelEngine{
		netStack:    netStack,
		linkEP:      linkEP,
		closeFD:     closeFD,
		cfg:         session.cfg,
		callback:    callback,
		fakeIPs:     session.fakeIPs,
		activeConns: make(map[net.Conn]struct{}),
	}
	engine.cfg.OnTunnelStatus = engine.reportTunnelStatus

	tcpForwarder := tcp.NewForwarder(netStack, 0, maxInFlightTCP, engine.handleTCPForwarderRequest)
	netStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)

	if session.fakeIPs != nil {
		engine.dns = newDNSResolver(upstreamDNS, session.matcher, session.fakeIPs)
		udpForwarder := udp.NewForwarder(netStack, engine.handleUDPForwarderRequest)
		netStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	}

	return engine, nil
}

func (e *tunnelEngine) handleTCPForwarderRequest(request *tcp.ForwarderRequest) {
	if e.isStopped() {
		request.Complete(true)
		return
	}

	id := request.ID()
	targetHost := id.LocalAddress.String()
	if e.fakeIPs != nil {
		ip4 := id.LocalAddress.As4()
		if domain, ok := e.fakeIPs.lookup(ip4); ok {
			targetHost = domain
		}
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(int(id.LocalPort)))

	var waitQueue waiter.Queue
	endpoint, tcpipErr := request.CreateEndpoint(&waitQueue)
	if tcpipErr != nil {
		log.Printf("create tcp endpoint failed for %s: %s", target, tcpipErr)
		request.Complete(true)
		return
	}
	request.Complete(false)

	conn := gonet.NewTCPConn(&waitQueue, endpoint)
	if !e.trackConn(conn) {
		_ = conn.Close()
		return
	}

	go func() {
		defer e.untrackConn(conn)
		defer conn.Close()
		tunnel.ForwardTarget(conn, target, e.cfg)
	}()
}

func (e *tunnelEngine) trackConn(conn net.Conn) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped {
		return false
	}
	e.activeConns[conn] = struct{}{}
	return true
}

func (e *tunnelEngine) untrackConn(conn net.Conn) {
	e.mu.Lock()
	delete(e.activeConns, conn)
	e.mu.Unlock()
}

func (e *tunnelEngine) isStopped() bool {
	e.mu.Lock()
	stopped := e.stopped
	e.mu.Unlock()
	return stopped
}

func (e *tunnelEngine) reportTunnelStatus(err error) {
	code := classifyStatusCode(err)

	e.mu.Lock()
	if e.stopped || e.lastStatus == code {
		e.mu.Unlock()
		return
	}
	e.lastStatus = code
	e.mu.Unlock()

	notifyState(e.callback, true, code)
}

func (e *tunnelEngine) close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.stopped = true
		conns := make([]net.Conn, 0, len(e.activeConns))
		for conn := range e.activeConns {
			conns = append(conns, conn)
		}
		e.activeConns = make(map[net.Conn]struct{})
		e.mu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}

		e.linkEP.Attach(nil)
		e.linkEP.Close()
		e.netStack.Close()
		e.linkEP.Wait()
		e.netStack.Wait()
		e.closeFD()
	})
}

func normalizeServerAddr(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", errors.New("serverAddr cannot be empty")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("invalid serverAddr: %s", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid server port: %s", portStr)
	}
	return net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)), nil
}

func classifyStatusCode(err error) string {
	switch tunnel.ClassifyTunnelError(err) {
	case tunnel.TunnelStatusOK:
		return statusOK
	case tunnel.TunnelErrAuth:
		return statusErrAuth
	case tunnel.TunnelErrCert:
		return statusErrCert
	case tunnel.TunnelErrTLSHandshake:
		return statusErrTLS
	case tunnel.TunnelErrTimeout:
		return statusErrTimeout
	default:
		return statusErrConnect
	}
}

func notifyState(callback StatusCallback, running bool, message string) {
	if callback != nil {
		callback.OnStateChanged(running, message)
	}
}
