package s5core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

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
	minProbeInterval = 10 * time.Second
	maxProbeInterval = 24 * time.Hour

	statusOK               = "ok"
	statusErrAuth          = "err_auth"
	statusErrCert          = "err_cert"
	statusErrTLS           = "err_tls"
	statusErrTimeout       = "err_timeout"
	statusErrConnect       = "err_connect"
	statusErrInvalidServer = "err_invalid_server"
	statusErrInvalidConfig = "err_invalid_config"
	statusErrLocalRules    = "err_local_rules"
	statusErrEmptyRoutes   = "err_empty_routes"
)

// RoutePlan 表示由服务端与本地 PAC 规则融合后生成的 Android VPN 路由方案。
// RoutePlan holds the Android VPN routing plan merged from server and local PAC rules.
type RoutePlan struct {
	Routes      string
	EnableDns   bool
	DnsServer   string
	FakeIpCidr  string
	StatusCode  string
	ServersJson string
}

// StatusCallback 向 Android 壳层回传隧道运行状态、诊断码与各服务端状态快照 JSON。
// StatusCallback reports tunnel runtime state, diagnostic code, and server status snapshot JSON to the Android shell.
type StatusCallback interface {
	OnStateChanged(running bool, statusCode string, serversJson string)
}

type prepareConfigInput struct {
	Servers       []serverConfigInput `json:"servers"`
	LocalRules    string              `json:"local_rules"`
	FailThreshold int                 `json:"fail_threshold"`
	ProbeInterval string              `json:"probe_interval"`
}

type serverConfigInput struct {
	Name       string `json:"name"`
	ServerAddr string `json:"server_addr"`
	ServerPort int    `json:"server_port"`
	ServerSNI  string `json:"server_sni"`
	Token      string `json:"token"`
	TLSVerify  bool   `json:"tls_verify"`
	Priority   int    `json:"priority"`
}

type serverStatusJSON struct {
	Name       string `json:"name"`
	ServerAddr string `json:"server_addr"`
	Alive      bool   `json:"alive"`
	Probed     bool   `json:"probed"`
	ErrorCode  string `json:"error_code,omitempty"`
}

type preparedSession struct {
	cfg           tunnel.ClientConfig
	manager       *tunnel.ServerManager
	initialOrder  []string
	deadAtStartup map[string]tunnel.ServerStatus
	matcher       *pacMatcher
	fakeIPs       *fakeIPPool
}

var (
	engineMu       sync.Mutex
	pendingSession *preparedSession
	activeEngine   *tunnelEngine
)

// PreparePlan 并发探测全部服务端 PAC 并融合本地规则，计算最终路由表；任何校验或连接失败均通过 StatusCode 返回。
// PreparePlan probes all servers' PAC concurrently, merges local rules, and computes the route plan, returning any failure via StatusCode.
func PreparePlan(configJSON string) *RoutePlan {
	var input prepareConfigInput
	if err := json.Unmarshal([]byte(configJSON), &input); err != nil {
		log.Printf("prepare plan invalid config json: %v", err)
		return &RoutePlan{StatusCode: statusErrInvalidConfig}
	}
	if len(input.Servers) == 0 {
		log.Printf("prepare plan rejected: empty server list")
		return &RoutePlan{StatusCode: statusErrInvalidServer}
	}

	profiles := make([]tunnel.ServerProfile, 0, len(input.Servers))
	seenNames := make(map[string]struct{}, len(input.Servers))
	for index, server := range input.Servers {
		name := strings.TrimSpace(server.Name)
		if name == "" || strings.ContainsAny(name, "/[] \t\r\n") {
			log.Printf("prepare plan invalid server name %q", server.Name)
			return &RoutePlan{StatusCode: statusErrInvalidServer}
		}
		if _, exists := seenNames[name]; exists {
			log.Printf("prepare plan duplicate server name %q", name)
			return &RoutePlan{StatusCode: statusErrInvalidServer}
		}
		seenNames[name] = struct{}{}

		normalizedAddr, err := normalizeServerEndpoint(server.ServerAddr, server.ServerPort)
		if err != nil {
			log.Printf("prepare plan invalid server endpoint [%s]: %v", name, err)
			return &RoutePlan{StatusCode: statusErrInvalidServer}
		}
		var normalizedSNI string
		if strings.TrimSpace(server.ServerSNI) != "" {
			normalizedSNI, err = tunnel.NormalizeExactSNI(server.ServerSNI)
			if err != nil {
				log.Printf("prepare plan invalid server_sni [%s]: %v", name, err)
				return &RoutePlan{StatusCode: statusErrInvalidServer}
			}
		}
		profiles = append(profiles, tunnel.ServerProfile{
			Name:       name,
			ServerAddr: normalizedAddr,
			ServerSNI:  normalizedSNI,
			Token:      server.Token,
			TLSVerify:  server.TLSVerify,
			Priority:   server.Priority,
			Order:      index,
		})
	}

	failThreshold := input.FailThreshold
	if failThreshold <= 0 {
		failThreshold = tunnel.DefaultFailThreshold
	}
	probeInterval, err := parseProbeInterval(input.ProbeInterval)
	if err != nil {
		log.Printf("prepare plan invalid probe_interval %q: %v", input.ProbeInterval, err)
		return &RoutePlan{StatusCode: statusErrInvalidConfig}
	}

	localPAC, err := parseLocalRules(input.LocalRules)
	if err != nil {
		log.Printf("prepare plan invalid local rules: %v", err)
		return &RoutePlan{StatusCode: statusErrLocalRules}
	}

	probeManager := tunnel.NewServerManager(profiles, "", failThreshold, probeInterval)
	probeManager.SetLocalPACRules(localPAC)
	probeManager.ProbeAll()

	initialStatuses := probeManager.ServerStatuses()
	if countOnlineServers(initialStatuses) == 0 {
		code := firstErrorStatusCode(initialStatuses)
		log.Printf("prepare plan failed: all servers unreachable (%s)", code)
		return &RoutePlan{
			StatusCode:  code,
			ServersJson: marshalServerStatuses(initialStatuses),
		}
	}

	initialOrder := make([]string, 0, len(initialStatuses))
	aliveProfiles := make([]tunnel.ServerProfile, 0, len(initialStatuses))
	deadAtStartup := make(map[string]tunnel.ServerStatus)
	for _, status := range initialStatuses {
		initialOrder = append(initialOrder, status.Profile.Name)
		if status.Alive {
			aliveProfiles = append(aliveProfiles, status.Profile)
		} else {
			deadAtStartup[status.Profile.Name] = status
		}
	}

	runtimeManager := probeManager
	if len(deadAtStartup) > 0 {
		runtimeManager = tunnel.NewServerManager(aliveProfiles, "", failThreshold, probeInterval)
		runtimeManager.SetLocalPACRules(localPAC)
		runtimeManager.ProbeAll()
	}

	mergedStatuses := mergeServerStatuses(initialOrder, runtimeManager.ServerStatuses(), deadAtStartup)
	serversJSON := marshalServerStatuses(mergedStatuses)
	if countOnlineServers(runtimeManager.ServerStatuses()) == 0 {
		code := firstErrorStatusCode(runtimeManager.ServerStatuses())
		log.Printf("prepare plan failed: all servers unreachable (%s)", code)
		return &RoutePlan{
			StatusCode:  code,
			ServersJson: serversJSON,
		}
	}

	groups := runtimeManager.AliveServerPACGroups()
	routes := computeIPv4Routes(localPAC, groups, aliveProfiles)
	enableDNS := needsDNS(localPAC, groups)

	if len(routes) == 0 && !enableDNS {
		log.Printf("prepare plan rejected: no routes or domain rules configured")
		return &RoutePlan{
			StatusCode:  statusErrEmptyRoutes,
			ServersJson: serversJSON,
		}
	}

	var pool *fakeIPPool
	if enableDNS {
		pool = newFakeIPPool()
	}

	cfg := tunnel.ClientConfig{
		Manager: runtimeManager,
	}

	engineMu.Lock()
	pendingSession = &preparedSession{
		cfg:           cfg,
		manager:       runtimeManager,
		initialOrder:  initialOrder,
		deadAtStartup: deadAtStartup,
		matcher:       newPACMatcher(localPAC, groups),
		fakeIPs:       pool,
	}
	engineMu.Unlock()

	log.Printf("prepare plan ready: servers=%d routes=%d enable_dns=%t", len(profiles), len(routes), enableDNS)
	return &RoutePlan{
		Routes:      strings.Join(routes, ","),
		EnableDns:   enableDNS,
		DnsServer:   virtualDNSIP,
		FakeIpCidr:  fakeIPCIDR,
		ServersJson: serversJSON,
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

	engine.manager.SetOnStateChange(engine.reportManagerState)

	engineMu.Lock()
	activeEngine = engine
	engineMu.Unlock()

	engine.manager.StartProbeLoop(engine.ctx)

	log.Printf("s5core started: servers=%d mtu=%d dns=%t", len(engine.initialOrder), mtu, engine.dns != nil)
	engine.reportManagerState()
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

// GetServerStatusesJson 返回当前运行中所有服务端节点的状态快照 JSON。
// GetServerStatusesJson returns the current runtime status snapshot JSON for all servers.
func GetServerStatusesJson() string {
	engineMu.Lock()
	engine := activeEngine
	engineMu.Unlock()

	if engine == nil || engine.manager == nil {
		return "[]"
	}
	return marshalServerStatuses(mergeServerStatuses(engine.initialOrder, engine.manager.ServerStatuses(), engine.deadAtStartup))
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
	notifyState(engine.callback, false, "", "[]")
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
	cfg           tunnel.ClientConfig
	manager       *tunnel.ServerManager
	initialOrder  []string
	deadAtStartup map[string]tunnel.ServerStatus
	callback      StatusCallback
	matcher       *pacMatcher
	fakeIPs       *fakeIPPool
	dns      *dnsResolver
	ctx      context.Context
	cancel   context.CancelFunc

	mu              sync.Mutex
	stopped         bool
	lastStatus      string
	lastServersJSON string
	activeConns     map[net.Conn]struct{}
	closeOnce       sync.Once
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

	netStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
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

	ctx, cancel := context.WithCancel(context.Background())
	engine := &tunnelEngine{
		netStack:    netStack,
		linkEP:      linkEP,
		closeFD:     closeFD,
		cfg:           session.cfg,
		manager:       session.manager,
		initialOrder:  session.initialOrder,
		deadAtStartup: session.deadAtStartup,
		callback:      callback,
		matcher:       session.matcher,
		fakeIPs:     session.fakeIPs,
		ctx:         ctx,
		cancel:      cancel,
		activeConns: make(map[net.Conn]struct{}),
	}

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
		tunnel.ForwardRedirTarget(conn, target, e.cfg)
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

func (e *tunnelEngine) reportManagerState() {
	if e.dns != nil && e.matcher != nil {
		e.matcher.updateServerGroups(e.manager.AliveServerPACGroups())
	}
	runtimeStatuses := e.manager.ServerStatuses()
	mergedStatuses := mergeServerStatuses(e.initialOrder, runtimeStatuses, e.deadAtStartup)
	serversJSON := marshalServerStatuses(mergedStatuses)
	code := statusOK
	if countOnlineServers(runtimeStatuses) == 0 {
		code = firstErrorStatusCode(runtimeStatuses)
	}
	e.publishState(code, serversJSON)
}

func (e *tunnelEngine) publishState(code string, serversJSON string) {
	e.mu.Lock()
	if e.stopped || (e.lastStatus == code && e.lastServersJSON == serversJSON) {
		e.mu.Unlock()
		return
	}
	e.lastStatus = code
	e.lastServersJSON = serversJSON
	e.mu.Unlock()

	notifyState(e.callback, true, code, serversJSON)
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

		e.cancel()
		if e.manager != nil {
			e.manager.SetOnStateChange(nil)
		}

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

func parseProbeInterval(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return tunnel.DefaultProbeInterval, nil
	}
	var interval time.Duration
	if seconds, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if seconds < int64(minProbeInterval/time.Second) || seconds > int64(maxProbeInterval/time.Second) {
			return 0, fmt.Errorf("probe interval must be between %s and %s", minProbeInterval, maxProbeInterval)
		}
		interval = time.Duration(seconds) * time.Second
	} else {
		parsed, err := time.ParseDuration(trimmed)
		if err != nil {
			return 0, err
		}
		interval = parsed
	}
	if interval < minProbeInterval || interval > maxProbeInterval {
		return 0, fmt.Errorf("probe interval must be between %s and %s", minProbeInterval, maxProbeInterval)
	}
	return interval, nil
}

func normalizeServerEndpoint(rawAddr string, serverPort int) (string, error) {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" || strings.ContainsAny(addr, " \t\r\n") {
		return "", errors.New("server_addr cannot be empty or contain whitespace")
	}
	if strings.HasPrefix(addr, "[") {
		if !strings.HasSuffix(addr, "]") {
			return "", fmt.Errorf("invalid server_addr: %s", addr)
		}
		inner := addr[1 : len(addr)-1]
		ip := net.ParseIP(inner)
		if ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("invalid IPv6 server_addr: %s", addr)
		}
		addr = inner
	} else if strings.Contains(addr, ":") {
		ip := net.ParseIP(addr)
		if ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("server_addr should not include port: %s", addr)
		}
	}
	if serverPort < 1 || serverPort > 65535 {
		return "", fmt.Errorf("invalid server_port: %d", serverPort)
	}
	return net.JoinHostPort(addr, strconv.Itoa(serverPort)), nil
}

func mergeServerStatuses(
	order []string,
	runtimeStatuses []tunnel.ServerStatus,
	deadAtStartup map[string]tunnel.ServerStatus,
) []tunnel.ServerStatus {
	if len(deadAtStartup) == 0 {
		return runtimeStatuses
	}
	runtimeByName := make(map[string]tunnel.ServerStatus, len(runtimeStatuses))
	for _, status := range runtimeStatuses {
		runtimeByName[status.Profile.Name] = status
	}
	merged := make([]tunnel.ServerStatus, 0, len(order))
	for _, name := range order {
		if status, ok := runtimeByName[name]; ok {
			merged = append(merged, status)
		} else if status, ok := deadAtStartup[name]; ok {
			merged = append(merged, status)
		}
	}
	return merged
}

func marshalServerStatuses(statuses []tunnel.ServerStatus) string {
	items := make([]serverStatusJSON, 0, len(statuses))
	for _, status := range statuses {
		errorCode := ""
		if status.LastErr != nil {
			errorCode = classifyStatusCode(status.LastErr)
		}
		items = append(items, serverStatusJSON{
			Name:       status.Profile.Name,
			ServerAddr: status.Profile.ServerAddr,
			Alive:      status.Alive,
			Probed:     status.Probed,
			ErrorCode:  errorCode,
		})
	}
	data, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(data)
}

func countOnlineServers(statuses []tunnel.ServerStatus) int {
	onlineCount := 0
	for _, status := range statuses {
		if status.Alive {
			onlineCount++
		}
	}
	return onlineCount
}

func firstErrorStatusCode(statuses []tunnel.ServerStatus) string {
	for _, status := range statuses {
		if status.LastErr != nil {
			return classifyStatusCode(status.LastErr)
		}
	}
	return statusErrConnect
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

func notifyState(callback StatusCallback, running bool, statusCode string, serversJSON string) {
	if callback != nil {
		callback.OnStateChanged(running, statusCode, serversJSON)
	}
}
