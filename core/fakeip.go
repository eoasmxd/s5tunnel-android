package s5core

import (
	"container/list"
	"encoding/binary"
	"sync"
)

const (
	fakeIPCIDR       = "198.18.0.0/15"
	fakeIPStart      = uint32(0xC6120002) // 198.18.0.2
	fakeIPEnd        = uint32(0xC613FFFE) // 198.19.255.254
	maxFakeIPEntries = 4096
)

type fakeIPEntry struct {
	domain string
	ip     [4]byte
}

type fakeIPPool struct {
	mu          sync.Mutex
	nextIP      uint32
	lru         *list.List
	domainNodes map[string]*list.Element
	ipNodes     map[[4]byte]*list.Element
}

func newFakeIPPool() *fakeIPPool {
	return &fakeIPPool{
		nextIP:      fakeIPStart,
		lru:         list.New(),
		domainNodes: make(map[string]*list.Element),
		ipNodes:     make(map[[4]byte]*list.Element),
	}
}

// allocate 为域名分配并缓存一个 198.18.0.0/15 内的 FakeIP，容量满时按 LRU 淘汰。
// allocate assigns and caches a FakeIP in 198.18.0.0/15 for the given domain, evicting the oldest entry on overflow.
func (p *fakeIPPool) allocate(domain string) [4]byte {
	key := normalizeDomain(domain)

	p.mu.Lock()
	defer p.mu.Unlock()

	if node, ok := p.domainNodes[key]; ok {
		p.lru.MoveToFront(node)
		return node.Value.(*fakeIPEntry).ip
	}

	var ipBytes [4]byte
	if p.lru.Len() >= maxFakeIPEntries {
		oldest := p.lru.Back()
		oldEntry := oldest.Value.(*fakeIPEntry)
		delete(p.domainNodes, oldEntry.domain)
		delete(p.ipNodes, oldEntry.ip)
		p.lru.Remove(oldest)
		ipBytes = oldEntry.ip
	} else {
		binary.BigEndian.PutUint32(ipBytes[:], p.nextIP)
		p.nextIP++
		if p.nextIP > fakeIPEnd {
			p.nextIP = fakeIPStart
		}
	}

	entry := &fakeIPEntry{domain: key, ip: ipBytes}
	node := p.lru.PushFront(entry)
	p.domainNodes[key] = node
	p.ipNodes[ipBytes] = node
	return ipBytes
}

func (p *fakeIPPool) lookup(ip [4]byte) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	node, ok := p.ipNodes[ip]
	if !ok {
		return "", false
	}
	p.lru.MoveToFront(node)
	return node.Value.(*fakeIPEntry).domain, true
}

