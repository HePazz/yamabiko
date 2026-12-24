// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package qxcore

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
)

// FakeIPPool 实现 Clash 风格的 198.18.0.0/15 有界 Fake-IP 映射池（默认上限 4096 控内存）
type FakeIPPool struct {
	mu       sync.Mutex
	maxItems int
	nextHost uint32
	baseIP   uint32
	lru      *list.List
	domToIP  map[string]*list.Element
	ipToDom  map[netip.Addr]string
}

type fakeIPEntry struct {
	domain string
	ip     netip.Addr
}

// NewFakeIPPool 初始化 Fake-IP 池
func NewFakeIPPool(maxItems int) *FakeIPPool {
	if maxItems <= 0 {
		maxItems = 4096
	}
	base := netip.MustParseAddr("198.18.0.10").As4()
	return &FakeIPPool{
		maxItems: maxItems,
		baseIP:   binary.BigEndian.Uint32(base[:]),
		lru:      list.New(),
		domToIP:  make(map[string]*list.Element),
		ipToDom:  make(map[netip.Addr]string),
	}
}

// Assign 为域名分配或复用虚拟 IP
func (p *FakeIPPool) Assign(domain string) netip.Addr {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	p.mu.Lock()
	defer p.mu.Unlock()

	if elem, ok := p.domToIP[d]; ok {
		p.lru.MoveToFront(elem)
		return elem.Value.(*fakeIPEntry).ip
	}

	p.nextHost++
	// 在 198.18.0.0/15 (131072 地址) 空间内循环分配
	offset := p.nextHost % 130000
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], p.baseIP+offset)
	ip := netip.AddrFrom4(b)

	// 若淘汰旧条目
	for p.lru.Len() >= p.maxItems {
		tail := p.lru.Back()
		if tail == nil {
			break
		}
		p.lru.Remove(tail)
		old := tail.Value.(*fakeIPEntry)
		delete(p.domToIP, old.domain)
		delete(p.ipToDom, old.ip)
	}

	elem := p.lru.PushFront(&fakeIPEntry{domain: d, ip: ip})
	p.domToIP[d] = elem
	p.ipToDom[ip] = d
	return ip
}

// LookupDomain 根据 Fake-IP 反查原始域名
func (p *FakeIPPool) LookupDomain(ip netip.Addr) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d, ok := p.ipToDom[ip]
	return d, ok
}
