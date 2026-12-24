// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package qxcore

import (
	"bufio"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RuleKind 兼容圈 X / 小火箭 / Clash 规则类型
type RuleKind string

const (
	RuleDomain        RuleKind = "DOMAIN"
	RuleDomainSuffix  RuleKind = "DOMAIN-SUFFIX"
	RuleDomainKeyword RuleKind = "DOMAIN-KEYWORD"
	RuleIPCIDR        RuleKind = "IP-CIDR"
	RuleUserAgent     RuleKind = "USER-AGENT"
	RuleFinal         RuleKind = "FINAL"
)

// RouteRule 统一分流规则结构，Target 可指向 DIRECT / REJECT / 节点名 / 策略组名
type RouteRule struct {
	Kind   RuleKind
	Value  string
	Prefix netip.Prefix
	Target string
}

// RuleEngine 支持加载社区 .list 规则集并进行多维度匹配
type RuleEngine struct {
	mu       sync.RWMutex
	exact    map[string]string
	suffixes []RouteRule
	keywords []RouteRule
	cidrs    []RouteRule
	uas      []RouteRule
	final    string
}

// NewRuleEngine 创建分流规则引擎，默认兜底策略为 PROXY
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		exact: make(map[string]string),
		final: "PROXY",
	}
}

// LoadList 解析圈 X / Clash 风格规则文本（支持 # 或 // 注释）
func (r *RuleEngine) LoadList(content string, overrideTarget string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	added := 0
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		kind := RuleKind(strings.ToUpper(strings.TrimSpace(parts[0])))
		val := strings.TrimSpace(parts[1])
		target := overrideTarget
		if target == "" && len(parts) >= 3 {
			target = strings.TrimSpace(parts[2])
		}
		if target == "" {
			target = "PROXY"
		}

		switch kind {
		case RuleDomain, "HOST", "FULL":
			r.exact[strings.ToLower(val)] = target
			added++
		case RuleDomainSuffix, "HOST-SUFFIX", "SUFFIX":
			r.suffixes = append(r.suffixes, RouteRule{Kind: RuleDomainSuffix, Value: strings.ToLower(strings.TrimPrefix(val, ".")), Target: target})
			added++
		case RuleDomainKeyword, "HOST-KEYWORD", "KEYWORD":
			r.keywords = append(r.keywords, RouteRule{Kind: RuleDomainKeyword, Value: strings.ToLower(val), Target: target})
			added++
		case RuleIPCIDR, "IP-CIDR6":
			if p, err := netip.ParsePrefix(val); err == nil {
				r.cidrs = append(r.cidrs, RouteRule{Kind: RuleIPCIDR, Prefix: p, Target: target})
				added++
			}
		case RuleUserAgent:
			r.uas = append(r.uas, RouteRule{Kind: RuleUserAgent, Value: strings.ToLower(val), Target: target})
			added++
		case RuleFinal, "MATCH":
			r.final = val
			added++
		}
	}
	return added
}

// Match 按优先级匹配请求：DOMAIN -> DOMAIN-SUFFIX -> DOMAIN-KEYWORD -> USER-AGENT -> IP-CIDR -> FINAL
func (r *RuleEngine) Match(domain string, ip netip.Addr, userAgent string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if d != "" {
		if t, ok := r.exact[d]; ok {
			return t
		}
		for _, s := range r.suffixes {
			if d == s.Value || strings.HasSuffix(d, "."+s.Value) {
				return s.Target
			}
		}
		for _, k := range r.keywords {
			if strings.Contains(d, k.Value) {
				return k.Target
			}
		}
	}
	if userAgent != "" {
		ua := strings.ToLower(userAgent)
		for _, u := range r.uas {
			if strings.Contains(ua, u.Value) {
				return u.Target
			}
		}
	}
	if ip.IsValid() {
		for _, c := range r.cidrs {
			if c.Prefix.Contains(ip) {
				return c.Target
			}
		}
	}
	return r.final
}

// NodeSpec 统一节点描述，兼容 tsubasa 与 VLESS / Hysteria2 / Trojan / SS 订阅解析
type NodeSpec struct {
	Name      string
	Protocol  string // tsubasa | vless | hysteria2 | trojan | ss
	Server    string
	Port      string
	Password  string // 或 UUID
	SNI       string
	Transport string
	RawURI    string
	LatencyMS int64
	Alive     bool
}

// ParseNodeURI 解析单条多协议节点链接
func ParseNodeURI(raw string) (NodeSpec, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return NodeSpec{}, err
	}
	proto := strings.ToLower(u.Scheme)
	if proto == "hy2" {
		proto = "hysteria2"
	}
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	pw := u.User.Username()
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	return NodeSpec{
		Name:      name,
		Protocol:  proto,
		Server:    u.Hostname(),
		Port:      u.Port(),
		Password:  pw,
		SNI:       sni,
		Transport: q.Get("type"),
		RawURI:    raw,
		Alive:     true,
	}, nil
}

// GroupType Clash 风格策略组类型
type GroupType string

const (
	GroupSelect      GroupType = "select"
	GroupURLTest     GroupType = "url-test"
	GroupFallback    GroupType = "fallback"
	GroupLoadBalance GroupType = "load-balance"
)

// PolicyGroup 实现多节点策略组调度
type PolicyGroup struct {
	Name     string
	Type     GroupType
	Members  []string
	mu       sync.RWMutex
	selected string
	stats    map[string]*NodeSpec
	rrIndex  atomic.Uint64
}

// NewPolicyGroup 创建策略组
func NewPolicyGroup(name string, gtype GroupType, members []string) *PolicyGroup {
	sel := ""
	if len(members) > 0 {
		sel = members[0]
	}
	return &PolicyGroup{
		Name:     name,
		Type:     gtype,
		Members:  members,
		selected: sel,
		stats:    make(map[string]*NodeSpec),
	}
}

// UpdateLatency 更新某节点测速结果，并驱动 url-test / fallback 自动切换
func (g *PolicyGroup) UpdateLatency(nodeName string, rtt time.Duration, alive bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats[nodeName] = &NodeSpec{
		Name:      nodeName,
		LatencyMS: rtt.Milliseconds(),
		Alive:     alive,
	}
	if g.Type == GroupURLTest {
		best := ""
		var bestRTT int64 = 1<<62 - 1
		for _, m := range g.Members {
			if st, ok := g.stats[m]; ok && st.Alive && st.LatencyMS < bestRTT {
				bestRTT = st.LatencyMS
				best = m
			}
		}
		if best != "" {
			g.selected = best
		}
	} else if g.Type == GroupFallback {
		for _, m := range g.Members {
			if st, ok := g.stats[m]; !ok || st.Alive {
				g.selected = m
				break
			}
		}
	}
}

// Select 手动切换 select 策略组节点
func (g *PolicyGroup) Select(nodeName string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, m := range g.Members {
		if m == nodeName {
			g.selected = nodeName
			return true
		}
	}
	return false
}

// Pick 返回当前应当路由到的目标节点名
func (g *PolicyGroup) Pick() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.Type == GroupLoadBalance && len(g.Members) > 0 {
		idx := g.rrIndex.Add(1) - 1
		return g.Members[idx%uint64(len(g.Members))]
	}
	return g.selected
}
