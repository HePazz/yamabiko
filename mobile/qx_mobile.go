// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mobile

import (
	"encoding/json"
	"net/netip"
	"sync"

	"github.com/AFK-in-RL/yamabiko/internal/qxcore"
	"github.com/AFK-in-RL/yamabiko/internal/yamabiko"
)

var (
	qxMu sync.Mutex
	qxRT *yamabiko.QXRuntime
)

func ensureQXRuntime() *yamabiko.QXRuntime {
	qxMu.Lock()
	defer qxMu.Unlock()
	if qxRT == nil {
		// iOS NetworkExtension 50MB 强杀红线，默认锁定 45MB 上限
		rt, _ := yamabiko.NewQXRuntime(45, qxcore.MITMConfig{
			Enabled:      true,
			MaxCertCache: 64,
			MaxBodyBytes: 512 << 10,
		})
		qxRT = rt
	}
	return qxRT
}

// Enforce45MBCeiling 显式启动或重置 45MB 严格内存守卫（iOS 专用）
func Enforce45MBCeiling() string {
	rt := ensureQXRuntime()
	b, _ := json.Marshal(rt.Guard.Snapshot())
	return string(b)
}

// ExportMITMCACert 导出本地自签 MITM Root CA 证书（PEM 格式），供 iOS 安装信任
func ExportMITMCACert() string {
	rt := ensureQXRuntime()
	return string(rt.MITM.ExportCAPEM())
}

// LoadQXRuleList 加载圈 X / Clash 格式规则文本并返回成功条数
func LoadQXRuleList(content, overrideTarget string) int {
	rt := ensureQXRuntime()
	return rt.Rules.LoadList(content, overrideTarget)
}

// MatchQXRule 按域名、IP 或 User-Agent 匹配分流策略
func MatchQXRule(domain, ipStr, userAgent string) string {
	rt := ensureQXRuntime()
	var ip netip.Addr
	if ipStr != "" {
		ip, _ = netip.ParseAddr(ipStr)
	}
	return rt.Rules.Match(domain, ip, userAgent)
}

// AssignFakeIP 为域名分配 198.18.0.0/15 虚拟 IP
func AssignFakeIP(domain string) string {
	rt := ensureQXRuntime()
	return rt.FakeIP.Assign(domain).String()
}
