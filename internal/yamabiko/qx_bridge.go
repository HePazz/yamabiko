// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"encoding/json"
	"net/http"
	"sync"

	"github.com/AFK-in-RL/yamabiko/internal/qxcore"
)

// QXRuntime 聚合 45MB 内存守卫、MITM 引擎、规则集、策略组与 Fake-IP 池
type QXRuntime struct {
	Guard  *qxcore.MemGuard
	MITM   *qxcore.MITMEngine
	Rules  *qxcore.RuleEngine
	FakeIP *qxcore.FakeIPPool

	mu     sync.RWMutex
	Groups map[string]*qxcore.PolicyGroup
}

// NewQXRuntime 初始化带 45MB 硬上限保护的增强运行时
func NewQXRuntime(ceilingMB int64, mitmCfg qxcore.MITMConfig) (*QXRuntime, error) {
	if ceilingMB <= 0 {
		ceilingMB = 45
	}
	guard := qxcore.NewMemGuard(ceilingMB)
	mitm, err := qxcore.NewMITMEngine(mitmCfg, guard)
	if err != nil {
		return nil, err
	}
	return &QXRuntime{
		Guard:  guard,
		MITM:   mitm,
		Rules:  qxcore.NewRuleEngine(),
		FakeIP: qxcore.NewFakeIPPool(4096),
		Groups: make(map[string]*qxcore.PolicyGroup),
	}, nil
}

// RegisterGroup 注册或更新一个策略组
func (rt *QXRuntime) RegisterGroup(g *qxcore.PolicyGroup) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.Groups[g.Name] = g
}

// ServeHTTP 提供 /qx/mem 实时水位监控与 /qx/ca.pem 根证书导出
func (rt *QXRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/qx/mem":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rt.Guard.Snapshot())
	case "/qx/ca.pem":
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="yamabiko-mitm-ca.pem"`)
		_, _ = w.Write(rt.MITM.ExportCAPEM())
	default:
		http.NotFound(w, r)
	}
}
