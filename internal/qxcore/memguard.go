// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package qxcore

import (
	"runtime"
	"runtime/debug"
	"sync/atomic"
)

const (
	// DefaultHardCeilingBytes iOS NetworkExtension 内存硬红线为 50MB，默认守卫上限控制在 45MB
	DefaultHardCeilingBytes int64 = 45 << 20
	// DefaultSoftWarnBytes 超过 38MB 时进入高压降级模式（触发 GC 并跳过大响应体缓存）
	DefaultSoftWarnBytes uint64 = 38 << 20
	// DefaultBypassMITMBytes 超过 42MB 时强制暂停新 MITM 解密，直接透明转发以防 OOM
	DefaultBypassMITMBytes uint64 = 42 << 20
)

// MemStatsSnapshot 当前内存状态快照，可供控制面 /status 或 iOS 面板展示
type MemStatsSnapshot struct {
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapInuseBytes uint64 `json:"heap_inuse_bytes"`
	SysBytes       uint64 `json:"sys_bytes"`
	CeilingBytes   int64  `json:"ceiling_bytes"`
	PressureLevel  string `json:"pressure_level"` // normal | high | critical
}

// MemGuard 严格控制 iOS / 桌面端内存上限（默认 45MB）
type MemGuard struct {
	ceilingBytes    int64
	softWarnBytes   uint64
	bypassMITMBytes uint64
	mitmBypassed    atomic.Bool
}

// NewMemGuard 初始化内存守卫并向 Go 运行时注入 SetMemoryLimit
func NewMemGuard(ceilingMB int64) *MemGuard {
	ceiling := DefaultHardCeilingBytes
	if ceilingMB > 0 {
		ceiling = ceilingMB << 20
	}
	// 注入 Go 运行时软内存上限，促使 GC 在接近上限前主动回收
	debug.SetMemoryLimit(ceiling)
	// 适当收紧 GC 触发百分比，减少峰值抖动（默认 100，iOS 场景降至 50）
	debug.SetGCPercent(50)

	soft := uint64(float64(ceiling) * 0.84)   // ~38MB @ 45MB
	bypass := uint64(float64(ceiling) * 0.93) // ~42MB @ 45MB
	return &MemGuard{
		ceilingBytes:    ceiling,
		softWarnBytes:   soft,
		bypassMITMBytes: bypass,
	}
}

// AllowMITM 判断当前内存水位是否允许开启新的 MITM TLS 解密
func (g *MemGuard) AllowMITM() bool {
	if g == nil {
		return true
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	inuse := ms.HeapInuse + ms.StackInuse
	if inuse >= g.bypassMITMBytes {
		runtime.GC()
		runtime.ReadMemStats(&ms)
		inuse = ms.HeapInuse + ms.StackInuse
		if inuse >= g.bypassMITMBytes {
			g.mitmBypassed.Store(true)
			return false
		}
	}
	g.mitmBypassed.Store(false)
	return true
}

// AllowBodyBuffer 判断当前是否允许在内存中缓冲 HTTP Body（用于 Rewrite 替换）
func (g *MemGuard) AllowBodyBuffer(expectedSize int64) bool {
	if g == nil {
		return expectedSize <= 512<<10
	}
	if expectedSize > 512<<10 {
		return false
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	inuse := ms.HeapInuse + ms.StackInuse
	if inuse >= g.softWarnBytes {
		runtime.GC()
		return false
	}
	return true
}

// Snapshot 返回实时内存水位报告
func (g *MemGuard) Snapshot() MemStatsSnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	inuse := ms.HeapInuse + ms.StackInuse
	level := "normal"
	if g != nil {
		if inuse >= g.bypassMITMBytes {
			level = "critical"
		} else if inuse >= g.softWarnBytes {
			level = "high"
		}
	}
	var ceiling int64 = DefaultHardCeilingBytes
	if g != nil {
		ceiling = g.ceilingBytes
	}
	return MemStatsSnapshot{
		HeapAllocBytes: ms.HeapAlloc,
		HeapInuseBytes: inuse,
		SysBytes:       ms.Sys,
		CeilingBytes:   ceiling,
		PressureLevel:  level,
	}
}
