// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package qxcore

import (
	"net/netip"
	"regexp"
	"testing"
	"time"
)

func TestMemGuardCeiling(t *testing.T) {
	g := NewMemGuard(45)
	snap := g.Snapshot()
	if snap.CeilingBytes != 45<<20 {
		t.Fatalf("expected 45MB ceiling, got %d", snap.CeilingBytes)
	}
	if !g.AllowMITM() {
		t.Fatalf("expected MITM allowed under normal test memory")
	}
	if g.AllowBodyBuffer(1024 * 1024) {
		t.Fatalf("expected >512KB body buffer rejected")
	}
}

func TestMITMCertAndHostname(t *testing.T) {
	g := NewMemGuard(45)
	m, err := NewMITMEngine(MITMConfig{
		Enabled:   true,
		Hostnames: []string{"*.example.com", "api.test.local"},
	}, g)
	if err != nil {
		t.Fatalf("NewMITMEngine failed: %v", err)
	}
	if !m.MatchHostname("sub.example.com") || !m.MatchHostname("api.test.local") {
		t.Fatalf("expected whitelist match")
	}
	if m.MatchHostname("other.org") {
		t.Fatalf("unexpected match on non-whitelisted domain")
	}
	cert, err := m.GetOrIssueCert("sub.example.com")
	if err != nil || cert == nil {
		t.Fatalf("GetOrIssueCert failed: %v", err)
	}
	if len(m.ExportCAPEM()) == 0 {
		t.Fatalf("expected non-empty CA PEM")
	}
}

func TestRuleEngineAndPolicyGroups(t *testing.T) {
	re := NewRuleEngine()
	count := re.LoadList(`
# 圈 X 规则测试
DOMAIN,ads.example.com,REJECT
DOMAIN-SUFFIX,openai.com,AI-Group
DOMAIN-KEYWORD,google,Proxy
IP-CIDR,192.168.0.0/16,DIRECT
FINAL,DIRECT
`, "")
	if count != 5 {
		t.Fatalf("expected 5 rules loaded, got %d", count)
	}
	if got := re.Match("ads.example.com", netip.Addr{}, ""); got != "REJECT" {
		t.Fatalf("expected REJECT, got %s", got)
	}
	if got := re.Match("api.openai.com", netip.Addr{}, ""); got != "AI-Group" {
		t.Fatalf("expected AI-Group, got %s", got)
	}
	if got := re.Match("", netip.MustParseAddr("192.168.1.5"), ""); got != "DIRECT" {
		t.Fatalf("expected DIRECT, got %s", got)
	}

	pg := NewPolicyGroup("AI-Group", GroupURLTest, []string{"us-1", "us-2"})
	pg.UpdateLatency("us-1", 180*time.Millisecond, true)
	pg.UpdateLatency("us-2", 45*time.Millisecond, true)
	if pg.Pick() != "us-2" {
		t.Fatalf("expected url-test to pick us-2, got %s", pg.Pick())
	}
}

func TestNodeURIAndFakeIP(t *testing.T) {
	n1, err := ParseNodeURI("vless://uuid-1234@1.2.3.4:443?sni=example.com&type=ws#US-Node")
	if err != nil || n1.Protocol != "vless" || n1.Name != "US-Node" {
		t.Fatalf("failed to parse vless URI: %+v, err=%v", n1, err)
	}
	n2, err := ParseNodeURI("hy2://pw@5.6.7.8:8443?sni=hy.example.com#HK-HY2")
	if err != nil || n2.Protocol != "hysteria2" || n2.Name != "HK-HY2" {
		t.Fatalf("failed to parse hy2 URI: %+v, err=%v", n2, err)
	}

	pool := NewFakeIPPool(128)
	ip := pool.Assign("api.openai.com")
	if !ip.IsValid() {
		t.Fatalf("expected valid fake ip")
	}
	if dom, ok := pool.LookupDomain(ip); !ok || dom != "api.openai.com" {
		t.Fatalf("expected reverse lookup api.openai.com, got %q (%v)", dom, ok)
	}
	_ = regexp.MustCompile("test")
}
