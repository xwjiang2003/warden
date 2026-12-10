package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"warden/internal/config"
)

// TestIPv6PolicyOrDefault 钉死策略归一化：空值与非法值必须回退 pass（兼容既有行为）。
func TestIPv6PolicyOrDefault(t *testing.T) {
	cases := []struct {
		in  string
		exp string
	}{
		{"", config.IPv6PolicyPass},
		{"pass", config.IPv6PolicyPass},
		{"challenge", config.IPv6PolicyChallenge},
		{"block", config.IPv6PolicyBlock},
		{"  BLOCK  ", config.IPv6PolicyBlock}, // 大小写与空白不敏感
		{"Challenge", config.IPv6PolicyChallenge},
		{"deny", config.IPv6PolicyPass}, // 非法值回退
		{"allow", config.IPv6PolicyPass},
	}
	for _, c := range cases {
		cfg := config.IPCheckConfig{IPv6Policy: c.in}
		if got := cfg.IPv6PolicyOrDefault(); got != c.exp {
			t.Errorf("IPv6PolicyOrDefault(%q) = %q, want %q", c.in, got, c.exp)
		}
	}
}

// TestIsPublicIPv6 区分「公网 IPv6」与「非公网 / IPv4 / 非法」。
func TestIsPublicIPv6(t *testing.T) {
	cases := []struct {
		ip  string
		exp bool
	}{
		{"2001:db8::1", true},       // 公网（文档保留段，仅用于判定形状）
		{"2408:8207:1800::1", true}, // 公网
		{"::1", false},              // 回环
		{"fe80::1", false},          // 链路本地
		{"fc00::1", false},          // 唯一本地（私有）
		{"ff02::1", false},          // 组播
		{"::", false},               // 未指定
		{"8.8.8.8", false},          // IPv4
		{"::ffff:8.8.8.8", false},   // IPv4-mapped IPv6，按 IPv4 处理
		{"not-an-ip", false},        // 非法
	}
	for _, c := range cases {
		if got := isPublicIPv6(c.ip); got != c.exp {
			t.Errorf("isPublicIPv6(%q) = %v, want %v", c.ip, got, c.exp)
		}
	}
}

// TestIPv6Action 钉死动作语义：
// 公网 IPv6 按策略处置；非公网地址与 IPv4 一律放行（与 IPv4 侧"非公网直接放行"一致）。
func TestIPv6Action(t *testing.T) {
	cases := []struct {
		ip     string
		policy string
		action string
		reason string
	}{
		{"2001:db8::1", config.IPv6PolicyPass, regionPass, ""},
		{"2001:db8::1", config.IPv6PolicyChallenge, regionChallenge, "ipv6:challenge"},
		{"2001:db8::1", config.IPv6PolicyBlock, regionBlock, "ipv6:block"},
		{"2001:db8::1", "", regionPass, ""}, // 未配置等价 pass
		// 非公网：即使策略为 block 也必须放行
		{"::1", config.IPv6PolicyBlock, regionPass, ""},
		{"fe80::1", config.IPv6PolicyBlock, regionPass, ""},
		{"fc00::1", config.IPv6PolicyBlock, regionPass, ""},
		// IPv4 不走 IPv6 策略
		{"8.8.8.8", config.IPv6PolicyBlock, regionPass, ""},
	}
	for _, c := range cases {
		action, reason := ipv6Action(c.ip, c.policy)
		if action != c.action || reason != c.reason {
			t.Errorf("ipv6Action(%q,%q) = (%q,%q), want (%q,%q)",
				c.ip, c.policy, action, reason, c.action, c.reason)
		}
	}
}

// TestRegionActionIPv6 走真实 handler：验证 IPv6 策略在请求链路中生效，
// 且默认（pass）不改变既有行为。
func TestRegionActionIPv6(t *testing.T) {
	newHandler := func(policy string) *CCDefenseHandler {
		// Enabled 必须为 true：ServeHTTP 在 !Enabled 时直接透传，不进入归属判定
		cfg := config.CCDefenseConfig{Enabled: true}
		ipCfg := config.IPCheckConfig{IPv6Policy: policy}
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("backend"))
		})
		return NewCCDefense(cfg, ipCfg, nil, next, nil, nil)
	}

	// 1) block：公网 IPv6 应被 403 拦截，不透传后端
	h := newHandler(config.IPv6PolicyBlock)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/p", nil)
	req.RemoteAddr = "[2001:db8::1]:1234"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("block 策略应 403，实际 %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "backend") {
		t.Fatal("block 策略不应透传后端")
	}

	// 2) challenge：公网 IPv6 应下发挑战页（中风险档，默认点选验证码）
	h = newHandler(config.IPv6PolicyChallenge)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/p", nil)
	req.RemoteAddr = "[2001:db8::1]:1234"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("challenge 策略应下发挑战页（200），实际 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "依次点击数字") {
		t.Fatalf("应下发点选验证码页，实际: %s", rec.Body.String()[:min(200, len(rec.Body.String()))])
	}
	if strings.Contains(rec.Body.String(), "backend") {
		t.Fatal("challenge 策略不应透传后端")
	}

	// 3) pass（默认）：保持既有行为，透传后端
	h = newHandler("")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/p", nil)
	req.RemoteAddr = "[2001:db8::1]:1234"
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "backend") {
		t.Fatalf("默认 pass 应透传后端，实际: %s", rec.Body.String()[:min(200, len(rec.Body.String()))])
	}

	// 4) 非公网 IPv6：任何策略都放行
	for _, policy := range []string{config.IPv6PolicyBlock, config.IPv6PolicyChallenge} {
		h = newHandler(policy)
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/p", nil)
		req.RemoteAddr = "[::1]:1234"
		h.ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), "backend") {
			t.Fatalf("回环地址在策略 %q 下应放行，实际: %s", policy, rec.Body.String()[:min(200, len(rec.Body.String()))])
		}
	}
}
