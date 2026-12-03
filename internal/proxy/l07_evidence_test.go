package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/config"
)

// 第 07 集课程实验：灰名单升级 / 降级 / 双条件闸门，所有画面数字必须从这里跑出来。
// 命名统一 l07 前缀，避免与既有 *_test.go 的辅助函数冲突。
// 防火墙一律用手工构造的禁用/内存实例，绝不启动真实 netsh/PowerShell。

func l07Cfg() config.CCDefenseConfig {
	cfg := config.CCDefenseConfig{
		Enabled: true, ChallengeCookieKey: "l07-secret",
		FirewallOffenderLimit: 10,
		OffenderTTLSec:        86400,
		OffenderPersistSec:    60,
		Greylist: config.GreylistConfig{
			Enabled: true, LimitQPS: 5, TTLSec: 3600, EscalateAfterFailures: 3,
		},
	}
	cfg.Normalize()
	return cfg
}

func l07MemFirewall() *FirewallBlocker {
	// enabled=false：block() 为安全空操作，不触碰系统防火墙，
	// 双条件判定本身在 ReportOffender 里，不依赖 fw 是否真的拉黑。
	return NewFirewallBlocker(false, 30, nil, nil)
}

func l07StateName(st greyState) string {
	switch st {
	case greyNone:
		return "none"
	case greySoft:
		return "soft"
	case greyHard:
		return "hard"
	}
	return "?"
}

// 实验 1：四档递进。连续失败 1/2/3/4/6/9 次时各自状态与档内计数。
func TestL07EvidenceEscalation(t *testing.T) {
	var reports int32
	cfg := l07Cfg()
	g := newGreyList(cfg.Greylist, nil, func(string) { atomic.AddInt32(&reports, 1) })
	ip := "10.7.0.1"
	t.Logf("escalate_threshold=%d ttl=%s hardTTL=%s", g.escalate, g.ttl, g.hardTTL)
	for i := 1; i <= 9; i++ {
		g.recordFail(ip, ChallengeMid)
		st, lvl := g.status(ip)
		v, _ := g.entries.Load(ip)
		e := v.(*greyEntry)
		e.mu.Lock()
		fails := e.fails
		e.mu.Unlock()
		t.Logf("fail#%d state=%s fails=%d level=%d reports=%d", i, l07StateName(st), fails, lvl, reports)
	}
	// 软档每 IP qps 与 burst（newPerIPLimiter(cfg.LimitQPS, cfg.LimitQPS/5+1)）
	burst := cfg.Greylist.LimitQPS/5 + 1
	t.Logf("grey_limit_qps=%d grey_burst=%d", g.limiter.qps, burst)
}

// 实验 2：软档行为——未超限直接放行，超限才弹挑战（用 ServeHTTP 真机验证）。
func TestL07EvidenceSoftThrottle(t *testing.T) {
	cfg := l07Cfg()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, l07MemFirewall(), next, nil, nil)
	ip := "10.7.1.1"
	// 先把它顶到软档
	for i := 0; i < 3; i++ {
		h.grey.recordFail(ip, ChallengeMid)
	}
	st, _ := h.grey.status(ip)
	t.Logf("soft_entered state=%s", l07StateName(st))
	// 软档内连打 8 个请求，统计 204 放行 / 303 弹挑战
	pass, challenged := 0, 0
	for i := 0; i < 8; i++ {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/p", nil)
		r.RemoteAddr = ip + ":12345"
		h.ServeHTTP(rec, r)
		if rec.Code == 204 {
			pass++
		} else if rec.Code == 303 || strings.Contains(rec.Body.String(), "验证") {
			challenged++
		}
		t.Logf("soft_req#%d status=%d", i+1, rec.Code)
	}
	t.Logf("soft_result pass=%d challenged=%d", pass, challenged)
}

// 实验 3：硬档行为——每次请求都弹挑战，不参与可信晋升。
func TestL07EvidenceHardAlwaysChallenge(t *testing.T) {
	cfg := l07Cfg()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, l07MemFirewall(), next, nil, nil)
	ip := "10.7.2.1"
	for i := 0; i < 6; i++ {
		h.grey.recordFail(ip, ChallengeHigh)
	}
	st, _ := h.grey.status(ip)
	t.Logf("hard_entered state=%s", l07StateName(st))
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/p", nil)
		r.RemoteAddr = ip + ":12345"
		h.ServeHTTP(rec, r)
		hasChallenge := strings.Contains(rec.Body.String(), "验证") || rec.Code == 303
		t.Logf("hard_req#%d status=%d challenge_present=%v", i+1, rec.Code, hasChallenge)
	}
}

// 实验 4：双条件闸门——违规次数 AND 持续时间，缺一不可。
func TestL07EvidenceDoubleGate(t *testing.T) {
	cfg := l07Cfg()
	fb := l07MemFirewall()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, fb, next, nil, nil)
	ip := "10.7.3.1"

	// 9 次违规（次数不足阈值 10）
	for i := 0; i < 9; i++ {
		h.ReportOffender(ip)
	}
	tr, _ := h.offenders.Load(ip)
	o := tr.(*offenderTrack)
	t.Logf("offenses=%d block_count=%d persist_sec=%d limit=%d",
		o.blockCount, fb.blockCount, cfg.OffenderPersistSec, cfg.FirewallOffenderLimit)

	// 第 10 次违规，但 firstSeen 就在刚才（持续时间不足 60s）
	h.ReportOffender(ip)
	t.Logf("offenses=10 persist_short block_count=%d (firstSeen_age=%s)",
		fb.blockCount, time.Since(time.Unix(0, atomic.LoadInt64(&o.firstSeen))))

	// 把 firstSeen 拨到 61 秒前，再报一次 → 双条件满足
	atomic.StoreInt64(&o.firstSeen, time.Now().Add(-61*time.Second).UnixNano())
	h.ReportOffender(ip)
	// enabled=false 的 fb 不写 blockedIPs；封禁判定发生在 ReportOffender 的 if 里，
	// 命中会打 "firewall-block candidate" 日志（实测已命中），下面复算闸门两个条件。
	t.Logf("offenses=11 persist_61s (fb_disabled_so_no_block_count)")
	cnt := int(atomic.LoadInt32(&o.blockCount))
	persist := time.Duration(cfg.OffenderPersistSec) * time.Second
	age := time.Since(time.Unix(0, atomic.LoadInt64(&o.firstSeen)))
	t.Logf("gate_check count_ok=%v persist_ok=%v (count=%d need=%d age=%s need=%s)",
		cnt >= cfg.FirewallOffenderLimit, age >= persist, cnt, cfg.FirewallOffenderLimit, age.Round(time.Second), persist)
}

// 实验 5：时间降级——硬 TTL 到期降软档，软 TTL 到期清零（两条路都测）。
func TestL07EvidenceTimeDowngrade(t *testing.T) {
	cfg := l07Cfg()
	g := newGreyList(cfg.Greylist, nil, nil)
	ip := "10.7.4.1"
	for i := 0; i < 6; i++ {
		g.recordFail(ip, ChallengeHigh)
	}
	v, _ := g.entries.Load(ip)
	e := v.(*greyEntry)
	e.mu.Lock()
	e.until = time.Now().Add(-time.Second) // 拨到过期
	e.mu.Unlock()
	st, _ := g.status(ip)
	t.Logf("hard_expired state=%s (expect soft)", l07StateName(st))
	e.mu.Lock()
	softUntil := e.until
	e.mu.Unlock()
	t.Logf("soft_ttl_from_now=%s (expect ~%s)", softUntil.Sub(time.Now()).Round(time.Second), g.ttl)

	// 再拨过期 → soft 清零
	e.mu.Lock()
	e.until = time.Now().Add(-time.Second)
	e.mu.Unlock()
	st, _ = g.status(ip)
	_, still := g.entries.Load(ip)
	t.Logf("soft_expired state=%s still_in_map=%v (expect none/false)", l07StateName(st), still)
}

// 实验 6：reaper 清扫——过期内存条目 + 限速桶 gc（惰性之外的第二条路）。
func TestL07EvidenceReaper(t *testing.T) {
	cfg := l07Cfg()
	g := newGreyList(cfg.Greylist, nil, nil)
	for i, ip := range []string{"10.7.5.1", "10.7.5.2", "10.7.5.3"} {
		for j := 0; j < i*3+1; j++ { // 1/4/7 次失败 → 分别停在 none/soft/hard
			g.recordFail(ip, ChallengeMid)
		}
		g.allow(ip) // 创建限速桶，验证 gc 也回收
	}
	before := 0
	g.entries.Range(func(_, _ interface{}) bool { before++; return true })
	g.sweepExpired(time.Now().Add(2 * time.Hour)) // 模拟 2 小时后 reaper tick
	after := 0
	g.entries.Range(func(_, _ interface{}) bool { after++; return true })
	g.limiter.mu.Lock()
	buckets := len(g.limiter.buckets)
	g.limiter.mu.Unlock()
	t.Logf("sweep entries_before=%d entries_after=%d buckets_after_gc=%d (hardTTL=%s)",
		before, after, buckets, g.hardTTL)
}

// 实验 7：解除——挑战通过后 clear() 删内存+持久层，status 回 none。
func TestL07EvidenceClear(t *testing.T) {
	cfg := l07Cfg()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, l07MemFirewall(), next, nil, nil)
	ip := "10.7.6.1"
	for i := 0; i < 6; i++ {
		h.grey.recordFail(ip, ChallengeHigh)
	}
	st, _ := h.grey.status(ip)
	t.Logf("before_clear state=%s", l07StateName(st))
	h.grey.clear(ip)
	st, _ = h.grey.status(ip)
	t.Logf("after_clear state=%s", l07StateName(st))
	// grantTrust 统一出口：清违规累计 + 解封 + 解灰名单 + 签会话
	h.ReportOffender(ip)
	h.ReportOffender(ip)
	tr, _ := h.offenders.Load(ip)
	t.Logf("offenders_before_grant=%d", atomic.LoadInt32(&tr.(*offenderTrack).blockCount))
	h.grantTrust(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/p", nil), ip, "sess-l07", "/p", "silent")
	_, after := h.offenders.Load(ip)
	t.Logf("offenders_after_grant_present=%v grey_state=%s", after, l07StateName(func() greyState { st, _ := h.grey.status(ip); return st }()))
}

// 实验 8：真机 HTTP 链——失败冷却 → 软档 → 硬档 → 通过恢复。
func TestL07EvidenceHTTPChain(t *testing.T) {
	cfg := l07Cfg()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, l07MemFirewall(), next, nil, nil)
	ip := "10.7.7.1"
	do := func(label string) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/p", nil)
		r.RemoteAddr = ip + ":12345"
		h.ServeHTTP(rec, r)
		st, _ := h.grey.status(ip)
		t.Logf("%s status=%d grey=%s", label, rec.Code, l07StateName(st))
	}
	do("chain_initial")
	// 模拟一次挑战提交失败（直接调内部入口，避免伪造各档答案）
	h.markChallengeFail(ip, ChallengeLow)
	do("chain_after_fail_cooling")
	// 把冷却拨过期，再失败两次进软档
	h.chFails.Delete(ip)
	h.markChallengeFail(ip, ChallengeLow)
	h.markChallengeFail(ip, ChallengeLow)
	h.chFails.Delete(ip)
	do("chain_soft")
	// 再失败三次进硬档
	h.markChallengeFail(ip, ChallengeMid)
	h.markChallengeFail(ip, ChallengeMid)
	h.markChallengeFail(ip, ChallengeMid)
	h.chFails.Delete(ip)
	do("chain_hard")
	// 通过挑战 → 解除
	h.grantTrust(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/p", nil), ip, "sess-l07", "/p", "silent")
	do("chain_after_grant")
}
