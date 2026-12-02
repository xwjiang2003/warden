package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/config"
)

func l05RateCfg(hotMax, hotWindow, siteMax, subnetMax int) config.RateLimitConfig {
	cfg := config.RateLimitConfig{
		Enabled:          true,
		HotPathMax:       hotMax,
		HotPathWindowSec: hotWindow,
		SiteMaxPerMin:    siteMax,
		SubnetMaxPerMin:  subnetMax,
		HotPathPatterns:  []string{`^/hot`},
	}
	cfg.Normalize()
	return cfg
}

func TestL05TokenBucketEvidence(t *testing.T) {
	t.Log("=== L05 TOKEN BUCKET ===")

	b := newTokenBucket(1000, 100)
	t.Logf("fixed_point: burst=%d (1e9=1token) tokens=%d rate=%.0f", b.burst, b.tokens, b.rate)
	if !b.allow() {
		t.Fatal("初始满桶应放行")
	}
	t.Logf("after_one: tokens=%d", b.tokens)

	rollback := newTokenBucket(1, 2)
	rollback.last = time.Now().Add(10 * time.Second).UnixNano()
	before := rollback.tokens
	futureLast := rollback.last
	if !rollback.allow() {
		t.Fatal("有令牌时应放行")
	}
	t.Logf("clock_rollback: before=%d after=%d future_last_kept=%v", before, rollback.tokens, rollback.last == futureLast)

	idle := newTokenBucket(1, 2)
	idle.tokens = 0
	idle.last = time.Now().Add(-time.Hour).UnixNano()
	if !idle.allow() {
		t.Fatal("截断补充后应有一枚令牌")
	}
	t.Logf("long_idle_clamp: tokens_after_allow=%d burst=%d", idle.tokens, idle.burst)

	for round := 1; round <= 3; round++ {
		tb := newTokenBucket(1000, 100)
		deadline := time.Now().Add(100 * time.Millisecond)
		start := make(chan struct{})
		var allowed int64
		var wg sync.WaitGroup
		for i := 0; i < 200; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for time.Now().Before(deadline) {
					if tb.allow() {
						atomic.AddInt64(&allowed, 1)
					}
				}
			}()
		}
		begin := time.Now()
		close(start)
		wg.Wait()
		elapsed := time.Since(begin)
		budget := float64(100) + float64(1000)*elapsed.Seconds()
		t.Logf("concurrent_round=%d allowed=%d budget=%.0f elapsed=%s ratio=%.2f", round, allowed, budget, elapsed, float64(allowed)/budget)
		if float64(allowed) > budget*1.5 {
			t.Fatalf("令牌桶超发: allowed=%d budget=%.0f", allowed, budget)
		}
	}
}

func TestL05ThreeGatesEvidence(t *testing.T) {
	t.Log("=== L05 THREE GATES ===")

	subnetCfg := l05RateCfg(1000, 60, 1000, 3)
	rl := NewIPRateLimiter(subnetCfg, true, nil)
	allowed, denied := 0, 0
	reasons := map[string]int{}
	for i := 1; i <= 10; i++ {
		reason, over := rl.check(fmt.Sprintf("198.51.100.%d", i), false)
		if over {
			denied++
			reasons[reason]++
		} else {
			allowed++
		}
	}
	t.Logf("subnet_same24: allowed=%d denied=%d reasons=%v", allowed, denied, reasons)
	if allowed != 3 || denied != 7 {
		t.Fatalf("子网档结果不符: %d/%d", allowed, denied)
	}

	siteCfg := l05RateCfg(1000, 60, 3, 1000)
	rl = NewIPRateLimiter(siteCfg, true, nil)
	reasons = map[string]int{}
	allowed = 0
	for i := 0; i < 5; i++ {
		reason, over := rl.check("203.0.113.77", false)
		if over {
			reasons[reason]++
		} else {
			allowed++
		}
	}
	t.Logf("site_same_ip: allowed=%d denied=%d reasons=%v", allowed, 5-allowed, reasons)

	hotCfg := l05RateCfg(2, 60, 1000, 1000)
	rl = NewIPRateLimiter(hotCfg, true, nil)
	reasons = map[string]int{}
	allowed = 0
	for i := 0; i < 4; i++ {
		reason, over := rl.check("203.0.113.77", true)
		if over {
			reasons[reason]++
		} else {
			allowed++
		}
	}
	idx := rlShardIndex(subnet24("203.0.113.77"))
	c := rl.shards[idx].counters["203.0.113.77"]
	t.Logf("hot_path: allowed=%d denied=%d reasons=%v site_count=%d hot_count=%d", allowed, 4-allowed, reasons, c.siteCount, c.hotCount)
	if c.siteCount != 4 || c.hotCount != 4 {
		t.Fatalf("热点请求应同时消耗整站与热点配额，且超限后仍递增: site=%d hot=%d", c.siteCount, c.hotCount)
	}

	for _, ip := range []string{"2001:db8:1:2::5", "2001:0db8:0001:0002::9", "2001:db8:2::1"} {
		t.Logf("ipv6_key: %s -> %s", ip, subnet24(ip))
	}
}

func TestL05FixedWindowBoundaryEvidence(t *testing.T) {
	t.Log("=== L05 FIXED WINDOW BOUNDARY ===")
	cfg := l05RateCfg(1, 1, 1000, 1000)
	rl := NewIPRateLimiter(cfg, true, nil)

	r1, over1 := rl.check("198.51.100.7", true)
	idx := rlShardIndex(subnet24("198.51.100.7"))
	c := rl.shards[idx].counters["198.51.100.7"]
	reset := c.hotReset
	wait := time.Until(reset) + 30*time.Millisecond
	time.Sleep(wait)
	r2, over2 := rl.check("198.51.100.7", true)
	t.Logf("boundary: first_over=%v second_over=%v wait=%s anchored_reset=%s reason1=%q reason2=%q", over1, over2, wait, reset.Format(time.RFC3339Nano), r1, r2)
	if over1 || over2 {
		t.Fatalf("跨窗口两个请求应各自通过: %v/%v", over1, over2)
	}
}

func TestL05HTTPMiddlewareEvidence(t *testing.T) {
	t.Log("=== L05 HTTP MIDDLEWARE ===")
	cfg := l05RateCfg(1000, 60, 1000, 2)
	blocked := int64(0)
	rl := NewIPRateLimiter(cfg, true, func(string) { atomic.AddInt64(&blocked, 1) })
	srv := httptest.NewServer(rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	defer srv.Close()

	for i := 1; i <= 4; i++ {
		resp, err := http.Get(srv.URL + "/api")
		if err != nil {
			t.Fatal(err)
		}
		retry := resp.Header.Get("Retry-After")
		resp.Body.Close()
		t.Logf("http_request=%d status=%d retry_after=%q", i, resp.StatusCode, retry)
		if i <= 2 && resp.StatusCode != http.StatusOK {
			t.Fatalf("前两个请求应放行，实际 %d", resp.StatusCode)
		}
		if i > 2 && (resp.StatusCode != http.StatusTooManyRequests || !strings.EqualFold(retry, "1")) {
			t.Fatalf("超限请求应 429 + Retry-After:1，实际 %d/%q", resp.StatusCode, retry)
		}
	}
	t.Logf("on_block_calls=%d", atomic.LoadInt64(&blocked))
}
