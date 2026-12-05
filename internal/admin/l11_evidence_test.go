// 第 11 集「可观测性与指标」证据实验。
//
// 本文件只产出可复现的数字，不做断言式验收（那些在 metrics_test.go 里）。
// 运行：go test ./internal/admin/ -run TestL11 -v
package admin

import (
	"fmt"
	"runtime"
	rtmetrics "runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/metrics"
)

// ---------- E1：两种读内存方式的单次耗时 ----------

func l11MemStatsOnce() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	_ = m.Alloc
}

var l11Samples = []rtmetrics.Sample{
	{Name: "/memory/classes/heap/objects:bytes"},
	{Name: "/memory/classes/total:bytes"},
	{Name: "/sched/goroutines:goroutines"},
}

func l11MetricsOnce() {
	rtmetrics.Read(l11Samples)
	_ = l11Samples[0].Value.Uint64()
}

// TestL11ReadCost 测单次开销。取多轮最小值：最小值最接近「无干扰的真实成本」，
// 平均值会被调度抖动污染。
func TestL11ReadCost(t *testing.T) {
	const n = 20000
	const rounds = 5

	best := func(f func()) time.Duration {
		bestAvg := time.Duration(1 << 62)
		for r := 0; r < rounds; r++ {
			// 每轮前先让 GC 收尾，避免把 GC 时间算进去
			runtime.GC()
			t0 := time.Now()
			for i := 0; i < n; i++ {
				f()
			}
			avg := time.Since(t0) / n
			if avg < bestAvg {
				bestAvg = avg
			}
		}
		return bestAvg
	}

	ms := best(l11MemStatsOnce)
	rm := best(l11MetricsOnce)

	t.Logf("E1 单次读内存开销（%d 次/轮，取 5 轮最优）", n)
	t.Logf("  runtime.ReadMemStats            %8.3f µs", float64(ms.Nanoseconds())/1000)
	t.Logf("  runtime/metrics.Read（3 指标）  %8.3f µs", float64(rm.Nanoseconds())/1000)
	if rm > 0 {
		t.Logf("  倍数                            %8.2f ×", float64(ms)/float64(rm))
	}

	// 3 秒轮询场景：前端每 3s 拉一次 /api/stats，跑 1 小时
	t.Logf("  按 3s 轮询跑 1 小时：MemStats 累计 %6.2f ms / metrics %6.4f ms",
		float64(ms.Nanoseconds())*1200/1e6, float64(rm.Nanoseconds())*1200/1e6)
}

// ---------- E2：STW 是不是真的会打到业务协程 ----------
//
// 方法：固定工作量的并发负载（6 个 worker 各跑 N 次有数据依赖的 LCG 运算，
// 编译器无法向量化或消除），同时以 200µs 间隔注入读内存调用。
// 若 STW 真的冻结所有 goroutine，总耗时必然被拉长，且
//   耗时增量 ÷ 实际注入次数 ≈ 单次停顿。
// 对照组：不注入 / 注入 ReadMemStats / 注入 metrics.Read。

const l11Iters = 300000000

// 每个 tick 连续注入 batch 次：Windows 的 timer 粒度约 1ms，
// 靠缩小间隔拿不到高密度，只能靠批量。一组对照里 batch 相同。
const l11Batch = 20

func l11Throughput(workers int, inject func(), every time.Duration) (dur time.Duration, injected int64) {
	stop := make(chan struct{})
	var injWG, workWG sync.WaitGroup

	if inject != nil {
		injWG.Add(1)
		go func() {
			defer injWG.Done()
			tk := time.NewTicker(every)
			defer tk.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tk.C:
					for k := 0; k < l11Batch; k++ {
						inject()
					}
					atomic.AddInt64(&injected, int64(l11Batch))
				}
			}
		}()
	}

	t0 := time.Now()
	for w := 0; w < workers; w++ {
		workWG.Add(1)
		go func(seed uint64) {
			defer workWG.Done()
			x := seed
			for i := 0; i < l11Iters; i++ {
				// LCG：每次迭代依赖上一次结果，无法并行化
				x = x*6364136223846793005 + 1442695040888963407
			}
			if x == 0 {
				panic("unreachable") // 防止整段被优化掉
			}
		}(uint64(w) + 1)
	}
	workWG.Wait()
	dur = time.Since(t0)
	close(stop)
	injWG.Wait()
	return dur, injected
}

func TestL11STWThroughput(t *testing.T) {
	const workers = 6
	const every = 200 * time.Microsecond
	const rounds = 5

	best := func(inject func()) (time.Duration, int64) {
		var bd time.Duration = 1 << 62
		var bi int64
		for r := 0; r < rounds; r++ {
			d, n := l11Throughput(workers, inject, every)
			if d < bd {
				bd, bi = d, n
			}
		}
		return bd, bi
	}

	bd, _ := best(nil)
	md, mn := best(l11MemStatsOnce)
	rd, rn := best(l11MetricsOnce)

	t.Logf("E2 %d worker × %d 次 LCG，取 %d 轮最优；每 %v 注入一次", workers, l11Iters, rounds, every)
	t.Logf("  %-24s %10s %10s %12s %12s", "组", "总耗时", "注入次数", "每次增量", "相对基线")
	t.Logf("  %-24s %10s %10s %12s %12s", "基线（不注入）", bd.Round(time.Millisecond), "-", "-", "-")
	t.Logf("  %-24s %10s %10d %12s %12s", "注入 ReadMemStats", md.Round(time.Millisecond), mn,
		(md-bd)/time.Duration(max64(mn, 1)), fmtPct(md, bd))
	t.Logf("  %-24s %10s %10d %12s %12s", "注入 metrics.Read", rd.Round(time.Millisecond), rn,
		(rd-bd)/time.Duration(max64(rn, 1)), fmtPct(rd, bd))
	t.Logf("  理论累计停顿：MemStats %d次×9.175µs = %.1fms；metrics %d次×0.329µs = %.2fms",
		mn, float64(mn)*9.175/1000, rn, float64(rn)*0.329/1000)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func fmtPct(d, base time.Duration) string {
	if base == 0 {
		return "-"
	}
	return fmt.Sprintf("%+.2f%%", 100*float64(d-base)/float64(base))
}

// ---------- E3：换成 runtime/metrics 后，数值语义还一样吗 ----------

func TestL11ValueParity(t *testing.T) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s := []rtmetrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/sched/goroutines:goroutines"},
	}
	rtmetrics.Read(s)

	alloc := s[0].Value.Uint64()
	total := s[1].Value.Uint64()
	gor := s[2].Value.Uint64()

	t.Logf("E3 三个指标的语义对照")
	t.Logf("  heap/objects:bytes = %d   MemStats.Alloc = %d   （差 %+d）",
		alloc, m.Alloc, int64(alloc)-int64(m.Alloc))
	t.Logf("  total:bytes        = %d   MemStats.Sys   = %d   （差 %+d）",
		total, m.Sys, int64(total)-int64(m.Sys))
	t.Logf("  goroutines         = %d   runtime.NumGoroutine() = %d", gor, runtime.NumGoroutine())

	// Alloc 与 heap/objects:bytes 必然相等（同一个计数），差值为 0 是硬要求
	if alloc != m.Alloc {
		t.Fatalf("Alloc 与 heap/objects:bytes 应完全相等，实际 %d vs %d", alloc, m.Alloc)
	}
	// Sys 与 total:bytes 只保证同量级（total 含 reserved 对齐开销）
	t.Logf("  Sys 偏差比例       = %.2f%%", 100*float64(int64(total)-int64(m.Sys))/float64(m.Sys))
}

// ---------- E4：为什么用 atomic 而不是锁 ----------
//
// 8 goroutine × 200000 次自增，三种实现对比。

type l11MutexCounter struct {
	mu sync.Mutex
	v  int64
}

func (c *l11MutexCounter) Inc() {
	c.mu.Lock()
	c.v++
	c.mu.Unlock()
}

func TestL11CounterCost(t *testing.T) {
	const goroutines = 8
	const perG = 200000
	const rounds = 5

	// 取 5 轮最优：锁争抢受调度抖动影响大
	run := func(fn func()) time.Duration {
		best := time.Duration(1 << 62)
		for r := 0; r < rounds; r++ {
			var wg sync.WaitGroup
			t0 := time.Now()
			for g := 0; g < goroutines; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < perG; i++ {
						fn()
					}
				}()
			}
			wg.Wait()
			if d := time.Since(t0); d < best {
				best = d
			}
		}
		return best
	}

	var atom int64
	var mc l11MutexCounter
	var mu sync.Mutex
	m := map[string]int64{}

	atomD := run(func() { atomic.AddInt64(&atom, 1) })
	mcD := run(func() { mc.Inc() })
	mapD := run(func() {
		mu.Lock()
		m["k"]++
		mu.Unlock()
	})

	if atom != goroutines*perG*rounds {
		t.Fatalf("atomic 计数错：%d", atom)
	}
	if mc.v != goroutines*perG*rounds {
		t.Fatalf("mutex 计数错：%d", mc.v)
	}

	per := func(d time.Duration) string {
		return fmt.Sprintf("%.1f ns", float64(d.Nanoseconds())/(goroutines*perG))
	}
	t.Logf("E4 %d goroutine × %d 次自增（共 %d），取 %d 轮最优", goroutines, perG, goroutines*perG, rounds)
	t.Logf("  %-20s %10s %12s", "实现", "总耗时", "每次自增")
	t.Logf("  %-20s %10s %12s", "atomic.AddInt64", atomD.Round(time.Millisecond), per(atomD))
	t.Logf("  %-20s %10s %12s", "sync.Mutex 结构体", mcD.Round(time.Millisecond), per(mcD))
	t.Logf("  %-20s %10s %12s", "sync.Mutex + map", mapD.Round(time.Millisecond), per(mapD))
	t.Logf("  atomic 相对 mutex 结构体 %.2f ×，相对 map+锁 %.2f ×，相对单线程理论值（~3ns）%.2f ×",
		float64(mcD)/float64(atomD), float64(mapD)/float64(atomD),
		float64(atomD.Nanoseconds())/(goroutines*perG)/3.0)
}

// ---------- E5：Prometheus 文本与「拦截率分母」陷阱 ----------

func TestL11PrometheusAndDenominator(t *testing.T) {
	before := metrics.Snapshot()

	// 制造一组会误导人的计数：
	// 100 次挑战下发（不是拦截），3 次 WAF 硬拦，1 个 IP 被拉黑（按 IP 计）
	metrics.TotalRequests.Add(100)
	metrics.CCChallenged.Add(100)
	metrics.WAFBlocked.Add(3)
	metrics.FirewallBlocked.Add(1)

	text := metrics.PrometheusText()
	lines := strings.Split(strings.TrimSpace(text), "\n")

	help, typ, val := 0, 0, 0
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "# HELP "):
			help++
		case strings.HasPrefix(l, "# TYPE "):
			typ++
		default:
			if strings.TrimSpace(l) != "" {
				val++
			}
		}
	}
	t.Logf("E5 Prometheus 文本：%d 行 / HELP %d / TYPE %d / 数值 %d", len(lines), help, typ, val)
	t.Logf("  字节数 %d，无外部依赖（strings.Builder 手拼）", len(text))

	snap := metrics.Snapshot()
	blocked := metrics.BlockedTotal()
	t.Logf("  本次制造：total=%d cc_challenged=%d waf_blocked=%d firewall_blocked=%d",
		snap["total_requests"]-before["total_requests"],
		snap["cc_challenged"]-before["cc_challenged"],
		snap["waf_blocked"]-before["waf_blocked"],
		snap["firewall_blocked"]-before["firewall_blocked"])
	t.Logf("  BlockedTotal() = %d（只算 WAF/CC硬拦/限速/IP/连接丢弃）", blocked)
	t.Logf("  若把挑战与拉黑也算进去（错误做法）= %d，分母 total=100 时拦截率从 %.0f%% 虚高到 %.0f%%",
		blocked+int64(snap["cc_challenged"]-before["cc_challenged"])+int64(snap["firewall_blocked"]-before["firewall_blocked"]),
		100*float64(blocked)/100,
		100*float64(blocked+int64(snap["cc_challenged"]-before["cc_challenged"])+int64(snap["firewall_blocked"]-before["firewall_blocked"]))/100)
}

// ---------- E6：/api/stats 一次调用的总成本 ----------
//
// readRuntimeStats 只是其中一环，还要加上系统内存/CPU 读取。
// 这个数字决定 3 秒轮询到底要不要担心。

func TestL11StatsHandlerCost(t *testing.T) {
	const n = 5000
	best := time.Duration(1 << 62)
	for r := 0; r < 5; r++ {
		t0 := time.Now()
		for i := 0; i < n; i++ {
			readRuntimeStats()
		}
		if d := time.Since(t0) / n; d < best {
			best = d
		}
	}
	t.Logf("E6 readRuntimeStats（取三个指标）单次 %.3f µs", float64(best.Nanoseconds())/1000)
}
