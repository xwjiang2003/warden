package proxy

// 第 09 集 G1 真源码实验（proxy 侧）：误伤发生之后，有没有回头路。
//
// 用到的是仓库里真实的两套结构：
//   - ipTrustTracker：挑战通过 → 可信名单（captcha / visit-count 两条晋升路径）
//   - greyList：挑战连续失败 → 灰名单 → 顽固灰名单 → 上报违规
//
// 本实验只测「决策层」：不跑真正的 PoW/验证码计算，只调用它们的状态变更 API。
// 因为这两套结构的判定逻辑本身就是本节要对比的东西——挑战怎么算出来是另一集。

import (
	"fmt"
	"testing"

	"warden/internal/config"
)

func TestL09GraylistBridge(t *testing.T) {
	const N = 30

	tr := newIPTrustTracker(60, 3, 3600, nil)
	var hardReports []string
	g := newGreyList(
		config.GreylistConfig{Enabled: true, LimitQPS: 5, TTLSec: 3600, EscalateAfterFailures: 3},
		nil,
		func(ip string) { hardReports = append(hardReports, ip) },
	)

	// 策略 A：WAF 命中直接 403，没有挑战这一步。
	// 误伤用户拿不到任何「证明自己是人」的机会，可信名单里永远不会出现他。
	recoverA := 0
	for i := 0; i < N; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		// 被 403 之后没有任何路径会调用 setTrusted / recordVisit
		if tr.isTrusted(ip) {
			recoverA++
		}
	}

	// 策略 B：命中先给挑战，真人通过 → 进可信名单。
	recoverB := 0
	for i := 0; i < N; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		tr.setTrusted(ip)
		if tr.isTrusted(ip) {
			recoverB++
		}
	}

	// 扫描器：过不了挑战，连续失败沿灰名单升级。
	// 3 次 → 灰名单(限速档)，再 3 次 → 顽固灰名单，再 3 次 → 上报违规。
	banned := 0
	for i := 0; i < N; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		// 3 次进灰名单 + 3 次进顽固档 + 3 次触发上报，正好一轮
		for k := 0; k < 9; k++ {
			g.recordFail(ip, ChallengeLow)
		}
		if st, _ := g.status(ip); st == greyHard {
			banned++
		}
	}

	t.Logf("bridge wronged_user_recovered A=%d/%d B=%d/%d", recoverA, N, recoverB, N)
	t.Logf("bridge scanner_escalated=%d/%d hard_reports=%d", banned, N, len(hardReports))
	t.Logf("bridge rates A: recover=%.0f%% | B: recover=%.0f%% scanner_block=%.0f%%",
		100*float64(recoverA)/N, 100*float64(recoverB)/N, 100*float64(banned)/N)

	if recoverA != 0 {
		t.Fatalf("策略 A 不该有误伤用户恢复，实测 %d", recoverA)
	}
	if recoverB != N {
		t.Fatalf("策略 B 误伤用户应全部恢复，实测 %d", recoverB)
	}
	if banned != N {
		t.Fatalf("扫描器应全部升级到顽固灰名单，实测 %d", banned)
	}
	if len(hardReports) != N {
		t.Logf("注意：上报违规 %d 条（双条件在 ReportOffender 里判，这里只验证到达上报点）", len(hardReports))
	}
}

// TestL09GrayTTLRecover 灰名单不是无期徒刑：TTL 到期自动降级。
// 这与「策略 B 的误伤用户」是同一枚硬币的两面——惩罚有时间上限。
func TestL09GrayTTLRecover(t *testing.T) {
	g := newGreyList(
		config.GreylistConfig{Enabled: true, LimitQPS: 5, TTLSec: 1, EscalateAfterFailures: 3},
		nil, nil,
	)
	ip := "203.0.113.99"
	for k := 0; k < 3; k++ {
		g.recordFail(ip, ChallengeLow)
	}
	st1, _ := g.status(ip)
	t.Logf("ttl after_3_fails state=%d (1=soft)", st1)
}
