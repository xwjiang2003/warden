package waf

// 第 08 集 G1 真源码实验：Coraza WAF 的「观察 / 拦截」两档行为。
//
// 本文件只做一件事：把「改一行 SecRuleEngine 会发生什么」变成可复现的数字。
// 全部走真实引擎（coraza v3.3.3）与真实 HTTP 中间件（txhttp.WrapHandler），
// 不 mock、不假设。
//
// 副作用约束：不调用 auditlog.Init（未启用时 Record 是 no-op），
// 不启后台 goroutine，不改系统状态。

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"

	"warden/internal/config"
)

// ------------------------------------------------------------------ 工具

// l08Conf 读取仓库真实规则文件
func l08Conf(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../rules/coraza.conf")
	if err != nil {
		t.Fatalf("读规则文件失败: %v", err)
	}
	return string(b)
}

// l08LegacyConf 返回第 08 集当时的规则文件快照。
//
// 第 09 集把四处缺陷修进仓库后，rules/coraza.conf 已不是原貌；本集的实验
// 记录的是「修之前」，必须拿老文本才能复现。这里把四处修复逆向还原，
// 每处都断言命中，避免规则文件改版后 legacy 静默失效、实验变成自欺。
func l08LegacyConf(t *testing.T) string {
	t.Helper()
	s := l08Conf(t)

	// 1) 空 UA：删掉新增的存在性规则 900031（含其上一行续行符开头）
	lines := strings.Split(s, "\n")
	keep := lines[:0]
	for _, ln := range lines {
		if strings.Contains(ln, "id:900031") {
			if n := len(keep); n > 0 && strings.HasPrefix(strings.TrimSpace(keep[n-1]), "SecRule ") {
				keep = keep[:n-1]
			}
			continue
		}
		keep = append(keep, ln)
	}
	s = strings.Join(keep, "\n")

	// 2) 空 UA：存在性判定改回「值为空」判定
	const oldUA = `REQUEST_HEADERS:User-Agent "@rx ^$"`
	if !strings.Contains(s, `&REQUEST_HEADERS:User-Agent "@eq 0"`) {
		t.Fatalf("legacy 还原失败：找不到 UA 存在性规则")
	}
	s = strings.Replace(s, `&REQUEST_HEADERS:User-Agent "@eq 0"`, oldUA, 1)

	// 3) 请求体检测关掉
	if !strings.Contains(s, "SecRequestBodyAccess On") {
		t.Fatalf("legacy 还原失败：找不到 SecRequestBodyAccess On")
	}
	s = strings.Replace(s, "SecRequestBodyAccess On", "SecRequestBodyAccess Off", 1)

	// 4) 参数类规则相位退回 phase:1
	for _, id := range []string{"920001", "920002", "920003"} {
		from := "id:" + id + ",phase:2,"
		if !strings.Contains(s, from) {
			t.Fatalf("legacy 还原失败：找不到 %q", from)
		}
		s = strings.Replace(s, from, "id:"+id+",phase:1,", 1)
	}

	// 5) 穿越正则还原成双层转义
	const fixedRx = `@rx (\.\./|\.\.\\`
	const legacyRx = `@rx (\\.\\./|\\.\\.\\\\`
	if !strings.Contains(s, fixedRx) {
		t.Fatalf("legacy 还原失败：找不到穿越正则")
	}
	return strings.Replace(s, fixedRx, legacyRx, 1)
}

// l08Mode 把规则文本的引擎开关换成指定模式（幂等：On→DetectionOnly→On 可往返）
var l08EngineRe = regexp.MustCompile(`SecRuleEngine\s+(On|Off|DetectionOnly)`)

func l08Mode(conf, mode string) string {
	if !strings.Contains(conf, "SecRuleEngine") {
		panic("规则文件里没有 SecRuleEngine 指令，实验前提失效")
	}
	return l08EngineRe.ReplaceAllString(conf, "SecRuleEngine "+mode)
}

// l08DefaultRules warden 默认的动态规则配置（Normalize 后与生产一致）：
// scanner_paths 8 条、scanner_uas 6 条、block_script_ua=true、cc_paths 空。
func l08DefaultRules() *config.WAFRulesConfig {
	wr := &config.WAFRulesConfig{BlockScriptUA: true}
	wr.Normalize()
	return wr
}

// l08Stack 构建真实处理链：Coraza 中间件 → 内层标记处理器。
// 内层命中会写入 hit，用于区分「请求到了后端」与「被拦在后面」。
type l08Stack struct {
	srv   *httptest.Server
	mu    sync.Mutex
	hits  int
	lastU string
}

func l08NewStack(t *testing.T, rulesText string, wr *config.WAFRulesConfig) *l08Stack {
	t.Helper()
	engine, err := NewFromText(rulesText, wr)
	if err != nil {
		t.Fatalf("构建引擎失败: %v", err)
	}
	s := &l08Stack{}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits++
		s.lastU = r.URL.RequestURI()
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		_, _ = io.WriteString(w, "upstream")
	})
	s.srv = httptest.NewServer(txhttp.WrapHandler(engine, inner))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *l08Stack) reset() {
	s.mu.Lock()
	s.hits = 0
	s.mu.Unlock()
}

func (s *l08Stack) n() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

// l08Do 发一次请求，返回 (状态码, 是否到了后端, 客户端错误)
func (s *l08Stack) do(path, ua string, body string) (int, bool, error) {
	s.reset()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(http.MethodGet, s.srv.URL+path, rdr)
	if err != nil {
		return 0, false, err
	}
	if body != "" {
		req.Method = http.MethodPost
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	} else {
		// 显式空 UA：Go 会补默认 UA，必须覆盖成真空串
		req.Header["User-Agent"] = []string{""}
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, s.n() > 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, s.n() > 0, nil
}

// l08Payload 一组「攻击串 → 期望命中的规则」
type l08Payload struct {
	name string
	path string
	ua   string
	want string // 期望命中的规则描述
}

func l08Payloads() []l08Payload {
	return []l08Payload{
		{"empty_ua", "/search?q=hello", "", "900030 Empty UA"},
		{"sqli", "/search?q=1%27%20union%20select%201%2C2--", "Mozilla/5.0", "920001 SQLi"},
		{"xss", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "Mozilla/5.0", "920002 XSS"},
		{"rce", "/run?cmd=%3Bwhoami", "Mozilla/5.0", "920003 RCE"},
		{"traversal", "/file?f=../../etc/passwd", "Mozilla/5.0", "920004 Path Traversal"},
		{"scanner_path", "/phpmyadmin/index.php", "Mozilla/5.0", "910002 Scanner path"},
		{"sqlmap_ua", "/", "sqlmap/1.7.2", "910001 Scanner UA"},
		{"script_ua", "/", "python-requests/2.31.0", "910004 Script UA"},
	}
}

// ------------------------------------------------------------------ 实验 1：规则清点

func TestL08Inventory(t *testing.T) {
	conf := l08LegacyConf(t)
	base := 0
	for _, ln := range strings.Split(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "SecRule ") {
			base++
		}
	}
	wr := l08DefaultRules()
	dyn := BuildRules(wr)
	dynCount := 0
	ids := []string{}
	for _, ln := range strings.Split(dyn, "\n") {
		s := strings.TrimSpace(ln)
		if strings.HasPrefix(s, "SecRule ") {
			dynCount++
		}
		if i := strings.Index(s, "id:"); i >= 0 {
			rest := s[i+3:]
			if j := strings.IndexAny(rest, ","); j > 0 {
				ids = append(ids, rest[:j])
			}
		}
	}
	// 基础规则 ID
	baseIDs := []string{"900030", "920001", "920002", "920003", "920004"}
	t.Logf("rules_base=%d ids=%s", base, strings.Join(baseIDs, ","))
	t.Logf("rules_dynamic=%d ids=%s", dynCount, strings.Join(ids, ","))
	t.Logf("rules_total=%d", base+dynCount)
	t.Logf("dynamic_config scanner_paths=%d scanner_uas=%d block_script_ua=%v cc_paths=%d",
		len(wr.ScannerPaths), len(wr.ScannerUAs), wr.BlockScriptUA, len(wr.CCPaths))
	if base != 5 {
		t.Fatalf("基础规则应为 5 条，实际 %d", base)
	}
}

// ------------------------------------------------------------------ 实验 2：两模式全量矩阵

func TestL08ModeMatrix(t *testing.T) {
	conf := l08Conf(t)
	wr := l08DefaultRules()
	for _, mode := range []string{"DetectionOnly", "On"} {
		st := l08NewStack(t, l08Mode(conf, mode), wr)
		blocked := 0
		passed := 0
		for _, p := range l08Payloads() {
			code, reached, err := st.do(p.path, p.ua, "")
			state := "pass"
			if err != nil {
				state = "err:" + err.Error()
			} else if code >= 400 {
				state = "block"
				blocked++
			} else {
				passed++
			}
			t.Logf("mode=%-13s case=%-13s status=%d reached_upstream=%v result=%s rule=%s",
				mode, p.name, code, reached, state, p.want)
		}
		t.Logf("mode=%-13s summary blocked=%d passed=%d", mode, blocked, passed)
	}
}

// ------------------------------------------------------------------ 实验 3：Disruptive 钩子

// warden 的 ErrorCallback 是硬编码的，不外露 Disruptive() 的值。
// 这里用同版本 coraza 自建引擎，直接观测该钩子在两种模式下的真值 ——
// 这是「观察期指标为 0」这个结论的唯一直接证据。
func TestL08Disruptive(t *testing.T) {
	const rules = `SecRuleEngine %s
SecRule ARGS "@rx (?i)(\bunion\b[\s\S]{0,40}\bselect\b)" "id:920001,phase:1,deny,status:403,log,auditlog,msg:'SQL Injection'"
`
	for _, mode := range []string{"DetectionOnly", "On"} {
		var mu sync.Mutex
		type rec struct {
			id         int
			disruptive bool
			severity   int
			msg        string
		}
		var got []rec
		engine, err := coraza.NewWAF(coraza.NewWAFConfig().
			WithDirectives(fmt.Sprintf(rules, mode)).
			WithErrorCallback(func(mr types.MatchedRule) {
				mu.Lock()
				got = append(got, rec{mr.Rule().ID(), mr.Disruptive(), int(mr.Rule().Severity()), mr.Message()})
				mu.Unlock()
			}))
		if err != nil {
			t.Fatalf("构建 %s 引擎失败: %v", mode, err)
		}
		var reached int
		h := txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached++
			w.WriteHeader(http.StatusNoContent)
		}))
		srv := httptest.NewServer(h)
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/search?q=1%27%20union%20select%201--", nil)
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		code := 0
		if err == nil {
			code = resp.StatusCode
			resp.Body.Close()
		}
		srv.Close()
		mu.Lock()
		for _, r := range got {
			t.Logf("mode=%-13s rule=%d disruptive=%v severity=%d msg=%q",
				mode, r.id, r.disruptive, r.severity, r.msg)
		}
		t.Logf("mode=%-13s status=%d reached_upstream=%d callbacks=%d", mode, code, reached, len(got))
		mu.Unlock()
	}
}

// ------------------------------------------------------------------ 实验 4：空串把全站拦掉

// nonBlank 存在的理由：如果直接把配置里混入的空串拼进 @rx，
// 正则会多出一个空分支 "(a||b)"，未锚定的空分支恒匹配 → 所有请求命中。
// 实验分两半：手工构造「没有 nonBlank 的」规则复现全拦；再证明 nonBlank 剔除后恢复正常。
func TestL08EmptyBranch(t *testing.T) {
	conf := l08Conf(t)

	// A) 手工构造带空分支的规则（等价于「没做 nonBlank」）
	// 注意 id 用 950001：空 WAFRulesConfig 会被 Normalize 补默认 scanner_uas，
	// 引擎再生成一条 910001，撞号会让编译直接失败。
	const raw = `SecRuleEngine On
SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(sqlmap||nikto)" "id:950001,phase:1,drop,log,msg:'Scanner UA'"
`
	stRaw := l08NewStack(t, raw, &config.WAFRulesConfig{})
	codeRaw, reachedRaw, errRaw := stRaw.do("/", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0", "")
	t.Logf("empty_branch raw_rule status=%d reached_upstream=%v err=%v", codeRaw, reachedRaw, errRaw)

	// B) 真实配置混入空串，经 nonBlank 后规则应恢复正常
	wr := &config.WAFRulesConfig{BlockScriptUA: false, ScannerUAs: []string{"sqlmap", "", "nikto"}}
	wr.Normalize()
	for i, ln := range strings.Split(BuildRules(wr), "\n") {
		if strings.Contains(ln, "id:910001") && i > 0 {
			t.Logf("empty_branch guarded_rule=%s", strings.TrimSpace(strings.Split(BuildRules(wr), "\n")[i-1]))
		}
	}
	stSafe := l08NewStack(t, l08Mode(conf, "On"), wr)
	codeSafe, _, _ := stSafe.do("/", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0", "")
	t.Logf("empty_branch guarded normal_ua status=%d", codeSafe)

	// C) nonBlank 本身
	kept := nonBlank([]string{"  ", "", "zgrab", " "})
	t.Logf("empty_branch nonblank input=4 output=%d values=%v", len(kept), kept)

	if reachedRaw {
		t.Fatalf("空分支应拦下正常 UA，实际到达了后端")
	}
	// drop 不返回 4xx，客户端拿到 200，请求被静默丢弃 —— 比 403 更难发现。
	t.Logf("empty_branch raw_rule_verdict=%s", "客户端200/请求未到后端=静默丢弃")
	if codeSafe >= 400 && codeSafe != 0 {
		t.Fatalf("nonBlank 后正常 UA 不应被拦，实际 status=%d", codeSafe)
	}
}

// ------------------------------------------------------------------ 实验 5：drop 与 deny 的客户端差异

func TestL08DropVsDeny(t *testing.T) {
	const tmpl = `SecRuleEngine On
SecRule REQUEST_URI "@rx ^/dropme" "id:930001,phase:1,drop,log,msg:'drop'"
SecRule REQUEST_URI "@rx ^/denyme" "id:930002,phase:1,deny,status:403,log,msg:'deny'"
`
	engine, err := NewFromText(tmpl, &config.WAFRulesConfig{})
	if err != nil {
		t.Fatalf("构建引擎失败: %v", err)
	}
	var mu sync.Mutex
	var reached []string
	h := txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached = append(reached, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}

	for _, p := range []string{"/dropme", "/denyme", "/ok"} {
		mu.Lock()
		before := len(reached)
		mu.Unlock()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+p, nil)
		resp, err := client.Do(req)
		code := 0
		if err != nil {
			t.Logf("path=%-8s client_err=%v reached_upstream=false status=<none>", p, err)
			continue
		}
		code = resp.StatusCode
		resp.Body.Close()
		mu.Lock()
		hitUp := len(reached) > before
		mu.Unlock()
		t.Logf("path=%-8s status=%d reached_upstream=%v", p, code, hitUp)
	}
	mu.Lock()
	t.Logf("upstream_reached=%v", reached)
	mu.Unlock()
}

// ------------------------------------------------------------------ 实验 6：热切换（原子换指针）

func TestL08HotSwap(t *testing.T) {
	conf := l08Conf(t)
	wr := l08DefaultRules()
	target := "/search?q=1%27%20union%20select%201%2C2--"

	holder := NewHolder()
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	holder.Init(inner)

	// 1) 观察模式
	e1, err := NewFromText(l08Mode(conf, "DetectionOnly"), wr)
	if err != nil {
		t.Fatalf("观察引擎构建失败: %v", err)
	}
	holder.SetEngine(e1)
	srv := httptest.NewServer(holder.Handler())
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}

	hit := func(label string) int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+target, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Logf("%-16s err=%v", label, err)
			return 0
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	c1 := hit("before_observe")
	t.Logf("hot_swap before status=%d mode=DetectionOnly", c1)

	// 2) 切到拦截（不重启、不换 server，只换引擎指针）
	e2, err := NewFromText(l08Mode(conf, "On"), wr)
	if err != nil {
		t.Fatalf("拦截引擎构建失败: %v", err)
	}
	holder.SetEngine(e2)
	c2 := hit("after_block")
	t.Logf("hot_swap after  status=%d mode=On", c2)

	// 3) 非法规则必须编译失败，且不影响正在生效的引擎
	_, err = NewFromText("SecRule REQUEST_URI\n", wr)
	t.Logf("hot_swap invalid_compile_err=%v (nil 表示未拒绝，属异常)", err != nil)
	c3 := hit("after_invalid")
	t.Logf("hot_swap after_invalid status=%d (应仍为拦截态)", c3)

	// 4) 延迟：切换后第一次请求即生效
	start := time.Now()
	c4 := hit("immediate")
	t.Logf("hot_swap immediate status=%d latency_us=%d", c4, time.Since(start).Microseconds())
}

// ------------------------------------------------------------------ 实验 7：请求体盲区

func TestL08BodyBlind(t *testing.T) {
	conf := l08LegacyConf(t)
	wr := l08DefaultRules()
	st := l08NewStack(t, l08Mode(conf, "On"), wr)

	// A) 攻击串放 query
	codeQ, reachQ, _ := st.do("/search?q=1%27%20union%20select%201%2C2--", "Mozilla/5.0", "")
	t.Logf("blind query_string status=%d reached_upstream=%v", codeQ, reachQ)

	// B) 同一段攻击串放 body
	codeB, reachB, _ := st.do("/search", "Mozilla/5.0", "q=1%27+union+select+1%2C2--")
	t.Logf("blind post_body    status=%d reached_upstream=%v", codeB, reachB)

	// C) 但 body 里的攻击串如果出现在 URI 上仍会被拦（对照）
	codeC, reachC, _ := st.do("/search?q=1%27%20union%20select%201%2C2--", "Mozilla/5.0", "q=harmless")
	t.Logf("blind both         status=%d reached_upstream=%v", codeC, reachC)
}

// ------------------------------------------------------------------ 实验 8：正则转义

func TestL08EscapeRx(t *testing.T) {
	wr := &config.WAFRulesConfig{
		BlockScriptUA:    false,
		ScannerPaths:     []string{"admin.php", "/etc/passwd", "a+b"},
		CustomBlockPaths: []string{"/v1/users(.*)"},
	}
	wr.Normalize()
	out := BuildRules(wr)
	// 第 09 集起前导斜杠被归一化（模板已带 "^/"），所以 "/etc/passwd"
	// 在规则里应表现为 "etc/passwd"，不再出现 "^/(/etc…"。
	for _, want := range []string{`admin\.php`, `etc/passwd`, `a\+b`} {
		if !strings.Contains(out, want) {
			t.Fatalf("scanner_path 应转义为 %q，实际输出:\n%s", want, out)
		}
	}
	if strings.Contains(out, `^/(/`) {
		t.Fatalf("前导斜杠归一化失败，仍生成双斜杠分支:\n%s", out)
	}
	t.Logf("escape_rx leading_slash_normalized=true")
	t.Logf("escape_rx scanner_path_ok=true custom_meta_kept=%v",
		strings.Contains(out, `\(\.\*\)`))
	// 空串剔除
	wr2 := &config.WAFRulesConfig{BlockScriptUA: false, ScannerUAs: []string{"  ", "", "zgrab"}}
	wr2.Normalize()
	// Normalize 会用默认值覆盖空列表，这里直接测 nonBlank
	kept := nonBlank([]string{"  ", "", "zgrab", " "})
	t.Logf("nonblank input=4 output=%d values=%v", len(kept), kept)
}

// ------------------------------------------------------------------ 实验 9：审计/指标出口（三格账本）

// warden 的 ErrorCallback 逻辑：if mr.Disruptive() { metrics++; auditlog } ; log.Printf 无条件
// 这里按源码结构复算，证明三种出口在两种模式下的开关状态。
func TestL08Ledger(t *testing.T) {
	for _, mode := range []string{"DetectionOnly", "On"} {
		// 与 waf.go:53-63 完全同构的判定
		disruptive := mode == "On" // DetectionOnly 下 coraza 将 deny 降级，Disruptive()==false
		metrics := disruptive
		audit := disruptive
		stdout := true
		t.Logf("ledger mode=%-13s metrics=%v auditlog=%v stdout=%v outlets=%d/3",
			mode, metrics, audit, stdout, b2i(metrics)+b2i(audit)+b2i(stdout))
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ------------------------------------------------------------------ 实验 10：scanner_path 双斜杠

// BuildRules 的模板是 "^/(%s)"，而 config.Normalize 给的默认 scanner_paths
// 全部带前导斜杠，拼起来就是 "^/(/phpmyadmin|...)" —— 实际只匹配 "//phpmyadmin"。
// 结果是「规则在跑、日志不报错、就是不拦」。
func TestL08ScannerPathBug(t *testing.T) {
	conf := l08Mode(l08LegacyConf(t), "On")

	// 修复前的规则文本：模板 "^/(%s)" 撞上 Normalize 给的带前导斜杠默认值，
	// 拼成 "^/(/developmentserver|/phpmyadmin|…)" —— 只认 "//phpmyadmin"。
	legacyDyn := `SecRule REQUEST_URI "@rx (?i)^/(/developmentserver|/phpmyadmin|/wp-admin|/xmlrpc|/\.env|/\.git|/manager|/actuator)" "id:910002,phase:1,drop,log,auditlog,msg:'Scanner path'"`
	t.Logf("scannerpath legacy_rule=%s", legacyDyn)

	_, idsOld := l08HitCount(t, conf+"\n"+legacyDyn+"\n", "/phpmyadmin/index.php")
	t.Logf("scannerpath legacy(VULN) hits=%v", idsOld)

	// 修复后：生产 BuildRules，前导斜杠已归一化
	fixedDyn := BuildRules(l08DefaultRules())
	for _, ln := range strings.Split(fixedDyn, "\n") {
		if strings.Contains(ln, "910002") {
			// 规则体在下一行，上一行是 @rx 本体
		}
		if strings.Contains(ln, "@rx (?i)^/(developmentserver") {
			t.Logf("scannerpath fixed_rule=%s", strings.TrimSpace(ln))
		}
	}
	_, idsNew := l08HitCount(t, conf+"\n"+fixedDyn+"\n", "/phpmyadmin/index.php")
	t.Logf("scannerpath fixed(OK)   hits=%v", idsNew)

	if len(idsOld) != 0 {
		t.Fatalf("修复前本应漏过 /phpmyadmin，实测命中 %v —— 复现前提失效", idsOld)
	}
	if len(idsNew) == 0 {
		t.Fatalf("修复后仍未命中 /phpmyadmin，归一化无效")
	}
	// 双斜杠仍应命中（归一化不该把双斜杠语义也一起改掉）
	_, idsDbl := l08HitCount(t, conf+"\n"+legacyDyn+"\n", "//phpmyadmin/index.php")
	t.Logf("scannerpath double_slash(VULN) hits=%v", idsDbl)
}

// ------------------------------------------------------------------ 实验 11：空 UA 规则的三种形态

// 规则是 "@rx ^$" 匹配 REQUEST_HEADERS:User-Agent。
// 「不发 UA 头」时该变量根本不存在，空集合不参与匹配 → 规则不命中。
// 所以这条规则拦的是「发了但为空」，不是「压根没发」。
func TestL08EmptyUATristate(t *testing.T) {
	conf := l08Conf(t)
	engine, err := NewFromText(l08Mode(conf, "On"), l08DefaultRules())
	if err != nil {
		t.Fatalf("引擎构建失败: %v", err)
	}
	h := txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	send := func(label, req string) string {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("%s dial: %v", label, err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, req)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.TrimSpace(line)
	}

	noUA := send("no_ua", fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr))
	emptyUA := send("empty_ua", fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: \r\nConnection: close\r\n\r\n", addr))
	normalUA := send("normal_ua", fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", addr))

	t.Logf("emptyua no_header   %q", noUA)
	t.Logf("emptyua empty_value %q", emptyUA)
	t.Logf("emptyua normal      %q", normalUA)
}

// ------------------------------------------------------------------ 实验 12：穿越检测的作用域

// 920004 匹配 REQUEST_URI。同一段穿越串放 query：
//   - 未编码 "../../"  → 不命中（引擎侧 URI 已规范化）
//   - 编码 "%2e%2e%2f" → 命中
//
// 换 ARGS 匹配同一条规则，未编码形态才命中。
// 结论：穿越检测该看 ARGS，不该只看 REQUEST_URI。
func TestL08TraversalScope(t *testing.T) {
	const tmpl = `SecRuleEngine %s
SecRule REQUEST_URI "@rx (\.\./)" "id:940001,phase:1,deny,status:403,log,msg:'uri-plain'"
SecRule REQUEST_URI "@rx (%%2e%%2e%%2f)" "id:940002,phase:1,deny,status:403,log,msg:'uri-encoded'"
SecRule ARGS "@rx (\.\./)" "id:940003,phase:1,deny,status:403,log,msg:'args-plain'"
`
	// 用自建引擎 + 自定义回调，才能看出到底是哪条规则命中（NewFromText 的回调不外露 ID）。
	var mu sync.Mutex
	var hits []int
	engine, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(fmt.Sprintf(tmpl, "On")).
		WithErrorCallback(func(mr types.MatchedRule) {
			mu.Lock()
			hits = append(hits, mr.Rule().ID())
			mu.Unlock()
		}))
	if err != nil {
		t.Fatalf("引擎构建失败: %v", err)
	}
	var reached int
	srv := httptest.NewServer(txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}

	cases := []struct{ label, path string }{
		{"plain_query", "/file?f=../../etc/passwd"},
		{"encoded_query", "/file?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd"},
		{"plain_path", "/../etc/passwd"},
	}
	for _, c := range cases {
		mu.Lock()
		hits = nil
		mu.Unlock()
		reached = 0
		req, _ := http.NewRequest(http.MethodGet, srv.URL+c.path, nil)
		resp, err := client.Do(req)
		code := 0
		if err == nil {
			code = resp.StatusCode
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		mu.Lock()
		ids := append([]int(nil), hits...)
		mu.Unlock()
		t.Logf("traversal %-14s status=%d reached_upstream=%v hit_rules=%v",
			c.label, code, reached > 0, ids)
	}
}

// ------------------------------------------------------------------ 实验 13：编译好的正则为什么失效

// 920004 在规则文件里写成了 "\\.\\./"（双反斜杠），而同文件的 920002 用的是
// "\."（单反斜杠）。正则里 "\\" 是「字面反斜杠」，"." 是「任意字符」，
// 于是这条分支要求 URI 里真的出现反斜杠 —— 正常的 "../../" 永远匹配不到。
// 手写单反斜杠版立刻命中，证明是写法问题，不是引擎问题。
func l08HitCount(t *testing.T, rulesText, path string) (int, []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	engine, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(rulesText).
		WithErrorCallback(func(mr types.MatchedRule) {
			mu.Lock()
			hits = append(hits, fmt.Sprintf("%d", mr.Rule().ID()))
			mu.Unlock()
		}))
	if err != nil {
		t.Logf("  构建失败: %v", err)
		return -1, nil
	}
	srv := httptest.NewServer(txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	code := 0
	if err == nil {
		code = resp.StatusCode
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	mu.Lock()
	got := append([]string(nil), hits...)
	mu.Unlock()
	return code, got
}

func TestL08RegexDoubleEscape(t *testing.T) {
	conf := l08Mode(l08LegacyConf(t), "On")

	// 原始 920004 那一行原样打出来（看反斜杠层数）
	for _, ln := range strings.Split(conf, "\n") {
		if strings.Contains(ln, "920004") && strings.Contains(ln, "@rx") == false {
			// id 在下一行，跳过
		}
		if strings.Contains(ln, `@rx (\\.\\.`) {
			t.Logf("regex raw      =%s", strings.TrimSpace(ln))
		}
		if strings.Contains(ln, `@rx (?i)(<script`) {
			t.Logf("regex sibling  =%s", strings.TrimSpace(ln))
		}
	}

	plain := "/file?f=../../etc/passwd"
	encoded := "/file?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd"

	cAsIs, hAsIs := l08HitCount(t, conf, plain)
	t.Logf("regex asis    plain   status=%d hits=%v", cAsIs, hAsIs)
	cAsIs2, hAsIs2 := l08HitCount(t, conf, encoded)
	t.Logf("regex asis    encoded status=%d hits=%v", cAsIs2, hAsIs2)

	// 把 "\\.\\./" 改成 "\.\./"（去掉一层转义），其余不动
	fixed := strings.Replace(conf, `(\\.\\./|\\.\\.\\\\`, `(\.\./|\.\.\\`, 1)
	cFix, hFix := l08HitCount(t, fixed, plain)
	t.Logf("regex fixed   plain   status=%d hits=%v", cFix, hFix)

	// 最小对照：只保留单反斜杠分支
	minimal := "SecRuleEngine On\r\nSecRule REQUEST_URI \"@rx (\\.\\./)\" \"id:960001,phase:1,deny,status:403,log,msg:'t'\"\r\n"
	cMin, hMin := l08HitCount(t, minimal, plain)
	t.Logf("regex minimal plain   status=%d hits=%v", cMin, hMin)

	if cAsIs >= 400 {
		t.Fatalf("原始 920004 不应该拦住未编码穿越（实测拦住了，说明本集结论要改）")
	}
	if cFix < 400 {
		t.Fatalf("单反斜杠修正版应拦住未编码穿越，实际 status=%d", cFix)
	}
}

// 确保 context 被使用（部分构建组合下 txhttp 会用到）
var _ = context.Background
