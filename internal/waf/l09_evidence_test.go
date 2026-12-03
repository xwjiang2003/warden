package waf

// 第 09 集 G1 真源码实验：把第 08 集发现的四个洞逐条补上，用同一批请求
// 在「修复前 / 修复后」两套规则上各跑一遍，数字直接对照。
//
// 判据用「请求有没有到后端」（reached）：drop 类规则让客户端拿到 200，
// 但请求根本没到内层处理器——这正是第 08 集最坑的一条。
//
// 副作用约束：不启后台 goroutine、不写 auditlog、不改系统状态。

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"

	"warden/internal/config"
)

// ------------------------------------------------------------------ 请求样本

// l09Probe.ua 取值：
//
//	""      → 正常浏览器 UA
//	"empty" → 发了头但值为空（裸 TCP，Go 客户端会吃掉空头）
//	"miss"  → 完全不发（裸 TCP）
//	其它    → 该字符串即 UA
type l09Probe struct {
	name string
	path string
	body string
	ua   string
}

// l09Attacks 与第 08 集八行规则表同一批样本，便于逐行对照
func l09Attacks() []l09Probe {
	return []l09Probe{
		{"no_ua", "/", "", "miss"},
		{"sqli", "/search?q=1%27%20union%20select%201%2C2--", "", ""},
		{"xss", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "", ""},
		{"rce", "/run?cmd=%3Bwhoami", "", ""},
		{"traversal", "/f?p=../../etc/passwd", "", ""},
		{"scanner_path", "/phpmyadmin/index.php", "", ""},
		{"sqlmap_ua", "/", "", "sqlmap/1.7"},
		{"script_ua", "/", "", "python-requests/2.31"},
	}
}

// ------------------------------------------------------------------ 引擎

type l09Stack struct {
	mu   sync.Mutex
	hits int
}

// l09Wrap 用规则文本建真实处理链；内层处理器固定回 204，回 204 即「到了后端」
func l09Wrap(t *testing.T, rulesText string) *httptest.Server {
	t.Helper()
	engine, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(rulesText))
	if err != nil {
		t.Fatalf("编译规则失败: %v", err)
	}
	s := &l09Stack{}
	srv := httptest.NewServer(txhttp.WrapHandler(engine, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits++
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(srv.Close)
	return srv
}

// l09Raw 用裸 TCP 发一个请求，返回状态码。读不到状态行返回 0（连接被 drop）。
func l09Raw(t *testing.T, srv *httptest.Server, p l09Probe) int {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("%s dial: %v", p.name, err)
	}
	defer conn.Close()
	method := "GET"
	if p.body != "" {
		method = "POST"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: h\r\n", method, p.path)
	switch p.ua {
	case "empty":
		b.WriteString("User-Agent: \r\n")
	case "miss":
		// 什么都不写
	default:
		fmt.Fprintf(&b, "User-Agent: %s\r\n", p.ua)
	}
	if p.body != "" {
		fmt.Fprintf(&b, "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n", len(p.body))
	}
	b.WriteString("Connection: close\r\n\r\n")
	if p.body != "" {
		b.WriteString(p.body)
	}
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return 0
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	code := 0
	fmt.Sscanf(strings.TrimSpace(line), "HTTP/1.1 %d", &code)
	return code
}

// l09Run 返回 (状态码, 是否到后端)
func l09Run(t *testing.T, srv *httptest.Server, p l09Probe) (int, bool) {
	t.Helper()
	if p.ua == "empty" || p.ua == "miss" {
		code := l09Raw(t, srv, p)
		return code, code == http.StatusNoContent
	}
	var body io.Reader
	method := http.MethodGet
	if p.body != "" {
		body = strings.NewReader(p.body)
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, srv.URL+p.path, body)
	if err != nil {
		t.Fatalf("%s: %v", p.name, err)
	}
	if p.body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	ua := p.ua
	if ua == "" {
		ua = "Mozilla/5.0"
	}
	req.Header.Set("User-Agent", ua)
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, resp.StatusCode == http.StatusNoContent
}

// l09Pair 两套规则：修复前（legacy）与修复后（生产 BuildRules）
func l09Pair(t *testing.T) (*httptest.Server, *httptest.Server) {
	t.Helper()
	legacyConf := l08Mode(l08LegacyConf(t), "On")
	fixedConf := l08Mode(l08Conf(t), "On")
	// 修复前的动态规则，逐条手写：BuildRules 已修，拿它当基线就测不出差异。
	// 三处与生产默认值一致：scanner_uas 6 条、scanner_paths 8 条（带前导斜杠）、
	// block_script_ua 的内置 UA 列表。
	legacyDyn := `SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(zgrab|masscan|sqlmap|nikto|acunetix|dirbuster)" "id:910001,phase:1,drop,log,auditlog,msg:'Scanner UA'"
SecRule REQUEST_URI "@rx (?i)^/(/developmentserver|/phpmyadmin|/wp-admin|/xmlrpc|/\.env|/\.git|/manager|/actuator)" "id:910002,phase:1,drop,log,auditlog,msg:'Scanner path'"
SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(Go-http-client|python-requests|curl|wget|axios|okhttp|Java)" "id:910004,phase:1,drop,log,auditlog,msg:'Script/bot UA'"`
	return l09Wrap(t, legacyConf+"\n"+legacyDyn+"\n"),
		l09Wrap(t, fixedConf+"\n"+BuildRules(l08DefaultRules())+"\n")
}

// ------------------------------------------------------------------ 实验 1：八条攻击的修复矩阵

func TestL09FixMatrix(t *testing.T) {
	srvOld, srvNew := l09Pair(t)
	passOld, passNew := 0, 0
	for _, p := range l09Attacks() {
		cOld, rOld := l09Run(t, srvOld, p)
		cNew, rNew := l09Run(t, srvNew, p)
		if rOld {
			passOld++
		}
		if rNew {
			passNew++
		}
		t.Logf("matrix %-14s legacy code=%-3d reached=%-5v | fixed code=%-3d reached=%-5v",
			p.name, cOld, rOld, cNew, rNew)
	}
	t.Logf("matrix passed legacy=%d/8 fixed=%d/8", passOld, passNew)
	if passOld != 3 {
		t.Fatalf("修复前应有 3 条到达后端，实测 %d", passOld)
	}
	if passNew != 0 {
		t.Fatalf("修复后不应有攻击到达后端，实测 %d", passNew)
	}
}

// ------------------------------------------------------------------ 实验 2：空 UA 三态

func TestL09UATristate(t *testing.T) {
	srvOld := l09Wrap(t, l08Mode(l08LegacyConf(t), "On"))
	srvNew := l09Wrap(t, l08Mode(l08Conf(t), "On"))
	label := map[string]string{"": "has_value", "empty": "empty_value", "miss": "no_header"}
	for _, mode := range []string{"", "empty", "miss"} {
		p := l09Probe{name: "ua", path: "/", ua: mode}
		cOld, rOld := l09Run(t, srvOld, p)
		cNew, rNew := l09Run(t, srvNew, p)
		t.Logf("uatri %-12s legacy code=%-3d reached=%-5v | fixed code=%-3d reached=%-5v",
			label[mode], cOld, rOld, cNew, rNew)
	}
}

// ------------------------------------------------------------------ 实验 3：穿越四种形态

func TestL09Traversal(t *testing.T) {
	srvOld, srvNew := l09Pair(t)
	forms := []l09Probe{
		{"plain", "/f?p=../../etc/passwd", "", ""},
		{"backslash", "/f?p=..\\..\\windows\\win.ini", "", ""},
		{"encoded", "/f?p=%2e%2e%2fetc%2fpasswd", "", ""},
		{"double_enc", "/f?p=%252e%252e%252fetc", "", ""},
	}
	for _, p := range forms {
		cOld, rOld := l09Run(t, srvOld, p)
		cNew, rNew := l09Run(t, srvNew, p)
		t.Logf("traversal %-11s legacy code=%-3d reached=%-5v | fixed code=%-3d reached=%-5v",
			p.name, cOld, rOld, cNew, rNew)
	}
}

// ------------------------------------------------------------------ 实验 4：请求体为什么必须同时改 phase

func TestL09BodyPhase(t *testing.T) {
	// 三档对照：关体检测 / 开了但规则还在 phase1 / 开且规则到 phase2
	cases := []struct{ name, access, phase string }{
		{"access_off_ph1", "Off", "1"},
		{"access_on_ph1", "On", "1"},
		{"access_on_ph2", "On", "2"},
	}
	const rule = `SecRule ARGS "@rx (?i)(\bunion\b[\s\S]{0,40}\bselect\b)" "id:920001,phase:PH,deny,status:403,log,msg:'SQLi'"`
	for _, c := range cases {
		conf := fmt.Sprintf("SecRuleEngine On\nSecRequestBodyAccess %s\n", c.access) +
			strings.ReplaceAll(rule, "PH", c.phase) + "\n"
		srv := l09Wrap(t, conf)
		code, reached := l09Run(t, srv, l09Probe{"sqli_body", "/search", "q=1+union+select+2", ""})
		t.Logf("bodyphase %-15s code=%-3d reached=%v", c.name, code, reached)
	}
}

// ------------------------------------------------------------------ 实验 5：误伤面

// l09Benign 十二条真实站点会出现的正常请求。
// 用修复后的规则跑：凡是被拦的都是误伤。
func l09Benign() []l09Probe {
	path := func(s string) l09Probe { return l09Probe{name: s, path: s} }
	return []l09Probe{
		path("/"),
		path("/search?q=golang+http+client"),
		path("/search?q=select+name+from+users"), // SQL 教程搜索
		path("/blog/2024/sql-join-explained"),
		path("/blog/whoami-is-what-command"),
		path("/docs/js/alert-function"),
		path("/docs/js/document.cookie"),
		path("/api/v1/orders?status=paid&page=2"),
		path("/static/js/app.3f2a1b.js"),
		path("/images/logo.png"),
		path("/admin.php/login"), // 业务后台
		path("/wp-admin/"),       // 客户用 WordPress
	}
}

func TestL09FalsePositive(t *testing.T) {
	_, srv := l09Pair(t)
	hit := 0
	for _, p := range l09Benign() {
		code, reached := l09Run(t, srv, p)
		mark := ""
		if !reached {
			hit++
			mark = "   <== 误伤"
		}
		t.Logf("benign %-40s code=%-3d reached=%-5v%s", p.path, code, reached, mark)
	}
	t.Logf("falsepositive hit=%d/%d rate=%.0f%%", hit, len(l09Benign()),
		100*float64(hit)/float64(len(l09Benign())))
}

// ------------------------------------------------------------------ 实验 6：自定义规则补覆盖

func TestL09CustomRule(t *testing.T) {
	for _, st := range []int{403, 444} {
		wr := &config.WAFRulesConfig{
			BlockScriptUA:     false,
			CustomBlockPaths:  []string{"/internal/metrics", "/debug/pprof"},
			CustomBlockStatus: st,
		}
		wr.Normalize()
		srv := l09Wrap(t, l08Mode(l08Conf(t), "On")+"\n"+BuildRules(wr)+"\n")
		for _, path := range []string{"/internal/metrics", "/debug/pprof/heap", "/api/v1/orders"} {
			code, reached := l09Run(t, srv, l09Probe{path, path, "", ""})
			t.Logf("custom status=%d path=%-20s code=%-4d reached=%v", st, path, code, reached)
		}
	}
}

// ------------------------------------------------------------------ 实验 7：收窄规则的双指标

// 误伤的两条都来自「规则比攻击面更宽」：
//  1. SQLi 正则里的 "\bselect\b.+?\bfrom\b" 会把「select 字段 from 表」这种
//     SQL 教程搜索判成注入；
//  2. scanner_paths 默认值里的 "/wp-admin" 会把用 WordPress 的客户站点全拦。
//
// 收窄不是放松：攻击矩阵里的样本仍应全部命中。
func TestL09NarrowRule(t *testing.T) {
	// 只保留 union...select 与时间盲注分支，去掉宽泛的 select...from
	narrow := strings.Replace(l08Conf(t),
		`\bselect\b.+?\bfrom\b|`, "", 1)

	wrOld := l08DefaultRules()
	wrNew := &config.WAFRulesConfig{BlockScriptUA: true}
	wrNew.Normalize()
	wrNew.ScannerPaths = []string{
		"developmentserver", "phpmyadmin", "xmlrpc",
		".env", ".git", "manager", "actuator",
	} // 去掉 wp-admin：客户业务路径，不该默认拦

	srvOld := l09Wrap(t, l08Mode(l08Conf(t), "On")+"\n"+BuildRules(wrOld)+"\n")
	srvNew := l09Wrap(t, l08Mode(narrow, "On")+"\n"+BuildRules(wrNew)+"\n")

	count := func(srv *httptest.Server, set []l09Probe) int {
		n := 0
		for _, p := range set {
			if _, reached := l09Run(t, srv, p); !reached {
				n++
			}
		}
		return n
	}

	atkOld := count(srvOld, l09Attacks())
	atkNew := count(srvNew, l09Attacks())
	fpOld := count(srvOld, l09Benign())
	fpNew := count(srvNew, l09Benign())

	t.Logf("narrow attacks_blocked old=%d/8 new=%d/8", atkOld, atkNew)
	t.Logf("narrow false_positive  old=%d/12 new=%d/12", fpOld, fpNew)
	t.Logf("narrow rates          old: block=%.0f%% fp=%.0f%% | new: block=%.0f%% fp=%.0f%%",
		100*float64(atkOld)/8, 100*float64(fpOld)/12,
		100*float64(atkNew)/8, 100*float64(fpNew)/12)

	if atkNew != atkOld {
		t.Fatalf("收窄后拦截数下降（%d → %d），不是等价收窄", atkOld, atkNew)
	}
	if fpNew >= fpOld {
		t.Fatalf("收窄后误伤未下降（%d → %d）", fpOld, fpNew)
	}
}
