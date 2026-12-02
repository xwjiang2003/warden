// EP04 课程实验：X-Forwarded-For 信任链。
// 直接调用 warden/internal/util 与 warden/internal/router 真源码，
// 不复制算法，避免课件与仓库实现漂移。
//
// 用法：go run ./cmd/l04lab
// 输出分三段：信任链表、反代 e2e、RealIPMiddleware 下游一致性。
package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"

	"warden/internal/config"
	"warden/internal/router"
	"warden/internal/util"
)

type trustCase struct {
	name       string
	trusted    []string
	trustLocal bool
	peer       string
	xff        string
	xri        string
	want       string
}

func req(peer, xff, xri string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	r.RemoteAddr = peer
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if xri != "" {
		r.Header.Set("X-Real-IP", xri)
	}
	return r
}

func trustChain() {
	cases := []trustCase{
		{"无信任名单：伪造 XFF 被忽略", nil, false, "203.0.113.9:5555", "1.2.3.4", "", "203.0.113.9"},
		{"无信任名单：伪造 127.0.0.1 也被忽略", nil, false, "203.0.113.9:5555", "127.0.0.1", "", "203.0.113.9"},
		{"默认只信回环：同机代理追加真实 IP", nil, true, "127.0.0.1:5000", "1.2.3.4, 203.0.113.77", "", "203.0.113.77"},
		{"默认不信公网代理：直连请求伪造无效", nil, true, "198.51.100.7:5000", "1.2.3.4, 203.0.113.77", "", "198.51.100.7"},
		{"多级可信代理：跳过右侧 10.0.0.5", []string{"127.0.0.1/32", "10.0.0.0/8"}, false, "127.0.0.1:5000", "1.2.3.4, 203.0.113.77, 10.0.0.5", "", "203.0.113.77"},
		{"最右段才是最近客户端：不能继续往左找", []string{"127.0.0.1/32", "10.0.0.0/8"}, false, "127.0.0.1:5000", "203.0.113.77, 10.0.0.5, 1.2.3.4", "", "1.2.3.4"},
		{"带空格的链：TrimSpace", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "  1.2.3.4 ,  203.0.113.77  ", "", "203.0.113.77"},
		{"XFF 段带端口：去端口后比较", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "1.2.3.4, 203.0.113.77:8123", "", "203.0.113.77"},
		{"夹着非法段：丢弃非法段继续向左", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "not-an-ip, 203.0.113.77", "", "203.0.113.77"},
		{"XFF 全是垃圾值：退回最近一跳", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "evil, also-evil", "", "127.0.0.1"},
		{"XFF 缺失：采用 X-Real-IP", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "", "203.0.113.77", "203.0.113.77"},
		{"XFF 优先于伪造的 X-Real-IP", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "203.0.113.77", "8.8.8.8", "203.0.113.77"},
		{"X-Real-IP 落在可信网段：拒绝并回退", []string{"127.0.0.1/32", "10.0.0.0/8"}, false, "127.0.0.1:5000", "", "10.0.0.9", "127.0.0.1"},
		{"IPv6 客户端：去方括号与端口", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "2001:db8::99", "", "2001:db8::99"},
		{"IPv6 段带方括号端口", []string{"127.0.0.1/32"}, false, "127.0.0.1:5000", "[2001:db8::99]:443", "", "2001:db8::99"},
		{"整条链全可信：没有不可信地址则回退", []string{"127.0.0.1/32", "10.0.0.0/8"}, false, "127.0.0.1:5000", "10.0.0.8, 10.0.0.9", "", "127.0.0.1"},
	}

	fmt.Println("实验 A｜ClientIPResolver 信任链（直接调用仓库真源码）")
	fmt.Println(strings.Repeat("-", 78))
	pass := 0
	for i, c := range cases {
		r := util.NewClientIPResolver(c.trusted, c.trustLocal)
		got := r.ClientIP(req(c.peer, c.xff, c.xri))
		ok := got == c.want
		if ok {
			pass++
		}
		fmt.Printf("场景 %02d | %s\n", i+1, c.name)
		fmt.Printf("  trusted=%v local=%v\n  peer=%s\n  XFF=%q X-Real-IP=%q\n", c.trusted, c.trustLocal, c.peer, c.xff, c.xri)
		fmt.Printf("  result=%s want=%s match=%v\n\n", got, c.want, ok)
	}

	fmt.Println("补充｜单 IP 与 CIDR 的匹配边界")
	exact := util.NewClientIPResolver([]string{"192.0.2.10"}, false)
	cidr := util.NewClientIPResolver([]string{"192.0.2.0/24"}, false)
	fmt.Printf("  单 IP 192.0.2.10：trusts(.10)=%v trusts(.11)=%v\n", exact.Trusts(net.ParseIP("192.0.2.10")), exact.Trusts(net.ParseIP("192.0.2.11")))
	fmt.Printf("  CIDR 192.0.2.0/24：trusts(.10)=%v trusts(.11)=%v\n", cidr.Trusts(net.ParseIP("192.0.2.10")), cidr.Trusts(net.ParseIP("192.0.2.11")))

	fmt.Printf("RESULT: %d/%d PASS\n", pass, len(cases))
	if pass != len(cases) {
		os.Exit(1)
	}
}

func e2e() {
	fmt.Println("\n实验 B｜ReverseProxy 后端实际收到的转发头（真实 HTTP 上游）")
	fmt.Println(strings.Repeat("-", 78))
	var gotXFF, gotXRI string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotXRI = r.Header.Get("X-Real-IP")
		fmt.Fprintf(w, "X-Forwarded-For=%s\nX-Real-IP=%s\n", gotXFF, gotXRI)
	}))
	defer upstream.Close()

	rt, err := router.New(&config.Config{Backend: upstream.URL}, nil)
	if err != nil {
		panic(err)
	}

	scenarios := []struct {
		name    string
		trusted []string
		peer    string
		xff     string
		xri     string
	}{
		{"直连 warden：对端不可信，伪造头必须消失", nil, "198.51.100.7:51000", "1.2.3.4", "1.2.3.4"},
		{"同机 nginx：可信对端，取右侧真实客户端", []string{"127.0.0.1/32"}, "127.0.0.1:51000", "1.2.3.4, 203.0.113.77", "1.2.3.4"},
	}
	for i, s := range scenarios {
		util.SetTrustedProxies(s.trusted, false)
		gotXFF, gotXRI = "", ""
		r := httptest.NewRequest(http.MethodGet, "http://www.example.com/page", nil)
		r.RemoteAddr = s.peer
		r.Header.Set("X-Forwarded-For", s.xff)
		r.Header.Set("X-Real-IP", s.xri)
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, r)
		fmt.Printf("场景 %d | %s\n  client -> warden: peer=%s XFF=%q X-Real-IP=%q\n", i+1, s.name, s.peer, s.xff, s.xri)
		fmt.Printf("  warden -> backend: XFF=%q X-Real-IP=%q status=%d\n\n", gotXFF, gotXRI, rec.Code)
	}
	util.SetTrustedProxies(nil, false)
}

func middleware() {
	fmt.Println("实验 C｜RealIPMiddleware 写回后，下游看到的唯一答案")
	fmt.Println(strings.Repeat("-", 78))
	util.SetTrustedProxies([]string{"127.0.0.1/32"}, false)
	r := req("127.0.0.1:51000", "1.2.3.4, 203.0.113.77", "1.2.3.4")

	h := util.RealIPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) {
		fmt.Printf("  下游 RemoteAddr=%q\n", in.RemoteAddr)
		fmt.Printf("  下游 XFF=%q X-Real-IP=%q\n", in.Header.Get("X-Forwarded-For"), in.Header.Get("X-Real-IP"))
		fmt.Printf("  下游再调 ClientIP=%q\n", util.ClientIP(in))
	}))
	h.ServeHTTP(httptest.NewRecorder(), r)
	util.SetTrustedProxies(nil, false)
}

func main() {
	trustChain()
	e2e()
	middleware()
}
