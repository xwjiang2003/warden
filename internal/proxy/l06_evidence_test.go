package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"warden/internal/config"
)

// 第 06 集课程实验：所有画面数字必须从这里跑出来。
// 命名统一 l06 前缀，避免与既有 *_test.go 的辅助函数冲突。

func l06Cfg(pow config.PoWConfig) config.CCDefenseConfig {
	cfg := config.CCDefenseConfig{
		Enabled: true, ChallengeCookieKey: "l06-secret",
		Pow: pow,
	}
	cfg.Normalize()
	return cfg
}

func TestL06EvidenceMatrix(t *testing.T) {
	def := l06Cfg(config.PoWConfig{})
	t.Logf("matrix_default low=%s mid=%s high=%s pow_enabled=%v",
		def.ChallengeByRisk.Low, def.ChallengeByRisk.Mid, def.ChallengeByRisk.High, def.Pow.Enabled)

	custom := config.CCDefenseConfig{
		Enabled: true, ChallengeCookieKey: "l06-secret",
		ChallengeByRisk: config.ChallengeByRiskConfig{Low: "pow", Mid: "weird", High: "captcha"},
	}
	custom.Normalize()
	t.Logf("matrix_custom_invalid low=%s mid=%s high=%s",
		custom.ChallengeByRisk.Low, custom.ChallengeByRisk.Mid, custom.ChallengeByRisk.High)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })

	// 默认三档：页面标记
	h := NewCCDefense(l06Cfg(config.PoWConfig{}), config.IPCheckConfig{}, nil, next, nil, nil)
	for _, c := range []struct {
		lvl    ChallengeLevel
		marker string
	}{
		{ChallengeLow, "__cc_silent_verify"},
		{ChallengeMid, "依次点击数字"},
		{ChallengeHigh, "__cc_slider_verify"},
	} {
		rec := httptest.NewRecorder()
		h.serveChallenge(rec, httptest.NewRequest(http.MethodGet, "/p", nil), "1.2.3.4", c.lvl)
		t.Logf("serve level=%d status=%d marker_present=%v", c.lvl, rec.Code, strings.Contains(rec.Body.String(), c.marker))
	}

	// pow 档但引擎未启用 → 回退点选
	noPow := config.CCDefenseConfig{
		Enabled: true, ChallengeCookieKey: "l06-secret",
		ChallengeByRisk: config.ChallengeByRiskConfig{Low: "pow"},
	}
	noPow.Normalize()
	h2 := NewCCDefense(noPow, config.IPCheckConfig{}, nil, next, nil, nil)
	rec := httptest.NewRecorder()
	h2.serveChallenge(rec, httptest.NewRequest(http.MethodGet, "/p", nil), "1.2.3.4", ChallengeLow)
	t.Logf("pow_disabled_fallback status=%d captcha_present=%v", rec.Code, strings.Contains(rec.Body.String(), "依次点击数字"))

	// 引擎无条件创建，Pow.Enabled 只控制整页 pow 档
	t.Logf("pow_engine_always_created h.pow!=nil=%v enabled=%v", h2.pow != nil, h2.pow.Enabled())
}

func TestL06EvidencePoWCost(t *testing.T) {
	cfg := l06Cfg(config.PoWConfig{Enabled: true, DifficultyMin: 12, DifficultyMax: 16, TTLSec: 60})
	p := newPoWChallenge(cfg.Pow, cfg.ChallengeCookieKey)
	t.Logf("difficulty_min=%d difficulty_max=%d ttl=%ds max_cap=24", cfg.Pow.DifficultyMin, cfg.Pow.DifficultyMax, cfg.Pow.TTLSec)

	const rounds = 20
	const verifyRounds = 200000
	for _, d := range []int{6, 12, 16} {
		var triesSum, solveNsSum int64
		var nonce, sig, sol string
		var diff, exp int64
		for i := 0; i < rounds; i++ {
			nonce, diff, exp, sig = p.issueWithDifficulty("1.2.3.4", d, "/api")
			t0 := time.Now()
			sol = solvePoW(nonce, int(diff))
			solveNsSum += time.Since(t0).Nanoseconds()
			n, _ := strconv.Atoi(sol)
			triesSum += int64(n)
		}
		// 单次 verify 低于本机时钟分辨率，用 2000 次循环取均值；每次清 seen 模拟不同 nonce。
		t0 := time.Now()
		for i := 0; i < verifyRounds; i++ {
			p.seen = nil
			if !p.verify("1.2.3.4", nonce, sig, diff, exp, sol, "/api") {
				t.Fatalf("diff=%d 合法解被拒绝", d)
			}
		}
		verifyNs := time.Since(t0).Nanoseconds()
		t.Logf("diff=%2d theoretical=2^%d=%d avg_tries=%d avg_solve_us=%.1f avg_verify_us=%.3f cost_ratio=%.0fx",
			d, d, 1<<uint(d), triesSum/rounds,
			float64(solveNsSum/rounds)/1e3, float64(verifyNs)/verifyRounds/1e3,
			float64(solveNsSum/rounds)/float64(verifyNs/verifyRounds))
	}
	t.Logf("silent_actual_difficulty=%d (min/2 clamped 4..16) config_silent_difficulty=%d", p.silentDifficulty(), cfg.Pow.SilentDifficulty)
}

func TestL06EvidencePoWBindings(t *testing.T) {
	cfg := l06Cfg(config.PoWConfig{Enabled: true, DifficultyMin: 12, DifficultyMax: 16, TTLSec: 60})
	nonce, diff, exp, sig := newPoWChallenge(cfg.Pow, cfg.ChallengeCookieKey).issue("1.2.3.4", ChallengeMid, "/target")
	p := newPoWChallenge(cfg.Pow, cfg.ChallengeCookieKey)
	sol := solvePoW(nonce, int(diff))
	solNum, _ := strconv.Atoi(sol)

	expired := time.Now().Add(-time.Second).Unix()
	cases := []struct {
		name             string
		ip, n, s, target string
		d, e             int64
	}{
		{"wrong_solution", "1.2.3.4", nonce, sig, "/target", diff, exp},
		{"tampered_sig", "1.2.3.4", nonce, "deadbeef", "/target", diff, exp},
		{"changed_ip", "9.9.9.9", nonce, sig, "/target", diff, exp},
		{"changed_target", "1.2.3.4", nonce, sig, "/elsewhere", diff, exp},
		{"changed_difficulty", "1.2.3.4", nonce, sig, "/target", diff + 1, exp},
		{"expired", "1.2.3.4", nonce, p.sign(nonce, diff, expired, "1.2.3.4", "/target"), "/target", diff, expired},
	}
	for _, c := range cases {
		s := sol
		if c.name == "wrong_solution" {
			s = wrongPoW(nonce, strconv.FormatInt(diff, 10))
		}
		ok := p.verify(c.ip, c.n, c.s, c.d, c.e, s, c.target)
		t.Logf("reject_case=%-18s accepted=%v", c.name, ok)
		if ok {
			t.Fatalf("%s 应拒绝", c.name)
		}
	}
	first := p.verify("1.2.3.4", nonce, sig, diff, exp, sol, "/target")
	replay := p.verify("1.2.3.4", nonce, sig, diff, exp, sol, "/target")
	t.Logf("valid_first=%v replay=%v single_round_tries=%d pow_seen_max=%d", first, replay, solNum, powSeenMax)
}

func TestL06EvidenceSilent(t *testing.T) {
	cfg := l06Cfg(config.PoWConfig{Enabled: true, DifficultyMin: 12, DifficultyMax: 16, TTLSec: 60})
	p := newPoWChallenge(cfg.Pow, cfg.ChallengeCookieKey)
	cfg2 := l06Cfg(config.PoWConfig{Enabled: true, DifficultyMin: 10, DifficultyMax: 14, TTLSec: 60})
	p2 := newPoWChallenge(cfg2.Pow, cfg2.ChallengeCookieKey)
	t.Logf("silent_config_field=%d actual_min12=%d actual_min10=%d (说明该字段未接到引擎)",
		cfg.Pow.SilentDifficulty, p.silentDifficulty(), p2.silentDifficulty())

	h := silentTestHandler(t)
	t.Logf("silent_handler_pow_min=%d actual_silent_diff=%d", h.cfg.Pow.DifficultyMin, h.pow.silentDifficulty())

	pageRec := httptest.NewRecorder()
	h.serveSilent(pageRec, httptest.NewRequest(http.MethodGet, "/p", nil), "1.2.3.4")
	page := pageRec.Body.String()
	t.Logf("serve_silent status=%d page_marker=%v sid_cookie=%v",
		pageRec.Code, strings.Contains(page, "__cc_silent_verify"),
		strings.Contains(pageRec.Header().Get("Set-Cookie"), ccSessionCookieName))

	vr, _ := silentSubmit(h, page, nil)
	t.Logf("silent_valid status=%d location=%s session_granted=%v",
		vr.Code, vr.Header().Get("Location"), func() bool { _, ok := h.trustedSessions.Load("sess-silent"); return ok }())

	cases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"ua_mismatch", func(m map[string]string) { m["fp_ua"] = shortHashHex("other-browser/9.9") }},
		{"canvas_empty", func(m map[string]string) { m["fp_canvas"] = "" }},
		{"langs_empty", func(m map[string]string) { m["fp_langs"] = "" }},
		{"touch_invalid", func(m map[string]string) { m["fp_touch"] = "2" }},
		{"wrong_pow", func(m map[string]string) { m["solution"] = wrongPoW(m["nonce"], m["difficulty"]) }},
		{"sig_tampered", func(m map[string]string) { m["sig"] = "deadbeef" }},
	}
	for _, c := range cases {
		h2 := silentTestHandler(t)
		pr := httptest.NewRecorder()
		h2.serveSilent(pr, httptest.NewRequest(http.MethodGet, "/p", nil), "1.2.3.4")
		rr, _ := silentSubmit(h2, pr.Body.String(), c.mutate)
		_, granted := h2.trustedSessions.Load("sess-silent")
		t.Logf("silent_reject %-14s status=%d location=%s session_granted=%v", c.name, rr.Code, rr.Header().Get("Location"), granted)
	}

	// 无 sid cookie：纯脚本直连 POST
	fields := map[string]string{}
	for _, m := range silentFieldRe.FindAllStringSubmatch(page, -1) {
		fields[m[1]] = m[2]
	}
	diff, _ := strconv.ParseInt(fields["difficulty"], 10, 64)
	form := "nonce=" + fields["nonce"] + "&difficulty=" + fields["difficulty"] + "&expires=" + fields["expires"] +
		"&sig=" + fields["sig"] + "&solution=" + solvePoW(fields["nonce"], int(diff)) + "&url=%2Fp" +
		"&fp_ua=" + shortHashHex("test-browser/1.0") + "&fp_canvas=a1b2c3d4e5f60718&fp_langs=zh-CN&fp_touch=1"
	req := httptest.NewRequest(http.MethodPost, "/__cc_silent_verify", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "test-browser/1.0")
	req.RemoteAddr = "1.2.3.4:1234"
	rec := httptest.NewRecorder()
	h.handleSilentVerify(rec, req)
	t.Logf("silent_no_sid status=%d location=%s", rec.Code, rec.Header().Get("Location"))
}

func TestL06EvidenceSlider(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := NewCCDefense(l06Cfg(config.PoWConfig{}), config.IPCheckConfig{}, nil, next, nil, nil)
	t.Logf("slider_params tolerance=%dpx min_dur=%dms min_trail=%d ttl=%ds max_fail=%d/%v",
		sliderTolerance, sliderMinDurMs, sliderMinTrail, int(sliderTTL/time.Second), sliderMaxFailPerIP, sliderFailWindow)

	l06FreshSlider := func() (string, int) {
		pr := httptest.NewRecorder()
		pageReq := httptest.NewRequest(http.MethodGet, "/p", nil)
		pageReq.RemoteAddr = "1.2.3.4:1234"
		pageReq.AddCookie(&http.Cookie{Name: ccSessionCookieName, Value: "sess-slider"})
		h.serveSlider(pr, pageReq, "1.2.3.4")
		h.slide.mu.Lock()
		tx := 0
		for _, it := range h.slide.m {
			tx = it.targetX
		}
		h.slide.mu.Unlock()
		return pr.Body.String(), tx
	}
	page, tx := l06FreshSlider()
	vr := sliderSubmit(h, page, tx, nil)
	_, granted := h.trustedSessions.Load("sess-slider")
	t.Logf("slider_valid status=%d location=%s session_granted=%v", vr.Code, vr.Header().Get("Location"), granted)

	replay := sliderSubmit(h, page, tx, nil)
	t.Logf("slider_replay status=%d reissued_page=%v", replay.Code, strings.Contains(replay.Body.String(), "__cc_slider_verify"))

	for _, c := range []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"offset_5px", func(m map[string]string) { m["x"] = strconv.Itoa(tx + 5) }},
		{"duration_299ms", func(map[string]string) { /* set below */ }},
		{"trail_5", func(map[string]string) { /* set below */ }},
		{"sig_tampered", func(map[string]string) { /* set below */ }},
	} {
		h.trustedSessions.Delete("sess-slider")
		pg, target := l06FreshSlider()
		fields := map[string]string{}
		for _, m := range sliderFieldRe.FindAllStringSubmatch(pg, -1) {
			fields[m[1]] = m[2]
		}
		values := map[string]string{"x": strconv.Itoa(target), "dur": "850", "trail": "14", "sig": fields["sig"]}
		switch c.name {
		case "offset_5px":
			values["x"] = strconv.Itoa(target + 5)
		case "duration_299ms":
			values["dur"] = "299"
		case "trail_5":
			values["trail"] = "5"
		case "sig_tampered":
			values["sig"] = "deadbeef"
		}
		form := "id=" + fields["id"] + "&sig=" + values["sig"] + "&expires=" + fields["expires"] +
			"&x=" + values["x"] + "&dur=" + values["dur"] + "&trail=" + values["trail"] + "&url=%2Fp"
		req := httptest.NewRequest(http.MethodPost, "/__cc_slider_verify", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "1.2.3.4:1234"
		req.AddCookie(&http.Cookie{Name: ccSessionCookieName, Value: "sess-slider"})
		rec := httptest.NewRecorder()
		h.handleSliderVerify(rec, req)
		_, granted := h.trustedSessions.Load("sess-slider")
		t.Logf("slider_reject %-14s status=%d session_granted=%v", c.name, rec.Code, granted)
	}

	store := newSlideStore(200)
	exceededAt := 0
	for i := 1; i <= 12; i++ {
		if store.recordFail("1.2.3.4") && exceededAt == 0 {
			exceededAt = i
		}
	}
	t.Logf("slider_fail_limit exceeded_at=%d (limit=%d)", exceededAt, exceededAt-1)
}

func l06Quantize2(img *image.RGBA) image.Image {
	const shift, mask = 6, byte(0xC0)
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	pal := make(color.Palette, 0, 64)
	idx := make([]uint8, w*h)
	var lut [64]int16
	for i := range lut {
		lut[i] = -1
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := y*img.Stride + x*4
			r, g, bl := img.Pix[i], img.Pix[i+1], img.Pix[i+2]
			key := int(r>>shift)<<4 | int(g>>shift)<<2 | int(bl>>shift)
			pi := lut[key]
			if pi < 0 {
				if len(pal) >= 256 {
					return img
				}
				pal = append(pal, color.RGBA{R: r & mask, G: g & mask, B: bl & mask, A: 255})
				pi = int16(len(pal) - 1)
				lut[key] = pi
			}
			idx[y*w+x] = uint8(pi)
		}
	}
	return &image.Paletted{Pix: idx, Stride: w, Rect: b, Palette: pal}
}

func TestL06EvidenceCaptcha(t *testing.T) {
	store := newCaptchaStore(200)
	id1, img1, _ := store.generate("sid-A", "1.2.3.4")
	id2, img2, _ := store.generate("sid-A", "1.2.3.4")
	id3, _, _ := store.generate("sid-B", "1.2.3.4")
	id4, _, _ := store.generate("sid-A", "9.9.9.9")
	t.Logf("reuse same_sid_same_ip id_equal=%v img_equal=%v", id1 == id2, img1 == img2)
	t.Logf("reuse_diff_sid id_equal=%v same_sid_diff_ip id_equal=%v", id1 == id3, id1 == id4)

	_, pos, ok := store.peek(id1)
	t.Logf("captcha_params width=320 height=160 radius=30px ttl=5min max_try=5 entries_ceiling=%d", captchaMaxEntriesCeiling)
	if ok {
		wrong := [][2]int{{0, 0}, {0, 0}, {0, 0}, {0, 0}}
		for i := 1; i <= 6; i++ {
			accepted := store.verify(id1, "sid-A", "1.2.3.4", wrong)
			t.Logf("captcha_wrong_attempt=%d accepted=%v", i, accepted)
		}
		_ = pos
	}

	img := makeCaptchaImage()
	var rgbaBuf, pal3Buf, pal2Buf bytes.Buffer
	_ = png.Encode(&rgbaBuf, img)
	p3 := quantizeCaptcha(img).(*image.Paletted)
	_ = png.Encode(&pal3Buf, p3)
	p2 := l06Quantize2(img).(*image.Paletted)
	_ = png.Encode(&pal2Buf, p2)
	t.Logf("png_bytes rgba=%d quant3=%d quant2=%d reduce3=%d%% reduce2=%d%% colors3=%d colors2=%d",
		rgbaBuf.Len(), pal3Buf.Len(), pal2Buf.Len(),
		100-pal3Buf.Len()*100/rgbaBuf.Len(), 100-pal2Buf.Len()*100/rgbaBuf.Len(),
		len(p3.Palette), len(p2.Palette))

	noiseLoss := func(bits int) int {
		shift := uint(8 - bits)
		level := byte(246 >> shift << shift)
		gone, total := 0, 0
		for v := 160; v < 230; v++ {
			total++
			if byte(v)>>shift<<shift == level {
				gone++
			}
		}
		return gone * 100 / total
	}
	t.Logf("noise_lost_as_bg bits3=%d%% bits2=%d%%", noiseLoss(3), noiseLoss(2))
}

func TestL06EvidenceHTTPChain(t *testing.T) {
	cfg := config.CCDefenseConfig{
		Enabled: true, ChallengeCookieKey: "l06-secret",
		UntrustedIPQPSMax: 1, UntrustedIPBurst: 1,
		TrustIPMinVisits: 100000, TrustIPWindowSec: 60, TrustIPTTLSec: 60,
		GlobalQPSMax: 100000, GlobalQPSBurst: 100000,
		NewIPQPSMax: 100000, NewIPQPSBurst: 100000,
		Pow:             config.PoWConfig{Enabled: true, DifficultyMin: 12, DifficultyMax: 16, TTLSec: 60},
		ChallengeByRisk: config.ChallengeByRiskConfig{Low: "silent"},
	}
	cfg.Normalize()
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	h := NewCCDefense(cfg, config.IPCheckConfig{}, nil, next, nil, nil)

	// 直接走真实 ServeHTTP 中间件链（Recorder 不引入网络噪声）
	call := func(cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/p?n="+strconv.FormatInt(time.Now().UnixNano(), 10), nil)
		req.RemoteAddr = "203.0.113.7:1234"
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: ccSessionCookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// 用真实的「挑战失败冷却」路径触发低档挑战，避免把限速桶耗光后
	// 验证提交端点自己先被 429（这是真实代码路径：失败 → 冷却 → 重发同档挑战）
	h.markChallengeFail("203.0.113.7", ChallengeLow)
	r1 := call("")
	t.Logf("http_request=1 status=%d silent_page=%v", r1.Code, strings.Contains(r1.Body.String(), "__cc_silent_verify"))

	fields := map[string]string{}
	for _, m := range silentFieldRe.FindAllStringSubmatch(r1.Body.String(), -1) {
		fields[m[1]] = m[2]
	}
	if fields["nonce"] == "" {
		t.Fatal("首个请求未拿到 silent 挑战")
	}
	diff, _ := strconv.ParseInt(fields["difficulty"], 10, 64)
	sid := ""
	if c := r1.Header().Get("Set-Cookie"); strings.Contains(c, ccSessionCookieName) {
		parts := strings.SplitN(strings.Split(c, ";")[0], "=", 2)
		if len(parts) == 2 {
			sid = parts[1]
		}
	}
	ua := strings.ToLower("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	form := "nonce=" + fields["nonce"] + "&difficulty=" + fields["difficulty"] + "&expires=" + fields["expires"] +
		"&sig=" + fields["sig"] + "&solution=" + solvePoW(fields["nonce"], int(diff)) +
		"&url=" + url.QueryEscape(fields["url"]) +
		"&fp_ua=" + shortHashHex(ua) + "&fp_canvas=a1b2c3d4e5f60718&fp_langs=zh-CN&fp_touch=0"
	req := httptest.NewRequest(http.MethodPost, "/__cc_silent_verify", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ua)
	req.RemoteAddr = "203.0.113.7:1234"
	req.AddCookie(&http.Cookie{Name: ccSessionCookieName, Value: sid})
	vr := httptest.NewRecorder()
	h.ServeHTTP(vr, req)
	_, granted := h.trustedSessions.Load(sid)
	_, cooling := h.challengeFailCooling("203.0.113.7")
	t.Logf("http_verify status=%d location=%s session_granted=%v cooling_cleared=%v",
		vr.Code, vr.Header().Get("Location"), granted, !cooling)
	r2 := call(sid)
	t.Logf("http_follow_with_session status=%d (204=直达后端)", r2.Code)
	r3 := call("")
	t.Logf("http_follow_without_session status=%d challenge_again=%v", r3.Code, strings.Contains(r3.Body.String(), "__cc_silent_verify"))
}

func l06Head(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n]
	}
	return s
}

// 防止 base64 包在示例中被优化掉：captcha 页面确实用它内联图片。
var _ = base64.StdEncoding
var _ = sha256.Size
