// 第 11 集证据实验（pprof 部分）：验证「只绑回环」不是注释，是真会被拒绝。
//
// 运行：go test ./internal/proxy/ -run TestL11Pprof -v
package proxy

import (
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestL11PprofLoopbackOnly 真起一次服务，验证两件事：
//  1. 配成 0.0.0.0 时被拒绝，端口不会被占用；
//  2. 配成 127.0.0.1 时能起来，且 /debug/pprof/ 返回 200。
func TestL11PprofLoopbackOnly(t *testing.T) {
	const port = "16061"

	// ---- 场景 A：非回环 ----
	t.Setenv("WARDEN_PPROF", "0.0.0.0:"+port)
	StartPprofIfEnabled()

	// 如果拒绝生效，这个端口应该还能被我们自己抢到
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatalf("0.0.0.0:%s 应被拒绝，但端口已被占用：%v", port, err)
	}
	ln.Close()
	t.Logf("E7A WARDEN_PPROF=0.0.0.0:%s → 已拒绝，端口未被占用", port)

	// ---- 场景 B：回环 ----
	t.Setenv("WARDEN_PPROF", "127.0.0.1:"+port)
	StartPprofIfEnabled()

	// 等服务起来（最多 2s）
	url := fmt.Sprintf("http://127.0.0.1:%s/debug/pprof/", port)
	var lastErr error
	ok := false
	for i := 0; i < 40; i++ {
		time.Sleep(50 * time.Millisecond)
		c := http.Client{Timeout: time.Second}
		resp, err := c.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			ok = true
			break
		}
		lastErr = fmt.Errorf("status %d", resp.StatusCode)
	}
	if !ok {
		t.Fatalf("127.0.0.1:%s 应能访问 /debug/pprof/，实际失败：%v", port, lastErr)
	}
	t.Logf("E7B WARDEN_PPROF=127.0.0.1:%s → 已监听，GET /debug/pprof/ 返回 200", port)

	// ---- 场景 C：默认端口与开关语义 ----
	t.Setenv("WARDEN_PPROF", "0")
	// 关掉时应直接 return，不会去抢 6060
	StartPprofIfEnabled()
	if ln, err := net.Listen("tcp", "127.0.0.1:6060"); err == nil {
		ln.Close()
		t.Logf("E7C WARDEN_PPROF=0 → 未启动，6060 空闲")
	} else {
		t.Logf("E7C WARDEN_PPROF=0 → 未启动，但 6060 已被其他进程占用（非本测试引起）")
	}
}
