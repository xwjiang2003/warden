// 第 12 集「go:embed 内嵌前端」证据实验。
//
// 运行：go test ./ -run TestL12 -v
package assets

import (
	"io/fs"
	"testing"
)

// TestL12AssetInventory 列出二进制里到底装了哪些前端文件、各多大。
func TestL12AssetInventory(t *testing.T) {
	var total int64
	var n int
	var vendorBytes int64
	var vendorN int

	err := fs.WalkDir(WebFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		total += info.Size()
		n++
		if len(p) > 10 && p[:10] == "web/vendor" {
			vendorBytes += info.Size()
			vendorN++
		}
		t.Logf("  %-44s %9d B", p, info.Size())
		return nil
	})
	if err != nil {
		t.Fatalf("遍历 WebFS 失败: %v", err)
	}

	t.Logf("E1 web/ 嵌入清单：%d 个文件，合计 %d 字节（%.2f MB）", n, total, float64(total)/1048576)
	t.Logf("   其中 vendor/：%d 个文件，%d 字节（%.2f MB）", vendorN, vendorBytes, float64(vendorBytes)/1048576)
	t.Logf("   admin.html 单独再嵌一份（[]byte）：%d 字节（%.1f KB）", len(AdminHTML), float64(len(AdminHTML))/1024)

	var legalN int
	var legalBytes int64
	_ = fs.WalkDir(LegalFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, _ := d.Info()
		legalN++
		legalBytes += info.Size()
		t.Logf("  %-44s %9d B", p, info.Size())
		return nil
	})
	t.Logf("E2 法律文件：%d 个，%d 字节", legalN, legalBytes)
}

// TestL12NoDiskFallback 证明资源只从二进制读：磁盘上不存在的路径就是不存在，
// 不会悄悄回退去读 web/ 目录——这正是「单文件部署」成立的前提。
func TestL12NoDiskFallback(t *testing.T) {
	for _, p := range []string{"web/not-exist.js", "web/vendor/nope.min.js", "../etc/passwd"} {
		_, err := WebFS.Open(p)
		if err == nil {
			t.Fatalf("%s 竟然能打开，说明有磁盘回退", p)
		}
		t.Logf("E3 %-28s → %v", p, err)
	}
}

// TestL12TopLevelReadable 盯着前端真正依赖的那几个文件，确认能读出来且非空。
func TestL12TopLevelReadable(t *testing.T) {
	list := []string{
		"web/admin.html",
		"web/vendor/vue.global.prod.js",
		"web/vendor/vue-router.global.prod.js",
		"web/vendor/element-plus.full.min.js",
		"web/vendor/element-plus.index.css",
		"web/vendor/axios.min.js",
		"web/vendor/echarts.min.js",
	}
	for _, p := range list {
		b, err := fs.ReadFile(WebFS, p)
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", p, err)
		}
		if len(b) == 0 {
			t.Fatalf("%s 是空文件", p)
		}
		t.Logf("E4 %-42s %8d B", p, len(b))
	}
}
