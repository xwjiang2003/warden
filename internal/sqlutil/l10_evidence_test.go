package sqlutil

// 第 10 集「一套 SQL，三个数据库」真源码实验。
//
// 覆盖五件事，全部在本机真实执行（sqlite 走 modernc 纯 Go 驱动，
// 与生产同一个驱动、同一份方言层代码）：
//   L10Placeholder  占位符翻译：引号里的 ? 不能算参数
//   L10Replace      MySQL REPLACE INTO 是「删了再插」，未列出的列会掉回默认值
//   L10Index        索引三连：IF NOT EXISTS / TEXT 前缀长度 / 1061 当成功
//   L10Left         SQLite 没有 LEFT()，只能 substr
//   L10WriteMatrix  并发写四组矩阵：连接数 × 日志模式
//   L10ReadWrite    WAL 让读不挡写，回滚日志会挡
//
// 输出以 RESULT: 开头，便于 grep 汇总。

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// l10Open 打开一个临时 sqlite 库。
// busy_timeout / journal_mode 通过 DSN 下发，保证池里**每条**连接都带上——
// 生产 sqlutil.Open 用 Exec 下发，只有池里第一条连接拿到（MaxOpenConns>1 时的隐性坑，
// 本实验的 G1 组之所以用单连接，也正是这个原因）。
func l10Open(t *testing.T, dir, name string, maxConns int, journal string, busyMs int) *sql.DB {
	t.Helper()
	path := filepath.Join(dir, name)
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(%s)", path, busyMs, journal)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	db.SetMaxOpenConns(maxConns)
	if err := db.Ping(); err != nil {
		t.Fatalf("ping %s: %v", name, err)
	}
	return db
}

// naivePlaceholders 模拟「无脑按问号计数」的初版实现。
// 这正是本项目 F17 第一版踩的坑：引号内的问号被当成参数。
func naivePlaceholders(q string) string {
	var sb strings.Builder
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			sb.WriteString(fmt.Sprintf("$%d", n))
			continue
		}
		sb.WriteByte(q[i])
	}
	return sb.String()
}

// TestL10Placeholder 一条带 LIKE '%?%' 的报表查询，两种实现差出 1 个占位符。
func TestL10Placeholder(t *testing.T) {
	q := `SELECT COUNT(*) FROM attack_log WHERE path LIKE '%?%' AND ip = ? AND created_at >= ?`
	d := DialectFor("postgres")

	good := d.Placeholders(q)
	bad := naivePlaceholders(q)
	countPH := func(s string) int { return strings.Count(s, "$") }

	t.Logf("原 SQL     : %s", q)
	t.Logf("正确实现   : %s", good)
	t.Logf("无脑替换   : %s", bad)
	t.Logf("参数个数   : 业务实际传 2 个，正确实现要 %d 个，无脑替换要 %d 个",
		countPH(good), countPH(bad))
	if countPH(good) != 2 {
		t.Fatalf("正确实现应只生成 2 个占位符，实际 %d", countPH(good))
	}
	if countPH(bad) != 3 {
		t.Fatalf("无脑替换应生成 3 个占位符（含引号内那个），实际 %d", countPH(bad))
	}
	fmt.Printf("RESULT: L10Placeholder PASS 正确=2个占位符 无脑=3个占位符 差=1\n")
}

// TestL10Replace 用 sqlite 复刻两种「同义不同命」的写法：
//
//	A 组 REPLACE INTO（MySQL 旧写法，也是 sqlite 分支修复前生成的 INSERT OR REPLACE）
//	   —— 删掉整行再插入，未列出的列掉回默认值；
//	B 组 ON CONFLICT DO UPDATE（修复后的方言层）
//	   —— 只改列出的列，其余原样保留。
func TestL10Replace(t *testing.T) {
	dir := t.TempDir()
	db := l10Open(t, dir, "replace.db", 1, "WAL", 5000)
	defer db.Close()

	ddl := `CREATE TABLE cfg (
		k     TEXT PRIMARY KEY,
		data  TEXT NOT NULL DEFAULT '',
		note  TEXT DEFAULT 'default-note',
		hits  INTEGER DEFAULT 0
	)`
	if _, err := db.Exec(ddl); err != nil {
		t.Fatalf("建表: %v", err)
	}

	type row struct {
		data, note string
		hits       int
	}
	read := func(k string) row {
		var r row
		if err := db.QueryRow(`SELECT data,note,hits FROM cfg WHERE k = ?`, k).Scan(&r.data, &r.note, &r.hits); err != nil {
			t.Fatalf("读 %s: %v", k, err)
		}
		return r
	}
	seed := func(k string) {
		if _, err := db.Exec(`INSERT INTO cfg(k,data,note,hits) VALUES(?,'v1','作者手写的备注',7)`, k); err != nil {
			t.Fatalf("插入 %s: %v", k, err)
		}
	}

	// A 组：REPLACE INTO —— 旧写法
	seed("waf")
	oldSQL := `REPLACE INTO cfg(k,data) VALUES('waf','v2')`
	if _, err := db.Exec(oldSQL); err != nil {
		t.Fatalf("REPLACE: %v", err)
	}
	a := read("waf")

	// B 组：标准 UPSERT —— 修复后的方言层（sqlite 分支）
	seed("rules")
	up := DialectFor("sqlite").Upsert("cfg", []string{"k", "data"}, []string{"k"})
	if _, err := db.Exec(up, "rules", "v2"); err != nil {
		t.Fatalf("UPSERT(%s): %v", up, err)
	}
	b := read("rules")

	// C 组：修复前的方言层原样语句（INSERT OR REPLACE），确认它与 REPLACE 同义
	seed("legacy")
	legacySQL := `INSERT OR REPLACE INTO cfg (k, data) VALUES ('legacy','v2')`
	if _, err := db.Exec(legacySQL); err != nil {
		t.Fatalf("INSERT OR REPLACE: %v", err)
	}
	c := read("legacy")

	t.Logf("A REPLACE INTO      : %s", oldSQL)
	t.Logf("  之后 data=%q note=%q hits=%d", a.data, a.note, a.hits)
	t.Logf("B 修复后方言层      : %s", up)
	t.Logf("  之后 data=%q note=%q hits=%d", b.data, b.note, b.hits)
	t.Logf("C 修复前方言层      : %s", legacySQL)
	t.Logf("  之后 data=%q note=%q hits=%d", c.data, c.note, c.hits)

	if a.note != "default-note" || a.hits != 0 {
		t.Fatalf("REPLACE 应把未列出列重置为默认值，实际 note=%q hits=%d", a.note, a.hits)
	}
	if c.note != "default-note" || c.hits != 0 {
		t.Fatalf("INSERT OR REPLACE 应与 REPLACE 同义（丢列），实际 note=%q hits=%d", c.note, c.hits)
	}
	if b.note != "作者手写的备注" || b.hits != 7 {
		t.Fatalf("UPSERT 应保留未列出列，实际 note=%q hits=%d", b.note, b.hits)
	}
	fmt.Printf("RESULT: L10Replace PASS 旧写法丢列(note→%s,hits→%d) 新写法保留(note=%s,hits=%d)\n",
		a.note, a.hits, b.note, b.hits)
}

// TestL10Index 索引三连：sqlite 幂等建索引 vs 裸建，以及 MySQL 方言文本。
func TestL10Index(t *testing.T) {
	dir := t.TempDir()
	db := l10Open(t, dir, "idx.db", 1, "WAL", 5000)
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE t (ip TEXT, since INTEGER)`); err != nil {
		t.Fatalf("建表: %v", err)
	}

	// 1) MySQL 不支持 IF NOT EXISTS，所以方言层给它裸 CREATE INDEX；
	//    裸语句第二次执行会报 1061（表 sqlite 里是 "index already exists"）。
	if err := EnsureIndex(db, DialectFor("sqlite"), "idx_t_ip", "t", "ip"); err != nil {
		t.Fatalf("首次建索引: %v", err)
	}
	err1 := EnsureIndex(db, DialectFor("sqlite"), "idx_t_ip", "t", "ip")
	if err1 != nil {
		t.Fatalf("sqlite IF NOT EXISTS 应幂等: %v", err1)
	}

	_, errBare := db.Exec(`CREATE INDEX idx_t_ip ON t(ip)`)
	if errBare == nil {
		t.Fatalf("裸 CREATE INDEX 第二次应报错")
	}

	// 2) MySQL 方言文本：TEXT 列必须带前缀长度，否则 1170
	myDDL := DialectFor("mysql").CreateIndex("idx_t_ip", "t", "ip")
	sqDDL := DialectFor("sqlite").CreateIndex("idx_t_ip", "t", "ip")
	pgDDL := DialectFor("postgres").CreateIndex("idx_t_ip", "t", "ip")

	// 3) 保留字：列名 key 在 MySQL 必须反引号
	upMy := DialectFor("mysql").Upsert("rules", []string{"key", "data"}, []string{"key"})

	t.Logf("sqlite DDL : %s", sqDDL)
	t.Logf("pg     DDL : %s", pgDDL)
	t.Logf("mysql  DDL : %s", myDDL)
	t.Logf("裸建第二次 : %v", errBare)
	t.Logf("mysql Upsert: %s", upMy)
	if !strings.Contains(myDDL, "(ip(64))") {
		t.Fatalf("MySQL 索引应带前缀长度: %s", myDDL)
	}
	if !strings.Contains(upMy, "`key`") {
		t.Fatalf("MySQL 保留字应反引号: %s", upMy)
	}
	fmt.Printf("RESULT: L10Index PASS 幂等=%v 裸建二次err=%q mysqlDDL=%q\n", err1 == nil, errBare.Error(), myDDL)
}

// TestL10Left 证明 SQLite（CGO=0）没有 LEFT()，只有 substr()。
func TestL10Left(t *testing.T) {
	dir := t.TempDir()
	db := l10Open(t, dir, "left.db", 1, "WAL", 5000)
	defer db.Close()

	var s string
	errLeft := db.QueryRow(`SELECT LEFT('abcdef',3)`).Scan(&s)
	errSub := db.QueryRow(`SELECT substr('abcdef',1,3)`).Scan(&s)
	if errLeft == nil {
		t.Fatalf("modernc sqlite 不应支持 LEFT()")
	}
	if errSub != nil || s != "abc" {
		t.Fatalf("substr 应返回 abc，实际 %q err=%v", s, errSub)
	}
	t.Logf("LEFT()  : %v", errLeft)
	t.Logf("substr(): %q", s)
	fmt.Printf("RESULT: L10Left PASS LEFT报错=%q substr=%q\n", errLeft.Error(), s)
}

// writeStat 一组并发写的结果。
type writeStat struct {
	name    string
	conns   int
	journal string
	busyMs  int
	ok      int64
	busy    int64
	other   int64
	brief   string
	dur     time.Duration
}

// TestL10WriteMatrix 并发写四组矩阵：连接数 × 日志模式。
// 这是「并发写不忙等」的真相：不是让 8 条连接去抢文件锁，
// 而是只留 1 条写连接，把并发排队交给 Go 的 database/sql 池。
func TestL10WriteMatrix(t *testing.T) {
	const workers = 8
	const perWorker = 200

	run := func(name string, conns int, journal string, busyMs int) writeStat {
		dir := t.TempDir()
		db := l10Open(t, dir, name, conns, journal, busyMs)
		defer db.Close()
		if _, err := db.Exec(`CREATE TABLE w (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			k  TEXT NOT NULL,
			v  TEXT NOT NULL,
			ts INTEGER NOT NULL
		)`); err != nil {
			t.Fatalf("%s 建表: %v", name, err)
		}
		if err := EnsureIndex(db, DialectFor("sqlite"), "idx_w_k", "w", "k"); err != nil {
			t.Fatalf("%s 建索引: %v", name, err)
		}

		var ok, busy, other int64
		var mu sync.Mutex
		var brief string

		start := time.Now()
		var wg sync.WaitGroup
		for g := 0; g < workers; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					_, err := db.Exec(`INSERT INTO w(k,v,ts) VALUES(?,?,?)`,
						fmt.Sprintf("sess-%d", g), strings.Repeat("x", 32), time.Now().UnixNano())
					switch {
					case err == nil:
						atomic.AddInt64(&ok, 1)
					case strings.Contains(err.Error(), "SQLITE_BUSY"), strings.Contains(err.Error(), "database is locked"):
						atomic.AddInt64(&busy, 1)
					default:
						atomic.AddInt64(&other, 1)
						mu.Lock()
						if brief == "" {
							brief = err.Error()
						}
						mu.Unlock()
					}
				}
			}(g)
		}
		wg.Wait()
		dur := time.Since(start)

		var rows int
		db.QueryRow(`SELECT COUNT(*) FROM w`).Scan(&rows)

		st := writeStat{name: name, conns: conns, journal: journal, busyMs: busyMs,
			ok: ok, busy: busy, other: other, brief: brief, dur: dur}
		t.Logf("%-22s conns=%d %-5s busy=%4dms | ok=%4d busy=%4d other=%2d 落库=%4d 用时=%v",
			name, conns, journal, busyMs, ok, busy, other, rows, dur.Round(time.Millisecond))
		if brief != "" {
			t.Logf("    首个其他错误: %s", brief)
		}
		return st
	}

	g1 := run("G1-生产配置", 1, "WAL", 5000)
	g2 := run("G2-八连接无超时", 8, "WAL", 0)
	g3 := run("G3-八连接有超时", 8, "WAL", 5000)
	g4 := run("G4-八连接回滚日志", 8, "DELETE", 5000)

	total := int64(workers * perWorker)
	fmt.Printf("RESULT: L10WriteMatrix 每组应写%d条\n", total)
	for _, s := range []writeStat{g1, g2, g3, g4} {
		fmt.Printf("RESULT:   %-22s conns=%d %-6s busy=%4dms ok=%4d busy=%3d other=%3d %v\n",
			s.name, s.conns, s.journal, s.busyMs, s.ok, s.busy, s.other, s.dur.Round(time.Millisecond))
	}
	if g1.busy != 0 || g1.other != 0 || g1.ok != total {
		t.Fatalf("G1 生产配置应 0 失败，实际 ok=%d busy=%d other=%d", g1.ok, g1.busy, g1.other)
	}
	if g2.busy == 0 {
		t.Fatalf("G2 八连接无超时应出现 SQLITE_BUSY，实际 0")
	}
}

// TestL10ReadWrite 读事务持锁时，另一个连接能不能写进去。
// WAL：能（写只往 WAL 追加，不需要 EXCLUSIVE）。
// DELETE：不能（commit 要升级 EXCLUSIVE，读者占着 SHARED）。
func TestL10ReadWrite(t *testing.T) {
	probe := func(journal string) (bool, string) {
		dir := t.TempDir()
		name := "rw-" + strings.ToLower(journal) + ".db"

		// 读者：开事务、读一次、故意不提交
		rdb := l10Open(t, dir, name, 2, journal, 0)
		defer rdb.Close()
		if _, err := rdb.Exec(`CREATE TABLE IF NOT EXISTS r(k TEXT)`); err != nil {
			return false, "建表: " + err.Error()
		}
		if _, err := rdb.Exec(`INSERT INTO r VALUES('old')`); err != nil {
			return false, "预插入: " + err.Error()
		}
		tx, err := rdb.Begin()
		if err != nil {
			return false, "begin: " + err.Error()
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM r`).Scan(&n); err != nil {
			tx.Rollback()
			return false, "读: " + err.Error()
		}

		// 写者：独立连接池，同文件，busy_timeout=0 → 立刻返回而不是等
		wdb := l10Open(t, dir, name, 1, journal, 0)
		defer wdb.Close()
		_, werr := wdb.Exec(`INSERT INTO r VALUES('new')`)

		tx.Rollback()

		if werr == nil {
			return true, "写入成功"
		}
		return false, werr.Error()
	}

	walOK, walMsg := probe("WAL")
	delOK, delMsg := probe("DELETE")

	t.Logf("WAL    读事务未提交时写入: ok=%v (%s)", walOK, walMsg)
	t.Logf("DELETE 读事务未提交时写入: ok=%v (%s)", delOK, delMsg)
	if !walOK {
		t.Fatalf("WAL 下读不应挡住写: %s", walMsg)
	}
	if delOK {
		t.Fatalf("回滚日志下读应挡住写，实际成功")
	}
	fmt.Printf("RESULT: L10ReadWrite PASS WAL可写 DELETE被挡(%s)\n", delMsg)
}

// TestL10SideFiles 单文件部署的真相：WAL 模式在连接打开期间旁边还有 -wal / -shm。
func TestL10SideFiles(t *testing.T) {
	dir := t.TempDir()
	db := l10Open(t, dir, "solo.db", 1, "WAL", 5000)
	if _, err := db.Exec(`CREATE TABLE t(a TEXT)`); err != nil {
		t.Fatalf("建表: %v", err)
	}
	for i := 0; i < 50; i++ {
		db.Exec(`INSERT INTO t VALUES(?)`, strings.Repeat("y", 100))
	}
	var jm string
	db.QueryRow(`PRAGMA journal_mode`).Scan(&jm)

	// 连接还开着（未 checkpoint）时枚举
	live := l10List(dir)

	db.Close()
	after := l10List(dir)

	t.Logf("journal_mode=%s 连接打开时: %s", jm, live)
	t.Logf("连接关闭后   : %s", after)
	if !strings.Contains(live, "-wal") || !strings.Contains(live, "-shm") {
		t.Fatalf("WAL 模式打开期间应存在 -wal / -shm 伴随文件，实际 %s", live)
	}
	fmt.Printf("RESULT: L10SideFiles journal_mode=%s live=[%s] closed=[%s]\n", jm, live, after)
}

// l10List 枚举目录内文件与总大小。
func l10List(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err.Error()
	}
	var parts []string
	for _, e := range ents {
		info, _ := e.Info()
		parts = append(parts, fmt.Sprintf("%s=%dB", e.Name(), info.Size()))
	}
	return strings.Join(parts, " ")
}

// TestL10ReadMatrix 单写连接的代价：读也一起排队。
// 8 个读者 × 200 次查询，conns=1 与 conns=8 对比。
func TestL10ReadMatrix(t *testing.T) {
	const workers = 8
	const perWorker = 200

	run := func(name string, conns int) time.Duration {
		dir := t.TempDir()
		db := l10Open(t, dir, name, conns, "WAL", 5000)
		defer db.Close()
		if _, err := db.Exec(`CREATE TABLE w (id INTEGER PRIMARY KEY, k TEXT, v TEXT)`); err != nil {
			t.Fatalf("%s 建表: %v", name, err)
		}
		tx, _ := db.Begin()
		st, _ := tx.Prepare(`INSERT INTO w(k,v) VALUES(?,?)`)
		for i := 0; i < workers*perWorker; i++ {
			st.Exec(fmt.Sprintf("sess-%d", i%workers), strings.Repeat("x", 32))
		}
		st.Close()
		tx.Commit()
		if err := EnsureIndex(db, DialectFor("sqlite"), "idx_w_k", "w", "k"); err != nil {
			t.Fatalf("%s 建索引: %v", name, err)
		}

		var wg sync.WaitGroup
		var ok int64
		start := time.Now()
		for g := 0; g < workers; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				var n int
				for i := 0; i < perWorker; i++ {
					db.QueryRow(`SELECT COUNT(*) FROM w WHERE k = ?`, fmt.Sprintf("sess-%d", g)).Scan(&n)
					atomic.AddInt64(&ok, 1)
				}
			}(g)
		}
		wg.Wait()
		dur := time.Since(start)
		t.Logf("%-14s conns=%d 查询=%d 用时=%v", name, conns, ok, dur.Round(time.Millisecond))
		return dur
	}

	r1 := run("R1-单连接", 1)
	r8 := run("R8-八连接", 8)

	slow := float64(r1) / float64(r8)
	t.Logf("单连接读比八连接慢 %.2f 倍", slow)
	fmt.Printf("RESULT: L10ReadMatrix conns=1=%v conns=8=%v ratio=%.2fx\n",
		r1.Round(time.Millisecond), r8.Round(time.Millisecond), slow)
}
