---
kind: logging_system
name: Warden 日志系统：访问/攻击/审计三类日志与轮转持久化
category: logging_system
scope:
    - '**'
source_files:
    - internal/accesslog/accesslog.go
    - internal/attacklog/attacklog.go
    - internal/auditlog/auditlog.go
    - internal/config/config.go
    - cmd/warden/main.go
---

## 1. 整体方案

Warden 不使用第三方日志框架（未引入 logrus/zap/slog），而是基于 Go 标准库 `log` + 自实现三个日志子系统，分别对应三类输出：

- **访问日志** (`internal/accesslog`)：按 Apache Combined Log Format 的文本行，支持按天 / 按大小两种轮转模式。
- **攻击日志** (`internal/attacklog`)：内存环形缓冲 + SQLite/MySQL/PostgreSQL 持久化，提供报表聚合与 CSV 导出。
- **审计日志** (`internal/auditlog`)：JSON 行文件，复用 accesslog 的轮转能力，用于取证合规。

所有子系统的错误信息统一通过标准库 `log.Printf` 输出到 stderr，没有独立的日志级别体系。

## 2. 关键文件

| 文件 | 职责 |
|---|---|
| `internal/accesslog/accesslog.go` | 访问日志写入器，实现 daily/size 轮转、Sync fsync、WriteLine 通用行写入 |
| `internal/attacklog/attacklog.go` | 攻击事件结构、内存缓冲、异步批量落库、保留期清理、报表/CSV |
| `internal/auditlog/auditlog.go` | 审计事件 JSON 序列化、fsync 限流、复用 accesslog.Logger |
| `internal/config/config.go` | `AccessLogRotateConfig`、`AuditLogConfig`、默认值与 Normalize |
| `cmd/warden/main.go` | 启动时初始化三个日志子系统并注入 WAF 引擎 |

## 3. 架构与约定

### 3.1 访问日志 (accesslog)

- `Logger` 持有一个 `*os.File` 和 `sync.Mutex`，`Log(r, status, bytes)` 构造一行 Apache Combined 格式字符串后加锁写入。
- 轮转策略由 `config.AccessLogRotateConfig{Mode: "daily"|"size", MaxSizeMB}` 驱动：
  - `daily`：文件名追加 `.2006-01-02` 后缀，跨天时 `openCurrent()` 重新打开新文件；
  - `size`：超过 `MaxSizeMB` 时 `rotateBySize()` 先 `Sync()+Close()`，再 `os.Rename` 归档为 `.<20060102-150405>`，失败回退为 copy+truncate。
- 若文件无法打开或写入失败，降级为 `log.Print` 输出到 stderr，不阻塞请求路径。
- `Sync()` 暴露 `fsync` 能力供审计日志调用；`Close()` 在退出前落盘关闭。

### 3.2 攻击日志 (attacklog)

- `Event` 结构体含 `time/ip/host/path/category/detail` 六个字段，JSON tag 与数据库列一一对应。
- 内存侧：全局 `events []Event` 切片，`Record` 追加后截断至 `maxEvents=2000`，保证 O(1) 读取。
- 持久化侧：单 goroutine `writer()` 从带缓冲 channel `ch` 消费，攒满 `batchSize=200` 或每 `flushTimeout=500ms` 用单个事务批量 INSERT；写失败走 `sqlutil.Retry` 重试，缓解 SQLite 写锁竞争。
- 保留期：`pruner()` 每天执行一次 `DELETE FROM attack_log WHERE time < cutoff`，默认 `retainDays=90`。
- 报表：`QueryReport(start, granularity, topN)` 按 hour/day 分桶聚合，`QueryRangeCSV` 限制 `maxExportRows=50000` 防 OOM，`csvEscape` 对以 `=+-@` 开头的单元格前置 `'` 防公式注入。
- 清理：`Clear()` 通过 `clearCh` 通知 writer 丢弃未落库缓冲后再 `DELETE`，避免竞态导致旧行被补写。

### 3.3 审计日志 (auditlog)

- `Event` 结构含 `time/type/ip/host/method/path/detail`，`json.Marshal` 后通过 `accesslog.Logger.WriteLine` 写入同一轮转文件。
- `Init(enabled, path, rotate)` 复用 accesslog 的轮转机制；未启用时为 no-op。
- `Record` 中 fsync 被限流：`lastSync atomic.Int64` 比较交换，最多每秒一次 `l.Sync()`，兼顾崩溃恢复与吞吐。
- 与 attacklog 的集成：`SetAuditHook` 注册钩子，`attacklog.Record` 将同一条攻击事件投递到 `auditCh`（容量 8192）异步队列，队满时仅丢弃审计条目并通过 `atomic.AddInt64(&auditDrop, ...)` 计数告警，绝不反压业务请求。

### 3.4 配置与默认值

- `AccessLogRotateConfig`：`Mode` 缺省 `daily`，`MaxSizeMB` 缺省 100；`Normalize()` 做大小写归一。
- `AuditLogConfig`：`Path` 缺省 `logs/audit.log`。
- `ApplyDefaults` 中设置 `AccessLog = "logs/access.log"`、`AttackLogRetainDays = 90`，并依次调用各子模块 `Normalize()`。

### 3.5 启动装配 (cmd/warden/main.go)

- 顺序调用 `attacklog.Init(dbDriver, dbDSN, cfg.AttackLogRetainDays)` → `auditlog.Init(...)` → `accesslog.New(cfg.AccessLog, cfg.AccessLogRotate)`。
- 启动失败时把错误详情写入 `logs/startup-error.log`，并用 `log.Fatal` 终止进程。

## 4. 约定与约束

- **无日志级别**：全仓使用 `log.Printf` / `log.Print`，没有 level 概念，也没有集中化的 logger 实例。
- **旁路原则**：访问/攻击/审计三类日志的写入失败一律只打日志，不向调用方返回错误，不阻塞 HTTP 请求路径。这是代码注释中反复强调的设计约束（如 auditlog 注释“审计是旁路，绝不能因为落盘失败影响业务请求”）。
- **异步非阻塞**：攻击日志通过 channel 缓冲 + 单协程批量写入；审计日志通过独立 goroutine 消费有界队列；队满即丢，不反压。
- **轮转统一**：审计日志复用 accesslog 的 `Logger`，因此 accesslog 的 `daily`/`size` 两种模式同时服务于访问日志与审计日志。
- **持久性权衡**：访问日志依赖 OS page cache，仅在 `Close()` 时 `Sync()`；审计日志通过秒级限流 fsync 提升崩溃恢复能力；攻击日志通过事务 + retry 降低 SQLite 写锁冲突导致的整批丢失概率。
- **安全加固**：CSV 导出对以 `=+-@` 开头的单元格前置 `'` 防止 Excel/WPS 公式注入；审计日志文件权限由 `config.Save` 统一设为 `0600`。
- **时间格式约定**：攻击日志 `time` 列使用 `"2006-01-02 15:04:05"` 定长文本，便于跨 sqlite/mysql/pg 用 `LEFT(time,13)/(LEFT(time,10))` 做分桶而不依赖方言函数。