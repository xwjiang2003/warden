---
kind: external_dependency
name: SQLite 存储后端（纯 Go 实现 modernc.org/sqlite）
slug: sqlite-modernc
category: external_dependency
category_hints:
    - vendor_identity
    - client_constraint
scope:
    - '**'
---

### 身份与角色
- 默认持久化后端，使用 `modernc.org/sqlite v1.34.5`——**纯 Go 实现、零 CGO**，可交叉编译到任意平台。

### 集成点
- `internal/sqlutil/dialect.go`：方言适配层（占位符 `?`→`$N`、UPSERT、自增主键、`EnsureIndex` 容忍 MySQL 1061、忙重试 `Retry`）。

### 约束与差异
- SQLite 单文件 `data/warden.db`，并发写走 `busy_timeout` + WAL + 退避重试；MySQL/PG 使用默认连接池（天然并发）。
- 数据表：`config`、`rules`、`attack_log`、`trusted_ip`、`grey_ip`、`firewall_block`。
- 冷启动后 TTL 临时数据（可信 IP/灰名单/封禁/攻击日志）不随后端切换迁移。