---
kind: configuration_system
name: Warden 配置系统：JSON + SQLite/MySQL/PG 双写持久化与原子 Holder 热更新
category: configuration_system
scope:
    - '**'
source_files:
    - internal/config/config.go
    - internal/config/holder.go
    - internal/store/store.go
    - cmd/warden/main.go
    - config.json
    - docker/config.json
---

## 1. 使用的系统与方案

Warden 的配置系统由三层组成，全部位于 `internal/config`、`internal/store` 以及 `cmd/warden/main.go`：

- **声明式 JSON 配置**：顶层结构体 `Config`（`internal/config/config.go`）通过 Go struct tag 映射 `config.json` 字段，每个子模块（`RateLimitConfig`、`CCDefenseConfig`、`TLSConfig`、`AdminConfig`、`AuditLogConfig`、`StoreConfig` 等）各自带 `Normalize()` 方法填充默认值。
- **文件加载与持久化**：`config.Load(path)` 从 JSON 文件反序列化，`config.Save(path, cfg)` 以 `0600` 权限写回；同时 `store.Load(jsonPath, driver, dsn)` / `store.Save(...)` 负责与数据库的双写。
- **运行时持有者**：`config.Holder`（`internal/config/holder.go`）使用 `atomic.Pointer[Config]` 保存当前生效配置，配合 `Clone()` 实现 copy-on-write 的无锁并发读取。

没有使用 `.env`、`.yaml`、`.toml` 或环境变量注入框架；唯一的环境相关入口是命令行 flag `-config`（`cmd/warden/main.go` 第 51 行），用于指定配置文件路径。

## 2. 关键文件与包

| 文件 | 职责 |
|---|---|
| `internal/config/config.go` | 所有配置结构体定义、`Normalize()` 默认值、`Load`/`Save`、挑战密钥生成 |
| `internal/config/holder.go` | `Holder` 原子指针 + `Clone()` 深拷贝 |
| `internal/store/store.go` | 数据库优先的 Load/Save、schema 初始化、迁移逻辑 |
| `cmd/warden/main.go` | 启动装配：解析 `-config`、按 `store.driver` 二次加载、构造 `Holder`、注入各子系统 |
| `config.json` | 示例配置文件（根目录） |
| `docker/config.json` | Docker 部署用的默认配置 |
| `rules/coraza.conf` | Coraza WAF 规则文件（由 `rules_file` 指向） |

## 3. 架构与设计约定

### 3.1 加载顺序（`cmd/warden/main.go`）

1. `flag.String("config", "config.json")` 解析参数，相对路径拼接为可执行文件目录下的绝对路径。
2. 首次以 `sqlite` + `data/warden.db` 调用 `store.Load(cfgPath, dbDriver, dbDSN)`，自动把 `config.json` 迁移入库。
3. 若 `cfg.Store.Driver != "sqlite"`，再以目标驱动/DSN 二次 `store.Load` 覆盖配置。
4. 对 sqlite 自定义 `DSN`，相对路径同样视为相对可执行目录。
5. 完成 `AccessLogRotate.Normalize()`、`ConnLimit.Normalize()`、`FirewallBlock.Normalize()`、`CCDefense.Normalize()` 后，用 `config.NewHolder(cfg)` 发布只读快照。

### 3.2 存储后端选择（`StoreConfig`）

`driver` 支持 `sqlite`（默认）、`mysql`、`postgres`。SQLite 为默认与首选（零依赖、单文件、备份即拷贝）；MySQL/PG 面向多实例/企业部署。`DSN` 语义随驱动变化：sqlite 为文件路径（默认 `data/warden.db`），mysql/postgres 为连接串。

### 3.3 双写策略（`store.Load` / `store.Save`）

- **Load**：优先读数据库；DB 不可用 → 回退 JSON 文件；DB 中无记录 → 从 JSON 迁移入库；DB 中数据解析失败 → 回退 JSON。
- **Save**：同时写入数据库与 JSON 文件。注释明确说明：数据库写入失败时必须返回错误，因为 `Load` 优先读库，静默成功会导致重启后回滚；JSON 仍尝试写入作为兜底。

### 3.4 运行时并发模型

`Holder` 内部是 `atomic.Pointer[Config]`，`Load()` 返回快照，`Store()` 原子替换。`Clone()` 通过 JSON marshal/unmarshal 做深拷贝（切片/映射不共享）。代码注释明确要求：配置对象经 `Store` 发布后即视为只读，更新方必须「复制 → 修改 → 替换」。

### 3.5 默认值体系

每个配置子结构都有独立的 `Normalize()`，由 `ApplyDefaults(cfg)` 统一调用（`config.go` 第 583–608 行）。典型默认值包括：`listen = ":80"`、`backend = "http://127.0.0.1:81"`、`rules_file = "rules/coraza.conf"`、`access_log = "logs/access.log"`、`attack_log_retain_days = 90`、`admin.listen = "127.0.0.1:9090"`、`admin.username = "admin"` 等。

### 3.6 敏感信息处理

- `config.Save` 以 `0600` 权限写入，并对已存在文件显式 `Chmod` 修正历史遗留的 `0644`。
- `challenge_cookie_key` 为空或等于历史公开常量 `warden-cc-secret` 时，`EnsureChallengeCookieKey` 生成随机 32 字节 hex 密钥并写回（文件或 DB），避免不同部署共用同一可伪造签名。
- `tls.acme=true` 时证书缓存目录 `acme_dir` 以 `0700` 创建。

### 3.7 TLS 配置

`TLSConfig` 支持两种启用方式：手动证书（`cert_file` + `key_file`）与 ACME 自动证书（`acme=true` + `acme_domains` + `acme_dir`）。`EnabledTLS()` 暴露开关，`startServer` 在 `cmd/warden/main.go` 中根据配置选择 `srv.Serve` / `srv.ServeTLS` / autocert HTTP-01 校验监听。

## 4. 观察到的约定与约束

- **配置格式**：仅使用 JSON 文件（`config.json`），字段名与 `Config` struct tag 严格对应。
- **默认值来源**：所有缺失字段的默认值集中在 `ApplyDefaults` 与各子结构的 `Normalize()` 中，不在代码其他位置散落。
- **幂等 Normalize**：`Normalize()` 被设计为可重复调用（如 `main.go` 中先 `config.Load` 再 `store.Load` 后再次 `Normalize`），不会因重复调用产生副作用。
- **只读快照约定**：`Holder` 的文档注释明确约定配置对象经 `Store` 发布后只读，更新走 copy-on-write。
- **双写回滚保护**：`store.Save` 的注释说明数据库写入失败必须返回错误，否则管理后台会误报成功而重启回滚。
- **安全默认**：`trust_local_proxy` 缺省 `true`（等价 Tomcat RemoteIpValve 的 internalProxies 默认值），容器部署需显式设为 `false`。
- **向后兼容**：`legacyChallengeCookieKey` 常量保证旧部署的固定密钥被视为未配置并替换。
- **命令行入口**：仅 `-config` 一个 flag，无环境变量注入机制。
- **规则文件**：`rules_file` 默认 `rules/coraza.conf`，相对路径视为相对可执行目录；管理后台在线编辑后规则落库，`waf.LoadOrBuildEngine` 优先读库。

## 5. 不适用项

仓库不使用 `.env`、`.yaml`、`.toml`、`application.properties` 或任何第三方配置库（如 viper、koanf、godotenv），也没有环境变量到配置的映射层。配置完全基于 JSON 文件 + 数据库双写 + `atomic.Pointer` 持有者。