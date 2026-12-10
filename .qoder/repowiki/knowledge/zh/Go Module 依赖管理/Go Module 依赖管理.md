---
kind: dependency_management
name: Go Module 依赖管理
category: dependency_management
scope:
    - '**'
source_files:
    - go.mod
    - go.sum
    - web/vendor
---

## 1. 使用的系统/方法

仓库采用 Go 官方模块系统（`go.mod` + `go.sum`）进行第三方依赖声明与版本锁定，未使用 vendor 目录、GOPATH 模式或私有代理。Go 语言版本在 `go.mod` 中固定为 `go 1.24.0`。

## 2. 关键文件

- `go.mod`：模块根 `module warden`，声明 `go 1.24.0` 及全部直接/间接依赖。
- `go.sum`：由 `go mod tidy` / `go build` 生成的校验和锁文件（随仓库提交）。
- `web/vendor/`：前端静态资源占位目录，当前为空，未使用 npm/yarn/pnpm 等 JS 包管理器。

## 3. 架构与约定

### 3.1 直接依赖（`require` 段）

| 依赖 | 用途 |
|---|---|
| `github.com/corazawaf/coraza/v3 v3.3.3` | WAF 规则引擎核心 |
| `github.com/go-sql-driver/mysql v1.10.1` | MySQL 存储后端 |
| `github.com/lib/pq v1.12.3` | PostgreSQL 存储后端 |
| `golang.org/x/crypto v0.36.0` | TLS/加密工具（如 `tls_test.go`） |
| `modernc.org/sqlite v1.34.5` | SQLite 存储后端（纯 Go，无 CGO） |

其余约 20 个依赖以 `// indirect` 标记，由 Go 自动解析传递依赖。

### 3.2 版本策略

- 所有依赖均使用**精确版本号**（含 commit hash 的 pseudo-version），无 `latest` 或 `^` 范围，保证可复现构建。
- 仅 `corazawaf/coraza/v3` 使用语义化主版本路径（`v3`），其余均为稳定 tag 版本。
- 未配置 `replace` 指令，也未设置 `GOPRIVATE` / `GONOSUMDB` / `GONOPROXY`，说明不依赖私有 Go module 源。

### 3.3 前端依赖

`web/vendor/` 为空目录，且仓库根不存在 `package.json` / `yarn.lock` / `pnpm-lock.yaml`，因此前端静态资源（`admin.html` 等）未被纳入模块依赖体系，也不存在独立的 JS 依赖管理流程。

## 4. 约定与约束

- **依赖声明位置**：所有 Go 依赖必须通过 `go.mod` 的 `require` 段声明，新增库后需执行 `go mod tidy` 同步 `go.sum`。
- **版本锁定**：禁止使用模糊版本；`go.sum` 作为构建确定性依据，应随代码一同提交。
- **无 vendoring**：仓库不使用 `vendor/` 目录（`web/vendor` 仅为空占位），依赖从远端下载。
- **无私有注册表**：未发现 `.netrc`、`GOPRIVATE`、`GONOSUMDB`、`GONOPROXY` 或 `proxy.goproxy.cn` 等私有代理配置，默认使用 `https://proxy.golang.org`。
- **Go 版本约束**：项目要求 Go 1.24.0，低于该版本的工具链无法正确解析 `go.mod`。
- **前端无包管理**：前端资源不参与依赖管理流程，不在本仓库内维护 JS 生态依赖清单。

## 5. 证据来源

- `go.mod` 第 1–37 行：模块名、Go 版本、`require` 与 `indirect` 依赖列表。
- `web/vendor/`：空目录，无 JS 包清单文件。
- 仓库根无 `package.json` / `yarn.lock` / `pnpm-lock.yaml` / `.netrc` / `go.work`。
