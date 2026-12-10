---
kind: error_handling
name: Warden 错误处理：启动期 fatal、回退兜底与日志化错误传播
category: error_handling
scope:
    - '**'
source_files:
    - cmd/warden/main.go
    - internal/store/store.go
    - internal/sqlutil/dialect.go
    - internal/accesslog/accesslog.go
    - internal/proxy/access.go
    - internal/proxy/conn_limit.go
    - internal/alert/alert.go
---

## 1. 总体策略

Warden 是一个 Go 编写的反向代理 WAF，其错误处理没有引入第三方 error 包装库（如 `pkg/errors`），而是统一使用标准库 `fmt.Errorf("...: %w", err)` 进行错误链包装，配合 `errors.Is` / `errors.As` 做类型/值判断。整体遵循「启动期失败即退出 + 运行期非致命错误降级到日志」的两级模式。

- **启动期**：配置加载、数据库连通性、监听端口等关键步骤一旦失败，通过 `fatalStartup` 写入 `logs/startup-error.log` 后调用 `log.Fatal` 直接终止进程。
- **运行期**：HTTP 中间件链（IP 黑名单、URL 白黑名单、限流、CC 防护、WAF）不 panic，也不向客户端暴露内部堆栈；拦截类决策通过 `blockpage.Serve(w, status)` 返回固定 HTTP 状态码，其他错误一律 `log.Printf` 记录后继续或静默忽略。
- **持久化层**：`internal/store` 采用「数据库优先 + JSON 文件兜底」的双写策略，数据库不可用时回退到 JSON，保证服务可启动。

## 2. 关键文件与位置

| 文件 | 职责 |
|---|---|
| `cmd/warden/main.go` | 入口装配、`fatalStartup`、`listenWithRetry`、TLS/ACME 启动分支、优雅关停 |
| `internal/store/store.go` | 配置/规则双写（DB + JSON）、`Load`/`Save` 的降级语义 |
| `internal/sqlutil/dialect.go` | MySQL/PostgreSQL/SQLite 方言封装、`Open` 连通性校验、`EnsureIndex` 的错误码识别 |
| `internal/accesslog/accesslog.go` | 访问日志轮转与写入失败的 `log.Printf` 降级 |
| `internal/proxy/access.go` | IP/URL 中间件拦截路径（无错误返回，直接写响应） |
| `internal/proxy/conn_limit.go` | iptables/ipset 命令执行失败时 `fmt.Errorf` 携带 stderr 输出 |
| `internal/alert/alert.go` | 告警未启用时的 `fmt.Errorf` 哨兵式错误 |

## 3. 架构与约定

### 3.1 启动期致命错误：`fatalStartup`

`cmd/warden/main.go` 中集中定义了 `fatalStartup(exeDir, format, args...)`：先确保 `logs/` 目录存在，把格式化后的消息追加写入 `logs/startup-error.log`，再把 `log` 输出重定向到 `os.Stderr`，最后 `log.Fatal` 退出。所有启动阶段的关键错误（`chdir`、`config`、`store.dsn`、`mkdir`、`waf`、`router`、`listen`、`serve`）都走这个函数，从而保证即使日志文件尚未初始化，错误也能落到磁盘上供排查。

### 3.2 启动重试与地址占用判定

`listenWithRetry(addr, timeout)` 在端口被上一代进程占用时最多重试约 20 秒（间隔 200ms）。`isAddrInUse(err)` 同时兼容 Linux 的 `syscall.EADDRINUSE` 与 Windows 的 WSAEADDRINUSE(10048)，使用 `errors.Is` 和 `errors.As` 分别匹配。

### 3.3 持久化层的降级与错误组合

`internal/store/store.go` 的 `Save` 是仓库中最典型的错误组合示例：
- 尝试打开并写入数据库，捕获 `dbErr`；
- 再尝试写入 JSON 文件，得到 `jsonErr`；
- 根据两者是否为空返回不同语义的错误：
  - 两者都失败 → `"写入数据库失败: %v；写入 JSON 兜底也失败: %w"`；
  - 仅 DB 失败 → `"写入数据库失败（配置已写入 %s 兜底，但重启后会从数据库加载旧值）: %w"`；
  - 仅 JSON 失败 → 透传 `jsonErr`。

注释明确说明了设计意图：`Save` 必须返回错误，否则管理后台会误报“已保存”，而重启后从数据库加载旧值造成配置静默回滚。

`Load` 则相反：DB 打开失败时 `log.Printf("[store] 打开数据库失败(%v)，回退 JSON")` 并回退到 JSON 文件；解析失败时也回退 JSON，保证首次部署能从配置文件自动迁移入库。

### 3.4 SQL 方言层的结构化错误

`internal/sqlutil/dialect.go` 的 `Open` 对每种驱动返回带上下文的错误：`"mysql open: %w"`、`"mysql ping: %w"`、`"postgres open: %w"`、`"postgres ping: %w"`、`"sqlite dsn(文件路径) 不能为空"`。`EnsureIndex` 使用 `errors.As(err, &me)` 解包 `*mysqldriver.MySQLError` 并检查 `Number == 1061`（索引已存在），注释强调应使用结构化错误码而非文本匹配。

### 3.5 中间件链的错误处理方式

`internal/proxy/access.go` 中的 `BlocklistMiddleware`、`URLMiddleware` 等中间件不返回 error，命中拦截时直接调用 `blockpage.Serve(w, http.StatusForbidden)` 并 `return`；未命中则调用 `next.ServeHTTP`。这种设计让中间件链保持简洁，错误信息通过 `log.Printf("[blocklist] blocked ip=%s", ip)` 等带前缀的日志输出。

`internal/proxy/conn_limit.go` 在执行 `ipset create`、`iptables -I` 等系统命令失败时，将 stderr 输出一并拼进 `fmt.Errorf`，便于运维定位内核模块问题。

### 3.6 告警与审计的错误

`internal/alert/alert.go` 在告警未启用或 SMTP/收件人未配置时返回 `fmt.Errorf("告警未启用或 SMTP/收件人未配置")`，作为业务层面的哨兵错误。

### 3.7 优雅关停

`main()` 通过 `signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)` 捕获信号，调用 `srv.Shutdown(ctx)` 等待在途请求结束（超时 10s），随后依次 `attacklog.Close()`、`auditlog.Close()` 完成缓冲 flush 与 fsync。`startServer` 中 ACME HTTP-01 子服务的错误只 `log.Printf`，因为它是 goroutine 内运行且非阻塞主流程。

## 4. 观察到的约定与约束

- **不使用 panic/recover**：代码库中未发现 `recover()` 调用，也没有 `defer recover` 模式；错误一律以返回值向上冒泡或由调用方决定降级。
- **错误信息统一用 `fmt.Errorf("...: %w", err)` 包装**，保留原始错误以便 `errors.Unwrap` 追溯。
- **类型判断使用 `errors.Is` / `errors.As`**：例如 `isAddrInUse` 判断 `syscall.EADDRINUSE` 与 Windows errno 10048；`EnsureIndex` 解包 MySQL 错误码。
- **启动失败必须落盘**：所有启动期致命错误都必须经过 `fatalStartup`，确保 `logs/startup-error.log` 有记录。
- **运行期非致命错误降级为日志**：accesslog 写入失败、SQL pragma 设置失败、DB 连接池 Ping 失败等场景均 `log.Printf` 后继续运行，不中断服务。
- **持久化双写必须有明确的降级语义**：`store.Save` 的注释明确要求返回错误，禁止静默成功；`store.Load` 允许回退 JSON。
- **HTTP 中间件不向客户端泄露内部错误**：拦截决策通过 `blockpage.Serve` 返回固定状态码，内部细节仅入日志。

## 5. 结论

该仓库的错误处理体系围绕「标准库 error 链 + 启动期 fatal + 运行期日志降级 + 持久化双写兜底」展开，没有自定义错误类型或统一的 error 包。核心约定是：启动失败必须写 `logs/startup-error.log` 并退出；运行期错误尽量降级为日志；持久化失败必须返回错误以保证一致性可见性。