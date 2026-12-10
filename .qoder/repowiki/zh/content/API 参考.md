# API 参考

<cite>
**本文引用的文件**   
- [cmd/warden/main.go](file://cmd/warden/main.go)
- [internal/admin/server.go](file://internal/admin/server.go)
- [config.json](file://config.json)
- [README.md](file://README.md)
- [go.mod](file://go.mod)
- [internal/proxy/ratelimit.go](file://internal/proxy/ratelimit.go)
- [internal/proxy/cc_defense.go](file://internal/proxy/cc_defense.go)
- [internal/waf/holder.go](file://internal/waf/holder.go)
- [internal/waf/load.go](file://internal/waf/load.go)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [接口详细参考](#接口详细参考)
6. [依赖关系分析](#依赖关系分析)
7. [性能与并发特性](#性能与并发特性)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：客户端集成与调试](#附录客户端集成与调试)

## 简介

沃盾 WAF 管理 API 提供健康检查、配置管理、状态查询、日志与报表、可信 IP 与灰名单管理、指标导出、规则在线编辑、告警模板、诊断建议以及服务重启等能力。所有管理端点统一位于 `/api/*`，默认仅监听本机地址；若启用管理后台，则必须显式设置 `admin.password`，否则服务会拒绝启动管理后台。

API 的认证采用 HTTP Basic Auth，失败请求按客户端地址进行窗口计数与锁定，防止暴力破解。配置保存支持热生效字段（如密码、告警模板）与需重启字段（如监听地址、WAF 引擎相关项）。

## 项目结构

管理 API 由独立的管理后台 HTTP 服务承载，业务流量则由主进程中的反向代理与 WAF 中间件处理。两者共享同一份配置容器，但监听端口、超时与安全策略不同。

```mermaid
graph TB
Client["客户端"] --> Proxy["业务监听器<br/>HTTP/HTTPS"]
Proxy --> Mux["业务路由与中间件"]
Mux --> WAFHolder["WAF 引擎容器"]
WAFHolder --> Backend["后端应用"]
AdminClient["管理员或自动化客户端"] --> AdminServer["管理后台服务<br/>/api/*"]
AdminServer --> Auth["Basic Auth 中间件"]
Auth --> Routes["管理路由表"]
Routes --> ConfigStore["配置持久化"]
Routes --> RuleRepo["规则仓库"]
Routes --> TrustStore["可信 IP 存储"]
Routes --> GreyStore["灰名单存储"]
Routes --> Metrics["指标与系统信息"]
```

**图表来源**   
- [cmd/warden/main.go:153-204](file://cmd/warden/main.go#L153-L204)
- [internal/admin/server.go:110-148](file://internal/admin/server.go#L110-L148)

**章节来源**   
- [cmd/warden/main.go:39-270](file://cmd/warden/main.go#L39-L270)
- [internal/admin/server.go:68-148](file://internal/admin/server.go#L68-L148)
- [config.json:1-127](file://config.json#L1-L127)

## 核心组件

| 组件 | 职责 | 关键行为 |
|---|---|---|
| 管理后台服务 | 暴露 `/api/*` 管理接口 | Basic Auth、失败锁定、配置合并、审计记录 |
| 配置容器 | 提供并发安全的只读快照 | 复制-修改-替换，避免数据竞争 |
| 规则仓库 | 持久化并热加载 Coraza 规则 | 先编译验证，再落库与切换 |
| 可信 IP 存储 | 分页查询已信任 IP | 未就绪时返回空列表 |
| 灰名单存储 | 分页查询挑战失败递进 IP | 未就绪时返回空列表 |
| 指标与系统信息 | 暴露计数器、Prometheus 文本、运行状态 | 轻量读取，避免 STW 停顿 |

**章节来源**   
- [internal/admin/server.go:68-148](file://internal/admin/server.go#L68-L148)
- [internal/admin/server.go:756-782](file://internal/admin/server.go#L756-L782)
- [internal/admin/server.go:872-923](file://internal/admin/server.go#L872-L923)
- [internal/admin/server.go:925-1008](file://internal/admin/server.go#L925-L1008)

## 架构总览

```mermaid
sequenceDiagram
participant Admin as "管理客户端"
participant AdminSrv as "管理后台服务"
participant Auth as "Basic Auth 中间件"
participant Store as "配置持久化"
participant RuleRepo as "规则仓库"
participant Audit as "审计日志"
Admin->>AdminSrv : "PUT /api/config"
AdminSrv->>Auth : "校验凭据"
Auth-->>AdminSrv : "通过"
AdminSrv->>AdminSrv : "浅合并请求体与当前配置"
AdminSrv->>Store : "写入配置文件"
Store-->>AdminSrv : "成功"
AdminSrv->>AdminSrv : "发布新配置快照"
AdminSrv->>Audit : "记录配置变更事件"
AdminSrv-->>Admin : "200 + 保存结果"
```

**图表来源**   
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:414-442](file://internal/admin/server.go#L414-L442)

## 接口详细参考

### 通用约定

- 基础路径：`/api/*`
- 内容类型：`application/json; charset=utf-8`
- 缓存控制：`no-store`
- 认证：除健康检查外，管理端点均受 Basic Auth 保护
- 错误响应：多数接口使用 `{ "error": "描述" }` 或 `{ "message": "描述", "restart_required": true/false }`

### 健康检查

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/health` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `status`、`uptime`、`version`、`license` |
| 错误码 | `503` 当未配置密码或认证不可用 |

示例成功响应：

```json
{
  "status": "ok",
  "uptime": "1小时2分3秒",
  "version": "版本号",
  "license": "许可标识"
}
```

示例错误响应：

```json
{
  "error": "admin: password not configured"
}
```

**章节来源**   
- [internal/admin/server.go:110-116](file://internal/admin/server.go#L110-L116)
- [internal/admin/server.go:283-290](file://internal/admin/server.go#L283-L290)
- [internal/admin/server.go:138-182](file://internal/admin/server.go#L138-L182)

### 配置管理

#### 读取配置

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/config` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | 当前配置对象，敏感字段被脱敏 |
| 错误码 | `503` 当未配置密码 |

敏感字段脱敏说明：

- `cc_defense.challenge_cookie_key` 显示为 `***`
- `admin.password` 显示为 `***`
- `alert.smtp_password` 显示为 `***`

#### 保存配置

| 项目 | 说明 |
|---|---|
| 方法 | `PUT` |
| URL | `/api/config` |
| 认证 | 需要 Basic Auth |
| 请求体 | JSON 配置片段，顶层块浅合并 |
| 成功响应 | `message`、`restart_required` |
| 错误码 | `400` 解析失败或可信代理不合法；`500` 写入失败 |

请求体规则：

- 缺失顶层块沿用当前生效值
- `admin.password` 为空或回显值时保持原密码
- `alert.smtp_password` 为 `***` 时保持原值
- 子配置块会执行 `Normalize()` 归一化
- `trusted_proxies` 在保存前严格校验

示例请求体：

```json
{
  "listen": ":81",
  "backend": "http://127.0.0.1:8002",
  "rate_limit": {
    "enabled": true,
    "hot_path_max": 300
  }
}
```

示例成功响应：

```json
{
  "message": "配置已保存",
  "restart_required": true
}
```

示例错误响应：

```json
{
  "error": "trusted_proxies 配置有误: 存在空行（请删除多余空白行）"
}
```

**章节来源**   
- [internal/admin/server.go:305-317](file://internal/admin/server.go#L305-L317)
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:414-471](file://internal/admin/server.go#L414-L471)

### 状态查询

#### 运行状态

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/stats` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | 运行时长、Go 版本、协程数、CPU、内存、监听与后端、功能开关、重启标志、版本与许可 |
| 错误码 | `503` 当未配置密码 |

关键字段：

- `uptime`
- `start_time`
- `go_version`
- `num_goroutine`
- `memory_mb`
- `cpu_percent`
- `proxy_listen`
- `proxy_backend`
- `cc_defense_enabled`
- `rate_limit_enabled`
- `block_requests`
- `restart_needed`
- `version`
- `license`

#### 轻量全局状态

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/state` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `restart_needed`、`version`、`license`、`go_version` |
| 错误码 | `503` 当未配置密码 |

该接口适合非仪表盘页面轮询，避免采集 CPU/内存等高成本信息。

**章节来源**   
- [internal/admin/server.go:970-1008](file://internal/admin/server.go#L970-L1008)

### 日志管理

#### 访问日志尾部

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/logs?lines=N` |
| 认证 | 需要 Basic Auth |
| 请求参数 | `lines`：正整数，最大 2000 |
| 成功响应 | `logs`、`file` |
| 错误码 | 文件不可用时仍返回 `200`，并在 `note` 中说明 |

示例成功响应：

```json
{
  "logs": ["最近一行日志"],
  "file": "logs/access.log.2026-01-01"
}
```

#### 攻击日志

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/attack_logs` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `logs` 数组，最多 200 条 |
| 错误码 | 无专用错误码 |

#### 清空攻击日志

| 项目 | 说明 |
|---|---|
| 方法 | `POST` |
| URL | `/api/attack_logs/clear` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `message` |
| 错误码 | 无专用错误码 |

示例成功响应：

```json
{
  "message": "攻击日志已清空"
}
```

#### 攻击报表

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/reports/attack?range=h24|d7|d30` |
| 认证 | 需要 Basic Auth |
| 请求参数 | `range`：`h24` 按小时、`d7` 按天、`d30` 按天 |
| 成功响应 | 趋势、拦截类型分布、TOP IP、TOP 路径、TOP UA、范围与粒度 |
| 错误码 | `500` 聚合失败 |

#### 攻击报表 CSV 导出

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/reports/attack.csv?range=h24|d7|d30` |
| 认证 | 需要 Basic Auth |
| 请求参数 | `range`：同上 |
| 成功响应 | UTF-8 BOM 的 CSV 附件 |
| 错误码 | `500` 导出失败 |

**章节来源**   
- [internal/admin/server.go:673-735](file://internal/admin/server.go#L673-L735)
- [internal/admin/server.go:1010-1089](file://internal/admin/server.go#L1010-L1089)

### 可信 IP 与灰名单

#### 可信 IP 分页

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/trusted_ips?page=N&page_size=M` |
| 认证 | 需要 Basic Auth |
| 请求参数 | `page`：正整数；`page_size`：正整数且不超过 200 |
| 成功响应 | `list`、`total`、`page`、`page_size` |
| 错误码 | 未注入存储时返回空列表 |

#### 灰名单分页

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/grey_ips?page=N&page_size=M` |
| 认证 | 需要 Basic Auth |
| 请求参数 | `page`：正整数；`page_size`：正整数且不超过 200 |
| 成功响应 | `list`、`total`、`page`、`page_size` |
| 错误码 | 未注入存储时返回空列表 |

示例成功响应：

```json
{
  "list": [],
  "total": 0,
  "page": 1,
  "page_size": 20
}
```

**章节来源**   
- [internal/admin/server.go:872-923](file://internal/admin/server.go#L872-L923)

### 指标与监控

#### JSON 指标

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/metrics` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | 计数器快照，含 `total_blocked` |

常用指标：

- `total_requests`
- `waf_blocked`
- `cc_blocked`
- `cc_challenged`
- `captcha_passed`
- `captcha_failed`
- `rate_limit_blocked`
- `conn_limit_dropped`
- `ip_check_blocked`
- `firewall_blocked`
- `whitelist_pass`

#### Prometheus 文本指标

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/metrics` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | Prometheus 文本格式 |
| 错误码 | 写响应失败时记录日志 |

**章节来源**   
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [README.md:779-799](file://README.md#L779-L799)

### 规则管理

#### 获取规则

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/rules` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `coraza_conf`、`waf_rules`、`hot_reload`、`rules_source` |
| 错误码 | `503` 规则仓库未就绪；`500` 读取失败 |

#### 保存规则

| 项目 | 说明 |
|---|---|
| 方法 | `PUT` |
| URL | `/api/rules` |
| 认证 | 需要 Basic Auth |
| 请求体 | `coraza_conf`、`waf_rules`，缺省表示保持现有 |
| 成功响应 | `message`、`restart_required` |
| 错误码 | `400` 解析失败、规则为空、编译失败；`500` 保存失败；`503` 规则仓库未就绪 |

保存流程：

1. 合并请求与当前生效规则
2. 使用 `NewFromText` 编译验证
3. 成功后写入数据库
4. 发布新配置快照
5. 原子切换 WAF 引擎
6. 记录审计事件

示例请求体：

```json
{
  "coraza_conf": "SecRuleEngine On\n...",
  "waf_rules": {
    "scanner_paths": ["/phpmyadmin"]
  }
}
```

示例成功响应：

```json
{
  "message": "规则已保存并热加载（无需重启）",
  "restart_required": false
}
```

示例错误响应：

```json
{
  "error": "规则编译失败，未保存: 指令不完整"
}
```

**章节来源**   
- [internal/admin/server.go:761-870](file://internal/admin/server.go#L761-L870)
- [internal/waf/load.go:15-45](file://internal/waf/load.go#L15-L45)

### 告警与模板

#### 测试告警

| 项目 | 说明 |
|---|---|
| 方法 | `POST` |
| URL | `/api/alert/test` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `ok`、`message` 或 `error` |
| 错误码 | 未配置通知渠道时返回 `ok=false` |

#### 获取告警模板

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/alert_templates` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `templates`、`cooldown_min` |

#### 保存告警模板

| 项目 | 说明 |
|---|---|
| 方法 | `PUT` |
| URL | `/api/alert_templates` |
| 认证 | 需要 Basic Auth |
| 请求体 | `templates`、`cooldown_min` |
| 成功响应 | `message`、`restart_required` |
| 错误码 | `400` 解析失败或未知模板；`500` 写入失败 |

**章节来源**   
- [internal/admin/server.go:484-593](file://internal/admin/server.go#L484-L593)

### 诊断与建议

#### 获取诊断

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/diagnostics` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `diagnostics`、`summary`、`restart_needed` |

摘要字段包括 CPU、总请求、拦截总数、验证码通过率、攻击日志数量与 TOP 分类。

#### 应用诊断建议

| 项目 | 说明 |
|---|---|
| 方法 | `POST` |
| URL | `/api/diagnostics/apply` |
| 认证 | 需要 Basic Auth |
| 请求体 | `ids`：建议 ID 数组 |
| 成功响应 | `message`、`applied`、`restart_required` |
| 错误码 | `400` 解析失败、未选择建议或建议不可应用；`500` 写入失败 |

**章节来源**   
- [internal/admin/server.go:595-671](file://internal/admin/server.go#L595-L671)

### 服务重启与许可证

#### 重启服务

| 项目 | 说明 |
|---|---|
| 方法 | `POST` |
| URL | `/api/restart` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | `message` |
| 错误码 | 无专用错误码 |

#### 许可证与声明

| 项目 | 说明 |
|---|---|
| 方法 | `GET` |
| URL | `/api/license`、`/api/notice` |
| 认证 | 需要 Basic Auth |
| 请求参数 | 无 |
| 成功响应 | 纯文本 |
| 错误码 | `404` 资源不存在 |

**章节来源**   
- [internal/admin/server.go:473-482](file://internal/admin/server.go#L473-L482)
- [internal/admin/server.go:292-303](file://internal/admin/server.go#L292-L303)

## 依赖关系分析

```mermaid
classDiagram
class Server {
+cfg
+auth
+trustStore
+greyStore
+ruleDriver
+ruleDSN
+holder
+registerRoutes()
+Start()
+SetTrustStore(store)
+SetGreyStore(store)
+SetRuleRepo(driver, dsn, holder)
}
class Holder {
+Handler()
+SetEngine(engine)
+Engine()
}
class RateLimiter {
+Middleware(next)
+check(ip, isHot)
}
class CCDefense {
+HandleRequest()
+ReportOffender(ip)
}
Server --> Holder : "注入规则仓库"
Server --> RateLimiter : "业务限流"
Server --> CCDefense : "CC 防护"
Holder --> Engine : "原子切换"
```

**图表来源**   
- [internal/admin/server.go:68-148](file://internal/admin/server.go#L68-L148)
- [internal/waf/holder.go:57-99](file://internal/waf/holder.go#L57-L99)
- [internal/proxy/ratelimit.go:48-90](file://internal/proxy/ratelimit.go#L48-L90)

**章节来源**   
- [internal/admin/server.go:68-148](file://internal/admin/server.go#L68-L148)
- [internal/waf/holder.go:57-99](file://internal/waf/holder.go#L57-L99)
- [internal/proxy/ratelimit.go:48-90](file://internal/proxy/ratelimit.go#L48-L90)

## 性能与并发特性

### 速率限制

- 业务请求经过 IP 级令牌桶与三档限流：热点路径、站点级、子网级。
- 超限返回 `429 Too Many Requests`，并携带 `Retry-After`。
- 限流器使用分片锁与轮转清理，避免攻击期全表扫描。
- 日志打印按 IP 限频，降低标准库日志锁争抢。

### 连接与超时

- 主服务可配置 `read_timeout_sec`、`write_timeout_sec`、`idle_timeout_sec`。
- 管理后台固定 `ReadTimeout=30s`、`WriteTimeout=30s`、`IdleTimeout=60s`。
- 连接层支持每秒连接上限与突发容量。

### 并发安全

- 配置读取一律通过 Holder 的只读快照。
- 配置更新采用复制-修改-替换，避免并发读冲突。
- 规则切换通过 Holder 原子切换引擎。
- 告警模板保存后热生效，无需重启。

**章节来源**   
- [internal/proxy/ratelimit.go:48-90](file://internal/proxy/ratelimit.go#L48-L90)
- [internal/proxy/cc_defense.go:273-304](file://internal/proxy/cc_defense.go#L273-L304)
- [cmd/warden/main.go:202-219](file://cmd/warden/main.go#L202-L219)
- [internal/admin/server.go:264-279](file://internal/admin/server.go#L264-L279)

## 故障排查指南

### 常见错误码

| 状态码 | 含义 | 常见原因 |
|---|---|---|
| `200` | 成功 | 正常返回 |
| `400` | 请求错误 | JSON 解析失败、规则为空、规则编译失败、可信代理不合法、未选择建议 |
| `401` | 未授权 | 缺少 Basic Auth 或凭据错误 |
| `403` | 禁止 | 业务层拦截 |
| `429` | 频率限制 | 管理认证失败锁定或业务限流 |
| `500` | 服务器错误 | 配置写入失败、规则保存失败、报表聚合失败 |
| `503` | 服务不可用 | 未配置密码、规则仓库未就绪、WAF 引擎未就绪 |

### 认证失败锁定

- 同一客户端在 10 分钟内连续失败达到上限后，会被锁定 5 分钟。
- 锁定期间返回 `429`，并附带 `Retry-After: 60`。
- 认证成功后清除该客户端的失败计数。

### 配置保存失败

- 优先检查 JSON 是否合法。
- 检查 `trusted_proxies` 是否为合法 IP 或 CIDR，且不能覆盖全网段。
- 检查数据库或配置文件写入权限。
- 注意部分更改需重启生效。

### 规则保存失败

- 先确认 `coraza_conf` 不为空。
- 查看编译错误信息。
- 确认规则仓库已注入，否则返回 `503`。

**章节来源**   
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:784-870](file://internal/admin/server.go#L784-L870)

## 结论

沃盾 WAF 管理 API 以 `/api/*` 统一管理入口，结合 Basic Auth、失败锁定、配置热生效与规则原子切换，提供安全、可观测、可运维的管理能力。业务侧通过限流、CC 防护、连接限制与可信代理机制保障高并发场景下的稳定性。调用方应遵循分页、大小限制与错误处理约定，并结合指标与日志完成日常运维。

## 附录：客户端集成与调试

### 认证方式

所有管理端点使用 HTTP Basic Auth。客户端应在请求头中携带用户名与密码。若未配置密码，管理后台不会对外提供服务。

### 版本兼容性

- 模块版本由 `go.mod` 管理。
- 管理 API 以当前实现为准；新增字段通常向后兼容，删除字段可能破坏旧客户端。
- 规则保存先编译验证，保证线上引擎不被坏规则影响。

### 客户端调用示例

以下示例展示常见语言如何调用健康检查与管理接口。实际使用时请替换主机、端口、用户名与密码。

- **curl**

  ```bash
  curl -u admin:your-password \
       http://127.0.0.1:9090/api/health
  ```

- **Python requests**

  ```python
  import requests
  from requests.auth import HTTPBasicAuth

  resp = requests.get(
      "http://127.0.0.1:9090/api/health",
      auth=HTTPBasicAuth("admin", "your-password")
  )
  print(resp.json())
  ```

- **Go net/http**

  ```go
  req, _ := http.NewRequest("GET", "http://127.0.0.1:9090/api/health", nil)
  req.SetBasicAuth("admin", "your-password")
  client := &http.Client{}
  resp, _ := client.Do(req)
  defer resp.Body.Close()
  ```

- **Node.js fetch**

  ```javascript
  const url = "http://127.0.0.1:9090/api/health";
  const headers = new Headers();
  headers.set("Authorization", "Basic " + btoa("admin:your-password"));
  const resp = await fetch(url, { headers });
  console.log(await resp.json());
  ```

### 调试与测试方法

- 使用 `/api/health` 验证服务可达性。
- 使用 `/api/state` 快速判断是否需要重启。
- 使用 `/api/metrics` 观察拦截与放行指标。
- 使用 `/api/logs?lines=200` 查看最近访问日志。
- 使用 `/api/attack_logs` 与 `/api/reports/attack` 分析攻击趋势。
- 使用 `/api/alert/test` 验证通知渠道。
- 使用 `/api/diagnostics` 获取调参建议。

**章节来源**   
- [README.md:756-776](file://README.md#L756-L776)
- [go.mod:1-36](file://go.mod#L1-L36)
- [internal/admin/server.go:283-290](file://internal/admin/server.go#L283-L290)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)