# API 接口参考

<cite>
**本文档引用的文件**
- [internal/admin/server.go](file://internal/admin/server.go)
- [internal/config/config.go](file://internal/config/config.go)
- [README.md](file://README.md)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细接口说明](#详细接口说明)
6. [依赖关系分析](#依赖关系分析)
7. [性能与限流建议](#性能与限流建议)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)

## 简介
本文档是沃盾 WAF 管理后台 API 的完整参考，覆盖认证机制、全部管理端点、请求参数、响应格式、错误码、使用示例、最佳实践与安全注意事项。所有接口默认仅本机可访问，且需要 Basic Auth 认证；未配置密码时管理后台拒绝启动。

## 项目结构
管理后台 HTTP API 集中在 `internal/admin` 包中，由 `Server` 注册路由并提供中间件、配置持久化、规则热加载、指标导出、日志查询、可信 IP/灰名单分页、诊断与建议应用等能力。

```mermaid
graph TB
Client["调用方<br/>浏览器 / 脚本 / Prometheus"] --> Admin["管理后台 Server<br/>internal/admin/server.go"]
Admin --> ConfigHolder["配置容器<br/>internal/config/config.go"]
Admin --> Store["配置持久化<br/>store.Save / LoadRule"]
Admin --> Metrics["指标快照<br/>metrics.Snapshot"]
Admin --> AttackLog["攻击日志<br/>attacklog.List / QueryReport"]
Admin --> TrustStore["可信 IP 存储"]
Admin --> GreyStore["灰名单存储"]
Admin --> Restart["服务重启"]
Admin --> Alert["告警通知"]
Admin --> Rules["WAF 规则仓库"]
```

**图表来源**
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:305-412](file://internal/admin/server.go#L305-L412)
- [internal/admin/server.go:762-870](file://internal/admin/server.go#L762-L870)

**章节来源**
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:244-279](file://internal/admin/server.go#L244-L279)

## 核心组件
- 管理后台服务器：负责路由注册、Basic Auth 中间件、失败锁定、配置保存、规则热加载、指标与报表、日志读取、可信 IP/灰名单分页、诊断建议应用、服务重启与告警测试。
- 配置模型：顶层 `Config` 与各子模块（`AdminConfig`、`AlertConfig`、`CCDefenseConfig`、`RateLimitConfig`、`WAFRulesConfig` 等）提供默认值归一化与校验。
- 认证凭据：以 SHA-256 哈希形式缓存用户名与密码哈希，支持热更新，失败计数按客户端 IP 做窗口锁定。

**章节来源**
- [internal/admin/server.go:38-108](file://internal/admin/server.go#L38-L108)
- [internal/config/config.go:42-81](file://internal/config/config.go#L42-L81)
- [internal/config/config.go:540-555](file://internal/config/config.go#L540-L555)

## 架构总览
管理后台监听独立地址（默认 `127.0.0.1:9090`），所有 `/api/*` 请求先经过 Basic Auth 中间件，再进入具体处理器。配置修改通过 `store.Save` 落库并原子发布到配置容器；规则修改先编译验证，再落库并热切换引擎。

```mermaid
sequenceDiagram
participant C as "调用方"
participant M as "Basic Auth 中间件"
participant H as "API 处理器"
participant S as "配置持久化 store"
participant R as "规则仓库"
C->>M : "HTTP 请求 + Basic Auth"
M->>M : "校验用户/密码哈希 + 失败锁定"
alt 认证成功
M->>H : "转发请求"
alt 配置保存
H->>S : "Save(合并/归一化/校验)"
S-->>H : "成功"
H-->>C : "200 + 保存结果"
else 规则保存
H->>R : "NewFromText 编译验证"
R-->>H : "引擎或错误"
H->>S : "SaveRule(coraza_conf, waf_rules)"
S-->>H : "成功"
H-->>C : "200 + 热加载结果"
else 其他接口
H-->>C : "200 + 业务数据"
end
else 认证失败
M-->>C : "401 Unauthorized"
end
```

**图表来源**
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:786-870](file://internal/admin/server.go#L786-L870)

## 详细接口说明

### 认证机制
- 认证方式：HTTP Basic Auth。
- 用户名与密码哈希：服务端缓存用户名与密码的 SHA-256 哈希，比较时使用常量时间比较函数。
- 暴力破解防护：同一客户端 IP 在 10 分钟内连续失败达到 10 次后锁定 5 分钟，返回 `429 Too Many Requests`，并带 `Retry-After: 60`。
- 失败锁定状态：认证成功后清除该客户端的失败计数。
- 空密码保护：若 `admin.password` 为空，管理后台直接拒绝启动；运行时若凭据缺失也会返回 `503 Service Unavailable`。

```mermaid
flowchart TD
Start(["请求进入"]) --> CheckEmpty{"密码是否已配置?"}
CheckEmpty --> |否| Return503["返回 503 未配置"]
CheckEmpty --> |是| CheckLock{"是否在锁定窗口?"}
CheckLock --> |是| Return429["返回 429 + Retry-After"]
CheckLock --> |否| ReadAuth["读取 Basic Auth"]
ReadAuth --> HasAuth{"是否携带凭据?"}
HasAuth --> |否| Return401A["返回 401 + WWW-Authenticate"]
HasAuth --> |是| Compare["对比用户名与密码哈希"]
Compare --> Match{"是否匹配?"}
Match --> |否| RecordFail["记录失败次数"]
RecordFail --> Return401B["返回 401 + WWW-Authenticate"]
Match --> |是| ClearFails["清除失败计数"]
ClearFails --> Next["放行到目标处理器"]
```

**图表来源**
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:192-242](file://internal/admin/server.go#L192-L242)

**章节来源**
- [internal/admin/server.go:38-108](file://internal/admin/server.go#L38-L108)
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:192-242](file://internal/admin/server.go#L192-L242)
- [internal/admin/server.go:244-279](file://internal/admin/server.go#L244-L279)

### 健康检查
- 方法：GET
- 路径：`/api/health`
- 认证：需要 Basic Auth
- 请求参数：无
- 响应字段：
  - `status`：字符串，固定为 `ok`
  - `uptime`：运行时长
  - `version`：版本
  - `license`：许可信息
- 错误码：
  - `200`：正常
  - `401`：未认证
  - `429`：被锁定
  - `503`：未配置密码

**章节来源**
- [internal/admin/server.go:283-290](file://internal/admin/server.go#L283-L290)

### 配置管理
- 读取配置
  - 方法：GET
  - 路径：`/api/config`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：当前生效配置的 JSON 副本；敏感字段如 `challenge_cookie_key`、`admin.password`、`alert.smtp_password` 会被脱敏为 `***`
- 保存配置
  - 方法：PUT
  - 路径：`/api/config`
  - 认证：需要 Basic Auth
  - 请求体：JSON，允许部分字段更新；采用浅合并策略，缺失块沿用当前生效值
  - 校验与归一化：
    - 请求体大小限制为 1MB
    - 自动归一化各子模块默认值
    - 校验 `trusted_proxies`，非法或全网段条目会拒绝保存
    - 空密码或 `***` 表示保持原密码
  - 响应：
    - `message`：保存结果消息
    - `restart_required`：是否需要重启
  - 错误码：
    - `200`：保存成功
    - `400`：请求体解析失败、配置校验失败
    - `500`：写入配置失败

**章节来源**
- [internal/admin/server.go:305-317](file://internal/admin/server.go#L305-L317)
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:414-471](file://internal/admin/server.go#L414-L471)

### 统计信息
- 方法：GET
- 路径：`/api/stats`
- 认证：需要 Basic Auth
- 请求参数：无
- 响应字段（节选）：
  - `uptime`、`start_time`、`go_version`
  - `num_goroutine`、`num_cpu`
  - `memory_mb`、`memory_sys_mb`、`system_total_mb`、`memory_used_percent`、`cpu_percent`
  - `proxy_listen`、`proxy_backend`
  - `cc_defense_enabled`、`rate_limit_enabled`、`block_requests`
  - `restart_needed`、`version`、`license`
- 错误码：
  - `200`：正常
  - `401`：未认证
  - `429`：被锁定

**章节来源**
- [internal/admin/server.go:970-995](file://internal/admin/server.go#L970-L995)

### 状态查询
- 方法：GET
- 路径：`/api/state`
- 认证：需要 Basic Auth
- 请求参数：无
- 响应字段：
  - `restart_needed`
  - `version`
  - `license`
  - `go_version`
- 用途：非仪表盘页面轮询，用于显示“需要重启”横幅与页脚版本信息

**章节来源**
- [internal/admin/server.go:997-1008](file://internal/admin/server.go#L997-L1008)

### 日志管理
- 访问日志尾部
  - 方法：GET
  - 路径：`/api/logs`
  - 认证：需要 Basic Auth
  - 请求参数：
    - `lines`：读取行数，默认 200，最大 2000
  - 响应：
    - `logs`：最近若干行
    - `file`：实际读取的文件路径
  - 错误码：
    - `200`：正常
    - `401`：未认证
    - `429`：被锁定
- 攻击日志列表
  - 方法：GET
  - 路径：`/api/attack_logs`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：`logs` 数组，最多返回 200 条
- 清空攻击日志
  - 方法：POST
  - 路径：`/api/attack_logs/clear`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：`message`

**章节来源**
- [internal/admin/server.go:673-685](file://internal/admin/server.go#L673-L685)
- [internal/admin/server.go:1010-1040](file://internal/admin/server.go#L1010-L1040)

### 报表查询
- 攻击报表聚合
  - 方法：GET
  - 路径：`/api/reports/attack`
  - 认证：需要 Basic Auth
  - 请求参数：
    - `range`：时间范围，支持 `h24`（近 24 小时，按小时）、`d7`（近 7 天，按天，默认）、`d30`（近 30 天，按天）
  - 响应：趋势、拦截类型分布、TOP IP/路径/UA 等聚合数据，以及 `range` 与 `granularity`
  - 错误码：
    - `200`：正常
    - `500`：报表聚合失败
- CSV 明细导出
  - 方法：GET
  - 路径：`/api/reports/attack.csv`
  - 认证：需要 Basic Auth
  - 请求参数：
    - `range`：同上
  - 响应：UTF-8 BOM 的 CSV 文本，浏览器下载为 `attack_report.csv`
  - 错误码：
    - `200`：正常
    - `500`：CSV 导出失败

**章节来源**
- [internal/admin/server.go:687-735](file://internal/admin/server.go#L687-L735)

### 可信 IP 管理
- 方法：GET
- 路径：`/api/trusted_ips`
- 认证：需要 Basic Auth
- 请求参数：
  - `page`：页码，默认 1
  - `page_size`：每页条数，默认 20，最大 200
- 响应：
  - `list`：可信 IP 条目数组
  - `total`：总数
  - `page`、`page_size`
- 错误码：
  - `200`：正常
  - `401`：未认证
  - `429`：被锁定

**章节来源**
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)

### 灰名单管理
- 方法：GET
- 路径：`/api/grey_ips`
- 认证：需要 Basic Auth
- 请求参数：
  - `page`：页码，默认 1
  - `page_size`：每页条数，默认 20，最大 200
- 响应：
  - `list`：灰名单条目数组
  - `total`：总数
  - `page`、`page_size`
- 错误码：
  - `200`：正常
  - `401`：未认证
  - `429`：被锁定

**章节来源**
- [internal/admin/server.go:898-923](file://internal/admin/server.go#L898-L923)

### 指标导出
- JSON 指标
  - 方法：GET
  - 路径：`/api/metrics`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：计数器快照，包含 `total_requests`、`waf_blocked`、`cc_blocked`、`cc_challenged`、`captcha_passed`、`captcha_failed`、`rate_limit_blocked`、`conn_limit_dropped`、`ip_check_blocked`、`firewall_blocked`、`whitelist_pass` 及 `total_blocked`
- Prometheus 文本指标
  - 方法：GET
  - 路径：`/metrics`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：Prometheus 文本格式，`Content-Type: text/plain; version=0.0.4; charset=utf-8`

**章节来源**
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)

### 服务重启
- 方法：POST
- 路径：`/api/restart`
- 认证：需要 Basic Auth
- 请求参数：无
- 响应：`message` 提示正在重启
- 行为：异步延迟后调用系统重启逻辑

**章节来源**
- [internal/admin/server.go:473-482](file://internal/admin/server.go#L473-L482)

### 告警测试
- 方法：POST
- 路径：`/api/alert/test`
- 认证：需要 Basic Auth
- 请求参数：无
- 响应：
  - `ok`：布尔
  - `message`：发送结果消息
  - 当未配置任何通知渠道时返回 `ok=false` 与错误说明
- 行为：向 SMTP、Webhook、钉钉、企业微信、飞书等已配置渠道发送测试告警

**章节来源**
- [internal/admin/server.go:484-493](file://internal/admin/server.go#L484-L493)

### 告警模板管理
- 获取模板
  - 方法：GET
  - 路径：`/api/alert_templates`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：
    - `templates`：模板详情数组，包含 `id`、`name`、`desc`、`data_source`、`enabled`、`thresholds`、`param_desc`
    - `cooldown_min`：冷却时间
- 保存模板
  - 方法：PUT
  - 路径：`/api/alert_templates`
  - 认证：需要 Basic Auth
  - 请求体：
    - `templates`：模板 ID 与阈值覆盖数组
    - `cooldown_min`：冷却时间，默认 10
  - 校验：只接受已知模板 ID，未知 ID 返回 `400`
  - 响应：
    - `message`：保存结果
    - `restart_required`：热生效，无需重启

**章节来源**
- [internal/admin/server.go:495-593](file://internal/admin/server.go#L495-L593)

### 诊断工具
- 获取诊断
  - 方法：GET
  - 路径：`/api/diagnostics`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：
    - `diagnostics`：诊断建议列表
    - `summary`：CPU、总请求、拦截总数、挑战总数、验证码通过率、攻击日志数量、分类 TOP 等摘要
    - `restart_needed`：是否需要重启
- 应用诊断建议
  - 方法：POST
  - 路径：`/api/diagnostics/apply`
  - 认证：需要 Basic Auth
  - 请求体：
    - `ids`：要应用的建议 ID 数组，至少一条
  - 响应：
    - `message`：应用结果
    - `applied`：已应用建议列表
    - `restart_required`：部分更改需重启

**章节来源**
- [internal/admin/server.go:595-671](file://internal/admin/server.go#L595-L671)

### 规则管理
- 获取规则
  - 方法：GET
  - 路径：`/api/rules`
  - 认证：需要 Basic Auth
  - 请求参数：无
  - 响应：
    - `coraza_conf`：Coraza 规则文本
    - `waf_rules`：结构化 WAF 规则配置
    - `hot_reload`：是否支持热加载
    - `rules_source`：数据来源，DB 优先
  - 错误码：
    - `503`：规则仓库未就绪
    - `500`：读取规则失败
- 保存规则
  - 方法：PUT
  - 路径：`/api/rules`
  - 认证：需要 Basic Auth
  - 请求体：
    - `coraza_conf`：可选，缺省或空表示保持现有
    - `waf_rules`：可选，缺省表示保持现有
  - 校验：
    - 请求体大小限制为 8MB
    - 保存前编译验证，不合法则返回 `400` 且不落库
    - `coraza_conf` 不能为空
  - 响应：
    - `message`：保存结果
    - `restart_required`：热加载，无需重启
  - 错误码：
    - `400`：请求体解析失败、规则编译失败、规则内容为空
    - `500`：规则保存失败
    - `503`：规则仓库未就绪

**章节来源**
- [internal/admin/server.go:762-870](file://internal/admin/server.go#L762-L870)

### 静态资源与法律文本
- 静态资源
  - 路径：`/` 与非 `/api/` 前缀路径
  - 行为：从内嵌文件系统读取前端资源，找不到时回退到 `admin.html`
- 许可证与第三方声明
  - 方法：GET
  - 路径：`/api/license`、`/api/notice`
  - 认证：需要 Basic Auth
  - 响应：纯文本内容

**章节来源**
- [internal/admin/server.go:1093-1117](file://internal/admin/server.go#L1093-L1117)
- [internal/admin/server.go:293-303](file://internal/admin/server.go#L293-L303)

## 依赖关系分析
- 路由层：`registerRoutes` 集中注册所有 `/api/*` 端点。
- 认证层：`authMiddleware` 统一处理 Basic Auth、失败锁定与凭据热更新。
- 配置层：`handleGetConfig`/`handlePutConfig` 使用 `config.Holder` 并发安全读取，并通过 `store.Save` 持久化。
- 规则层：`handleGetRules`/`handlePutRules` 通过 `store.LoadRule`/`SaveRule` 读写规则，并使用 `waf.NewFromText` 编译验证后热切换引擎。
- 指标与报表：`handleMetrics`/`handlePrometheus` 读取 `metrics.Snapshot` 与 `PrometheusText`；`handleAttackReport`/`handleAttackReportCSV` 基于 `attacklog.QueryReport`/`QueryRangeCSV`。
- 日志与状态：`handleLogs` 使用 `tailLines` 高效读取日志尾部；`handleStats`/`handleState` 读取运行时与轻量全局状态。

```mermaid
graph LR
Routes["路由注册"] --> Auth["Basic Auth 中间件"]
Auth --> Handlers["API 处理器"]
Handlers --> Config["配置 Holder"]
Handlers --> Store["配置/规则持久化"]
Handlers --> Metrics["指标快照"]
Handlers --> Logs["攻击日志/访问日志"]
Handlers --> Trust["可信 IP 存储"]
Handlers --> Grey["灰名单存储"]
Handlers --> Restart["重启"]
Handlers --> Alert["告警"]
```

**图表来源**
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:305-412](file://internal/admin/server.go#L305-L412)
- [internal/admin/server.go:762-870](file://internal/admin/server.go#L762-L870)

**章节来源**
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)

## 性能与限流建议
- 指标与状态接口：
  - `/api/stats` 使用 `runtime/metrics` 而非 `runtime.ReadMemStats`，避免 STW 停顿，适合高频轮询。
  - `/api/state` 仅返回重启标志与版本信息，开销极低。
- 日志读取：
  - `/api/logs` 使用 `tailLines` 从文件末尾按 64KB 块回读，避免整文件载入内存。
- 指标导出：
  - `/metrics` 文本渲染成本极低，无需缓存。
- 配置保存：
  - PUT 请求体限制为 1MB，防止过大请求体影响服务。
- 规则保存：
  - PUT 请求体限制为 8MB，保存前先编译验证，确保线上引擎不被坏规则破坏。
- 前端轮询：
  - 仪表盘轮询 `/api/stats` 与 `/api/metrics`，其它页面轮询 `/api/state`，按需降低频率。

**章节来源**
- [internal/admin/server.go:945-968](file://internal/admin/server.go#L945-L968)
- [internal/admin/server.go:1042-1089](file://internal/admin/server.go#L1042-L1089)
- [internal/admin/server.go:319-326](file://internal/admin/server.go#L319-L326)
- [internal/admin/server.go:797-800](file://internal/admin/server.go#L797-L800)

## 故障排查指南
- 401 Unauthorized：
  - 未携带 Basic Auth 或用户名/密码不匹配。
  - 检查 `admin.username` 与 `admin.password` 是否正确。
- 429 Too Many Requests：
  - 同一客户端 IP 在短时间内连续失败达到上限后被锁定。
  - 等待锁定窗口结束或修正凭据。
- 503 Service Unavailable：
  - 未配置 `admin.password`，管理后台拒绝启动或凭据缺失。
- 配置保存失败：
  - 检查请求体是否为合法 JSON。
  - 检查 `trusted_proxies` 是否包含非法或全网段条目。
  - 确认写入权限与数据库连接正常。
- 规则保存失败：
  - 检查 Coraza 规则语法是否合法。
  - 确认 `coraza_conf` 不为空。
  - 检查规则仓库是否就绪。

**章节来源**
- [internal/admin/server.go:150-182](file://internal/admin/server.go#L150-L182)
- [internal/admin/server.go:192-242](file://internal/admin/server.go#L192-L242)
- [internal/admin/server.go:319-412](file://internal/admin/server.go#L319-L412)
- [internal/admin/server.go:786-870](file://internal/admin/server.go#L786-L870)

## 结论
沃盾管理后台 API 提供完整的运维能力：健康检查、配置管理、统计与状态、日志与报表、可信 IP/灰名单、指标导出、服务重启、告警测试与模板、诊断建议、规则在线管理。所有接口均受 Basic Auth 与失败锁定保护，配置与规则变更具备幂等性、校验与审计。生产环境应严格限制监听地址、设置强密码、合理配置轮询频率与请求体大小，并结合诊断工具持续优化 CC 防护与告警策略。