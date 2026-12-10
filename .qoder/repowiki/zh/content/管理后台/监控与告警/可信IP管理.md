# 可信IP管理

<cite>
**本文引用的文件**   
- [internal/admin/server.go](file://internal/admin/server.go)
- [internal/truststore/truststore.go](file://internal/truststore/truststore.go)
- [internal/proxy/cc_defense.go](file://internal/proxy/cc_defense.go)
- [internal/proxy/ip_whitelist.go](file://internal/proxy/ip_whitelist.go)
- [web/admin.html](file://web/admin.html)
- [README.md](file://README.md)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能与缓存特性](#性能与缓存特性)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：接口与数据模型](#附录接口与数据模型)

## 简介

本文说明沃盾 WAF 的“可信 IP”管理能力。可信 IP 是 CC 防御与验证码挑战体系中的信任通道：客户端通过验证码或通过一段时间内的访问次数晋升后，会在 TTL 内进入可信状态，从而跳过部分 CC 相关判定。可信 IP 列表目前提供分页查询能力，并持久化到数据库；同时需要区分“可信 IP”与“灰名单”，二者在目的、状态和生命周期上完全不同。

当前仓库中已暴露的可信 IP 管理入口为只读分页查询接口，前端管理页面也仅展示可信 IP 列表。批量添加、删除、更新等写操作在当前代码路径中未直接暴露 API，但底层持久化层提供了写入、删除与过期清理能力，可作为后续扩展的基础。

## 项目结构

可信 IP 功能涉及管理后台路由、持久化存储、内存态追踪以及前端展示四个层次：

```mermaid
graph TB
Admin["管理后台服务<br/>internal/admin/server.go"]
TrustStore["可信 IP 持久化层<br/>internal/truststore/truststore.go"]
CCDefense["CC 防御与可信 IP 追踪<br/>internal/proxy/cc_defense.go"]
Whitelist["IP 白名单匹配器<br/>internal/proxy/ip_whitelist.go"]
Frontend["管理前端页面<br/>web/admin.html"]
Database[("数据库表 trusted_ip")]
Frontend --> Admin
Admin --> TrustStore
CCDefense --> TrustStore
TrustStore --> Database
CCDefense --> Whitelist
```

**图表来源**   
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/truststore/truststore.go:20-48](file://internal/truststore/truststore.go#L20-L48)
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/proxy/ip_whitelist.go:22-25](file://internal/proxy/ip_whitelist.go#L22-L25)
- [web/admin.html:168-196](file://web/admin.html#L168-L196)

**章节来源**   
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/truststore/truststore.go:1-48](file://internal/truststore/truststore.go#L1-L48)
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [web/admin.html:168-196](file://web/admin.html#L168-L196)

## 核心组件

可信 IP 的核心由以下部分组成：

| 组件 | 职责 | 关键行为 |
|---|---|---|
| 管理后台路由 | 注册并处理 `/api/trusted_ips` | 解析分页参数，调用持久化层返回分页结果 |
| 可信 IP 持久化层 | 保存、删除、分页查询可信 IP | 使用 `trusted_ip` 表，按 `since` 倒序分页 |
| CC 可信 IP 追踪器 | 维护内存态可信 IP、TTL、访问计数与晋升 | 支持验证码晋升、访问次数晋升、过期清理与启动恢复 |
| IP 白名单匹配器 | 基于 CIDR 快速放行请求 | 命中时跳过 CC 防御、限流、防火墙自动拉黑等前置链路 |
| 管理前端 | 展示可信 IP 列表与分页控件 | 调用后端分页接口并渲染表格 |

**章节来源**   
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)
- [internal/truststore/truststore.go:13-18](file://internal/truststore/truststore.go#L13-L18)
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/proxy/ip_whitelist.go:22-25](file://internal/proxy/ip_whitelist.go#L22-L25)
- [web/admin.html:168-196](file://web/admin.html#L168-L196)

## 架构总览

可信 IP 的数据流分为“查询路径”和“状态路径”。查询路径用于管理后台展示；状态路径用于运行时判断 IP 是否可信。

```mermaid
sequenceDiagram
participant Browser as "浏览器"
participant AdminAPI as "管理后台 API"
participant Store as "可信 IP 持久化层"
participant DB as "数据库 trusted_ip 表"
Browser->>AdminAPI : "GET /api/trusted_ips?page=1&page_size=20"
AdminAPI->>AdminAPI : "解析 page 与 page_size"
AdminAPI->>Store : "List(offset, limit)"
Store->>DB : "统计总数并按 since 倒序分页"
DB-->>Store : "记录集合与总数"
Store-->>AdminAPI : "list 与 total"
AdminAPI-->>Browser : "JSON 分页结果"
```

**图表来源**   
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)

可信 IP 的状态路径如下：

```mermaid
flowchart TD
Start["客户端请求进入"] --> CheckTrusted{"内存态是否可信且未过期"}
CheckTrusted --> |是| SkipCC["跳过 CC 相关判定"]
CheckTrusted --> |否| CountVisit["累计访问次数"]
CountVisit --> Threshold{"达到晋升阈值"}
Threshold --> |是| Promote["晋升为可信 IP"]
Threshold --> |否| Continue["继续正常防护流程"]
Promote --> Persist["写入持久化层"]
Persist --> TTLCheck{"TTL 是否到期"}
TTLCheck --> |是| Expire["从内存与持久化层移除"]
TTLCheck --> |否| Keep["保持可信状态"]
```

**图表来源**   
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)

## 详细组件分析

### 可信 IP 分页查询接口

接口定义位于管理后台路由注册处，实际处理器负责解析分页参数并返回 JSON。

| 项目 | 说明 |
|---|---|
| 方法 | GET |
| 路径 | `/api/trusted_ips` |
| 认证 | 管理后台 Basic Auth |
| 分页参数 | `page`、`page_size` |
| 默认值 | `page` 默认为 1，`page_size` 默认为 20 |
| 上限限制 | `page_size` 最大允许 200 |
| 成功响应 | HTTP 200，包含 `list`、`total`、`page`、`page_size` |
| 持久化缺失时的行为 | 若持久化层未启用，返回空列表与总数 0 |

请求参数解析逻辑会校验 `page` 必须大于 0，`page_size` 必须在 1 到 200 之间。偏移量按 `(page - 1) * pageSize` 计算，再交给持久化层的分页查询。

**章节来源**   
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)
- [README.md:760-776](file://README.md#L760-L776)

### 可信 IP 数据结构

持久化层定义了可信 IP 的记录结构，字段包括 IP 地址、进入途径和信任时间。

| 字段 | JSON 名称 | 类型 | 含义 |
|---|---|---|---|
| IP | `ip` | 字符串 | 客户端 IP 地址 |
| Reason | `reason` | 字符串 | 进入可信状态的途径，例如验证码通过或访问次数晋升 |
| Since | `since` | 时间戳 | 进入可信状态的时间，统一以 UTC RFC3339 存储 |

数据库中对应表名为 `trusted_ip`，主键为 `ip`，另有 `reason` 与 `since` 两个非空字段。索引 `idx_trusted_ip_since` 用于优化按时间排序的分页查询。

**章节来源**   
- [internal/truststore/truststore.go:13-18](file://internal/truststore/truststore.go#L13-L18)
- [internal/truststore/truststore.go:36-48](file://internal/truststore/truststore.go#L36-L48)
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)

### 可信 IP 的批量操作能力

当前对外暴露的可信 IP 接口是只读的。不过，持久化层已经实现了写入、删除与过期清理能力，可用于后续扩展批量操作：

| 操作 | 底层方法 | 行为 |
|---|---|---|
| 新增或覆盖 | `Upsert` | 按 IP 主键写入或更新 reason 与 since |
| 删除单条 | `Delete` | 按 IP 删除记录 |
| 批量清理过期 | `DeleteBefore` | 删除 `since` 早于指定时间的记录，返回删除数量 |
| 启动恢复 | `LoadAll` | 读取全部可信 IP，供进程启动时恢复内存态 |

需要注意：

- `Upsert` 使用主键去重，重复写入同一 IP 会覆盖原有记录。
- `DeleteBefore` 适合定时任务清理过期可信 IP。
- 当前前端管理页面没有提供批量添加、删除、更新的表单或按钮，因此这些写操作需要通过内部调用或后续 API 扩展实现。

**章节来源**   
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)
- [internal/truststore/truststore.go:98-122](file://internal/truststore/truststore.go#L98-L122)
- [web/admin.html:168-196](file://web/admin.html#L168-L196)

### 可信 IP 的状态管理与生效机制

可信 IP 的状态由内存态与持久化层共同维护：

1. **内存态优先**：每次请求先查内存中的可信映射，避免频繁访问数据库。
2. **TTL 控制**：每条可信记录带有进入时间，超过 TTL 即视为过期。
3. **过期清理**：
   - 读取时若发现过期，会从内存删除，并尝试删除持久化记录。
   - 定期扫描可清理大量过期条目。
4. **启动恢复**：服务重启时从数据库加载仍有效的可信 IP，重新填充内存态。
5. **晋升来源**：
   - 验证码通过后晋升，reason 通常为验证码相关标记。
   - 访问次数达到阈值后晋升，reason 为访问次数晋升。

```mermaid
stateDiagram-v2
[*] --> 未可信
未可信 --> 已晋升 : "验证码通过 或 访问次数达到阈值"
已晋升 --> 已过期 : "超过 TTL"
已过期 --> 未可信 : "从内存与持久化层移除"
已晋升 --> 已晋升 : "TTL 内持续有效"
```

**图表来源**   
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)

**章节来源**   
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)

### 可信 IP 的作用机制

可信 IP 的主要作用是让已通过验证或行为稳定的客户端跳过 CC 相关的前置防护链路。根据代码注释，命中白名单或可信通道的请求会跳过 IP 归属检测、CC 防御、限流、防火墙自动拉黑等步骤，但仍会经过 WAF 规则引擎与反向代理。

这意味着：

- 可信 IP 不是“完全绕过所有安全检测”。
- WAF 规则仍然会对请求进行内容级检查。
- 可信 IP 更适合降低真实用户被误判为 CC 攻击的概率，而不是作为绕过 WAF 规则的通道。

**章节来源**   
- [internal/proxy/ip_whitelist.go:22-25](file://internal/proxy/ip_whitelist.go#L22-L25)
- [internal/proxy/cc_defense.go:144-182](file://internal/proxy/cc_defense.go#L144-L182)

### 可信 IP 与灰名单的区别

可信 IP 与灰名单虽然都出现在管理后台的 IP 列表中，但语义相反：

| 维度 | 可信 IP | 灰名单 |
|---|---|---|
| 目的 | 让已通过验证或行为稳定的 IP 进入信任通道 | 对连续挑战失败的 IP 递进限速或强制挑战 |
| 状态含义 | 信任、可跳过部分 CC 判定 | 风险递增，可能升级为更严格处置 |
| 数据来源 | 验证码通过、访问次数晋升 | F8 挑战失败递进 |
| 生命周期 | TTL 内有效，过期后失效 | TTL 到期自动降级或恢复 |
| 管理界面标签 | 可信 IP 列表 | 灰名单列表 |

前端页面分别渲染“可信 IP 列表”和“灰名单列表”，两者都有分页控件，但字段不同：可信 IP 显示进入途径与信任时间，灰名单显示档位、失败次数、到期时间与最近挑战档。

**章节来源**   
- [web/admin.html:168-238](file://web/admin.html#L168-L238)
- [internal/admin/server.go:898-923](file://internal/admin/server.go#L898-L923)

### 前端可信 IP 列表交互

前端可信 IP 页面通过 GET 请求获取分页数据，并将 `page` 与 `page_size` 作为查询参数传递。表格列包括 IP、进入途径与信任时间，分页控件支持切换每页大小与翻页。

| 前端字段 | 后端字段 | 说明 |
|---|---|---|
| `ip` | `ip` | 客户端 IP |
| `reason` | `reason` | 进入途径，前端将特定值翻译为可读文本 |
| `since` | `since` | 信任时间，前端格式化显示 |
| `page` | `page` | 当前页码 |
| `page_size` | `page_size` | 每页条数 |
| `total` | `total` | 总条数 |

**章节来源**   
- [web/admin.html:168-196](file://web/admin.html#L168-L196)
- [web/admin.html:1614-1631](file://web/admin.html#L1614-L1631)

## 依赖关系分析

可信 IP 功能的依赖关系如下：

```mermaid
graph LR
AdminServer["管理后台服务<br/>admin/server.go"]
TrustStore["可信 IP 持久化层<br/>truststore/truststore.go"]
CCTracker["CC 可信追踪器<br/>proxy/cc_defense.go"]
Whitelist["IP 白名单<br/>proxy/ip_whitelist.go"]
DB["数据库 trusted_ip 表"]
AdminServer --> TrustStore
CCTracker --> TrustStore
CCTracker --> Whitelist
TrustStore --> DB
```

**图表来源**   
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/truststore/truststore.go:20-48](file://internal/truststore/truststore.go#L20-L48)
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/proxy/ip_whitelist.go:22-25](file://internal/proxy/ip_whitelist.go#L22-L25)

耦合关系说明：

- 管理后台只依赖持久化层的分页查询，不直接操作数据库。
- CC 可信追踪器同时依赖持久化层与内存态，保证高并发下的快速判定。
- 持久化层独立于业务模块，便于测试与替换。
- 白名单模块与可信 IP 概念相近，但实现方式不同：白名单基于配置中的 CIDR，可信 IP 基于运行时晋升与 TTL。

**章节来源**   
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)
- [internal/proxy/cc_defense.go:120-230](file://internal/proxy/cc_defense.go#L120-L230)
- [internal/proxy/ip_whitelist.go:22-25](file://internal/proxy/ip_whitelist.go#L22-L25)

## 性能与缓存特性

可信 IP 的性能设计重点在于“内存态优先 + 持久化兜底”：

1. **O(1) 快速路径**：内存映射用于高频可信判定，避免每次请求都查库。
2. **分页查询开销**：持久化层先统计总数，再按 `since` 倒序分页，适合管理后台低频查询。
3. **计数器上限保护**：未晋升访问计数器有硬上限，防止海量新 IP 撑爆内存。
4. **过期清理**：TTL 到期后从内存与持久化层同步清理，避免脏数据长期残留。
5. **白名单匹配成本**：CIDR 匹配在未命中路径上开销较低，但在网段数量较多时应评估数据结构选择。

建议：

- 管理后台分页查询不要设置过大的 `page_size`。
- 生产环境应开启持久化，以便重启后恢复可信 IP。
- 关注 TTL 配置，避免可信 IP 长期驻留导致误放行。
- 如果 CIDR 白名单规模较大，应结合基准测试结果评估是否需要更合适的数据结构。

**章节来源**   
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)
- [internal/proxy/cc_defense.go:144-271](file://internal/proxy/cc_defense.go#L144-L271)
- [internal/proxy/ip_whitelist.go:22-52](file://internal/proxy/ip_whitelist.go#L22-L52)

## 故障排查指南

常见问题与排查方向：

| 现象 | 排查方向 |
|---|---|
| 管理后台看不到可信 IP | 确认持久化层是否启用，查看数据库是否存在 `trusted_ip` 表 |
| 可信 IP 立即消失 | 检查 TTL 是否过短，或是否已被过期清理逻辑移除 |
| 可信 IP 不生效 | 确认 IP 是否在内存态且未过期，同时确认请求是否走 CC 判定链路 |
| 分页总数异常 | 检查数据库索引与 `since` 字段格式是否为 UTC RFC3339 |
| 前端分页不刷新 | 检查 `page` 与 `page_size` 参数是否正确传递 |
| 管理后台无法访问 | 确认 Basic Auth 是否配置，密码为空时管理后台拒绝启动 |

**章节来源**   
- [internal/admin/server.go:138-182](file://internal/admin/server.go#L138-L182)
- [internal/admin/server.go:244-279](file://internal/admin/server.go#L244-L279)
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)
- [internal/truststore/truststore.go:124-154](file://internal/truststore/truststore.go#L124-L154)
- [web/admin.html:1614-1631](file://web/admin.html#L1614-L1631)

## 结论

可信 IP 是沃盾 WAF 中用于缓解真实用户被误判为 CC 攻击的重要机制。它通过验证码通过或访问次数晋升进入信任通道，并在 TTL 内跳过部分 CC 相关判定。当前版本对外暴露的是可信 IP 分页查询接口，持久化层已具备写入、删除与过期清理能力，可作为后续批量操作的扩展基础。

使用时应明确：

- 可信 IP 不等于完全绕过 WAF 规则。
- 可信 IP 与灰名单语义相反，不应混用。
- 合理设置 TTL 与晋升阈值，避免过度放行。
- 管理后台必须配置认证，避免未授权访问。

## 附录：接口与数据模型

### 接口定义

| 方法 | 路径 | 参数 | 响应 |
|---|---|---|---|
| GET | `/api/trusted_ips` | `page`、`page_size` | `list`、`total`、`page`、`page_size` |

**章节来源**   
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:872-896](file://internal/admin/server.go#L872-L896)
- [README.md:760-776](file://README.md#L760-L776)

### 数据模型

```mermaid
erDiagram
TRUSTED_IP {
string ip PK
text reason
text since
}
```

**图表来源**   
- [internal/truststore/truststore.go:36-48](file://internal/truststore/truststore.go#L36-L48)

**章节来源**   
- [internal/truststore/truststore.go:13-18](file://internal/truststore/truststore.go#L13-L18)
- [internal/truststore/truststore.go:36-48](file://internal/truststore/truststore.go#L36-L48)