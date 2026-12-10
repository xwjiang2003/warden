# IP可信晋升机制

<cite>
**本文引用的文件**   
- [internal/proxy/cc_defense.go](file://internal/proxy/cc_defense.go)
- [internal/truststore/truststore.go](file://internal/truststore/truststore.go)
- [internal/config/config.go](file://internal/config/config.go)
- [internal/admin/server.go](file://internal/admin/server.go)
- [internal/proxy/cc_defense_test.go](file://internal/proxy/cc_defense_test.go)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能与容量特性](#性能与容量特性)
8. [配置调优参数](#配置调优参数)
9. [监控指标与可观测性](#监控指标与可观测性)
10. [故障处理与恢复策略](#故障处理与恢复策略)
11. [常见问题排查](#常见问题排查)
12. [结论](#结论)

## 简介
本文件系统性说明 WAF 中“IP 可信晋升”机制的设计与实现，包括：
- 可信 IP 的判定标准与晋升条件
- 访问次数统计与时间窗口控制
- 信任存储器（内存缓存 + 持久化）的实现原理
- 可信 IP 生命周期管理（TTL 过期、后台清理、启动恢复）
- 可调优参数与监控建议
- 故障处理与恢复策略

该机制的目标是在保障安全的前提下，让真实用户通过一定行为特征后获得短期“可信身份”，从而减少重复挑战、提升体验。

## 项目结构
与可信晋升直接相关的代码分布在以下模块：
- 代理与 CC 防御层：负责 IP 访问计数、晋升判定、TTL 检查、后台清理
- 信任存储层：提供可信 IP 的持久化、分页查询与过期清理
- 配置层：定义可信晋升相关参数及默认值
- 管理后台：暴露可信 IP 列表查询接口

```mermaid
graph TB
A["请求进入<br/>代理/CC 防御"] --> B["IP 信任追踪器<br/>访问计数 + TTL 判定"]
B --> C{"是否达到晋升阈值?"}
C --> |是| D["写入内存可信映射"]
D --> E["持久化到数据库"]
C --> |否| F["继续限速/挑战流程"]
G["后台清理任务"] --> H["扫描并删除过期可信 IP"]
H --> I["同步删除持久化记录"]
J["启动恢复"] --> K["从数据库加载有效可信 IP"]
K --> L["回填内存可信映射"]
M["管理后台 API"] --> N["分页查询可信 IP"]
N --> O["信任存储层"]
```

**图表来源** 
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/truststore/truststore.go:20-162](file://internal/truststore/truststore.go#L20-L162)
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

**章节来源**
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/truststore/truststore.go:20-162](file://internal/truststore/truststore.go#L20-L162)
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

## 核心组件
- IP 信任追踪器：维护未晋升 IP 的访问计数、已晋升 IP 的可信状态、TTL 检查与清理
- 信任存储：提供可信 IP 的持久化、分页查询、过期清理
- 配置项：控制最小访问次数、统计窗口、TTL 等关键参数
- 管理后台：提供可信 IP 列表的分页查询能力

**章节来源**
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/truststore/truststore.go:13-162](file://internal/truststore/truststore.go#L13-L162)
- [internal/config/config.go:267-309](file://internal/config/config.go#L267-L309)
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

## 架构总览
可信晋升的整体流程如下：
- 新 IP 首次访问时不立即晋升，而是累计访问次数
- 在统计窗口内达到最小访问次数阈值后，晋升为可信 IP
- 可信 IP 具有 TTL；过期后自动失效并从内存和持久化层移除
- 启动时从持久化层恢复仍有效的可信 IP
- 后台定期清理过期条目，防止内存膨胀

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Proxy as "代理/CC 防御"
participant Tracker as "IP 信任追踪器"
participant Store as "信任存储"
participant DB as "数据库"
Client->>Proxy : "HTTP 请求"
Proxy->>Tracker : "recordVisit(ip)"
alt "未达到阈值"
Tracker-->>Proxy : "false继续挑战/限速"
else "达到阈值"
Tracker->>Store : "Upsert(ip, reason, now)"
Store->>DB : "写入 trusted_ip 表"
Tracker-->>Proxy : "true晋升为可信"
end
Note over Tracker,DB : "TTL 到期后由后台清理或读取时惰性删除"
```

**图表来源** 
- [internal/proxy/cc_defense.go:144-193](file://internal/proxy/cc_defense.go#L144-L193)
- [internal/truststore/truststore.go:50-81](file://internal/truststore/truststore.go#L50-L81)

## 详细组件分析

### IP 信任追踪器
IP 信任追踪器负责：
- 维护未晋升 IP 的访问计数器
- 判断是否达到晋升阈值
- 维护已晋升 IP 的可信状态与可信时间
- 执行 TTL 检查与过期清理
- 启动时从持久化层恢复可信 IP

```mermaid
classDiagram
class ipTrustTracker {
-trustedMap sync.Map
-counters map[string]*ipTrack
-windowSec int
-minVisits int
-ttl time.Duration
-store *truststore.Store
+isTrusted(ip string) bool
+recordVisit(ip string) bool
+setTrusted(ip string) void
+sweepExpired() int
+restore() void
+listTrusted() []Entry
}
class trustEntry {
-since time.Time
-reason string
}
class ipTrack {
-count int
-first time.Time
}
ipTrustTracker --> trustEntry : "持有"
ipTrustTracker --> ipTrack : "持有"
```

**图表来源** 
- [internal/proxy/cc_defense.go:90-119](file://internal/proxy/cc_defense.go#L90-L119)
- [internal/proxy/cc_defense.go:100-109](file://internal/proxy/cc_defense.go#L100-L109)

#### 晋升判定逻辑
- 若 IP 已是可信且未过期，直接返回可信
- 否则累计访问次数；达到最小访问次数阈值后晋升
- 晋升后写入内存可信映射与持久化存储
- 统计窗口过期后重置计数

```mermaid
flowchart TD
Start(["开始"]) --> CheckTrusted["检查是否已可信且未过期"]
CheckTrusted --> |是| ReturnTrue["返回可信"]
CheckTrusted --> |否| CountVisit["累计访问次数"]
CountVisit --> Threshold{"达到最小访问次数?"}
Threshold --> |否| WindowCheck["检查统计窗口是否过期"]
WindowCheck --> ResetCount["重置计数"]
ResetCount --> ReturnFalse["返回 false"]
Threshold --> |是| Promote["晋升为可信 IP"]
Promote --> Persist["写入持久化存储"]
Persist --> ReturnTrue
```

**图表来源** 
- [internal/proxy/cc_defense.go:144-182](file://internal/proxy/cc_defense.go#L144-L182)

**章节来源**
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)

### 信任存储
信任存储提供可信 IP 的持久化能力：
- 支持 SQLite、MySQL、PostgreSQL
- 提供 Upsert、Delete、DeleteBefore、LoadAll、List 等方法
- 时间统一使用 UTC RFC3339 格式，避免时区问题
- 对 since 字段建立索引以优化分页与过期清理

```mermaid
erDiagram
TRUSTED_IP {
varchar ip PK
text reason
text since
}
```

**图表来源** 
- [internal/truststore/truststore.go:36-40](file://internal/truststore/truststore.go#L36-L40)

**章节来源**
- [internal/truststore/truststore.go:20-162](file://internal/truststore/truststore.go#L20-L162)

### 配置项
可信晋升相关配置位于 CCDefenseConfig：
- trust_ip_min_visits：晋升所需的最小访问次数
- trust_ip_window_sec：访问计数统计窗口（秒）
- trust_ip_ttl_sec：可信 IP 的存活时间（秒）

这些参数在配置加载时应用默认值，确保在未显式配置时仍能正常工作。

**章节来源**
- [internal/config/config.go:267-309](file://internal/config/config.go#L267-L309)
- [internal/config/config.go:347-362](file://internal/config/config.go#L347-L362)

### 管理后台接口
管理后台提供 `/api/trusted_ips` 接口用于分页查询可信 IP 列表，便于运维人员查看当前可信 IP 及其进入途径与可信时间。

**章节来源**
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

## 依赖关系分析
- IP 信任追踪器依赖信任存储进行持久化
- 配置项驱动追踪器的行为参数
- 管理后台依赖信任存储进行数据展示
- 测试用例验证 TTL 过期、晋升逻辑与清理行为

```mermaid
graph LR
Config["配置层"] --> Tracker["IP 信任追踪器"]
Tracker --> Store["信任存储"]
Store --> DB["数据库"]
Admin["管理后台"] --> Store
Test["测试用例"] --> Tracker
```

**图表来源** 
- [internal/config/config.go:267-309](file://internal/config/config.go#L267-L309)
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/truststore/truststore.go:20-162](file://internal/truststore/truststore.go#L20-L162)
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

**章节来源**
- [internal/config/config.go:267-309](file://internal/config/config.go#L267-L309)
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/truststore/truststore.go:20-162](file://internal/truststore/truststore.go#L20-L162)
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)

## 性能与容量特性
- 未晋升 IP 的访问计数器有硬上限，防止海量新 IP 撑爆内存
- 超过上限时先清理过期条目，仍满则不再计数（仅影响晋升路径）
- 统计窗口外的计数条目会被回收
- 可信 IP 的 TTL 检查在读取时惰性执行，同时后台定期批量清理

**章节来源**
- [internal/proxy/cc_defense.go:153-161](file://internal/proxy/cc_defense.go#L153-L161)
- [internal/proxy/cc_defense.go:255-271](file://internal/proxy/cc_defense.go#L255-L271)

## 配置调优参数
| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.trust_ip_min_visits` | 5 | 晋升所需的最小访问次数 |
| `cc_defense.trust_ip_window_sec` | 600 | 访问计数统计窗口（秒） |
| `cc_defense.trust_ip_ttl_sec` | 86400 | 可信 IP 的存活时间（秒） |

调优建议：
- 提高 `trust_ip_min_visits` 可降低误晋升风险，但会延长用户获得可信身份的时间
- 缩短 `trust_ip_window_sec` 会使计数更快重置，需配合调整最小访问次数
- 调整 `trust_ip_ttl_sec` 影响可信身份的有效期，过短会导致频繁重新挑战，过长可能增加安全风险

**章节来源**
- [internal/config/config.go:267-309](file://internal/config/config.go#L267-L309)
- [internal/config/config.go:347-362](file://internal/config/config.go#L347-L362)

## 监控指标与可观测性
- 可通过管理后台的 `/api/trusted_ips` 接口查看当前可信 IP 列表
- 日志中会输出启动恢复可信 IP 的数量以及清理情况
- 建议在部署环境中结合系统监控关注内存使用与数据库 IO

**章节来源**
- [internal/admin/server.go:121-122](file://internal/admin/server.go#L121-L122)
- [internal/proxy/cc_defense.go:227-229](file://internal/proxy/cc_defense.go#L227-L229)

## 故障处理与恢复策略
- 持久化失败：记录日志但不阻塞主流程，可信 IP 仍可存在于内存中
- 启动恢复：从数据库加载仍有效的可信 IP，过期记录被清理
- 后台清理：定期扫描并删除过期可信 IP，同步清理持久化记录
- 计数器保护：当未晋升 IP 计数过多时，优先清理过期条目，防止内存膨胀

**章节来源**
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)
- [internal/proxy/cc_defense.go:195-230](file://internal/proxy/cc_defense.go#L195-L230)
- [internal/proxy/cc_defense.go:255-271](file://internal/proxy/cc_defense.go#L255-L271)

## 常见问题排查
- 可信 IP 未晋升：检查是否达到最小访问次数阈值，确认统计窗口未过期
- 可信 IP 过早失效：检查 TTL 配置是否过短
- 内存增长：确认未晋升 IP 计数是否超过上限，观察后台清理是否生效
- 持久化异常：查看日志中的持久化错误信息，确认数据库连接与权限

**章节来源**
- [internal/proxy/cc_defense_test.go:359-401](file://internal/proxy/cc_defense_test.go#L359-L401)
- [internal/truststore/truststore.go:50-96](file://internal/truststore/truststore.go#L50-L96)

## 结论
IP 可信晋升机制通过访问次数统计、时间窗口控制与 TTL 管理，在保障安全的同时提升了用户体验。其设计兼顾了性能、可扩展性与可观测性，提供了灵活的配置选项与完善的故障恢复策略。在实际部署中，建议根据业务特点合理调参，并结合监控与日志进行持续优化。