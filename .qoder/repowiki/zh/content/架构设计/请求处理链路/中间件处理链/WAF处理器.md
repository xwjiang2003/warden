# WAF处理器

<cite>
**本文引用的文件**   
- [waf.go](file://internal/waf/waf.go)
- [holder.go](file://internal/waf/holder.go)
- [load.go](file://internal/waf/load.go)
- [config.go](file://internal/config/config.go)
- [main.go](file://cmd/warden/main.go)
- [server.go](file://internal/admin/server.go)
- [rules_test.go](file://internal/admin/rules_test.go)
- [l08_evidence_test.go](file://internal/waf/l08_evidence_test.go)
- [l09_evidence_test.go](file://internal/waf/l09_evidence_test.go)
- [README.md](file://README.md)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能考虑](#性能考虑)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：规则编写与最佳实践](#附录规则编写与最佳实践)

## 简介

WAF 处理器负责把 OWASP Coraza v3 引擎集成到沃盾的请求处理链路中，提供可热更新的规则执行能力。它承担以下职责：

- 从文件或数据库加载 Coraza 规则文本，并合并动态 `waf_rules` 配置。
- 通过原子切换机制实现规则热更新，无需重启服务。
- 在 HTTP 中间件链中包装请求，完成真实客户端地址解析、拦截决策、审计日志和指标统计。
- 为管理后台提供“先编译验证、再落库、最后切换”的安全更新流程。
- 提供初始化入口、资源管理和错误回退路径。

该文档面向运维人员、安全工程师和后端开发者，既给出高层架构说明，也深入到具体代码路径、数据流和调试方法。

## 项目结构

WAF 相关代码集中在 `internal/waf` 包中，并与配置、管理后台、启动流程和测试共同协作：

```mermaid
graph TB
Main["启动入口<br/>cmd/warden/main.go"]
Config["配置模型<br/>internal/config/config.go"]
Load["规则加载器<br/>internal/waf/load.go"]
Engine["引擎构建器<br/>internal/waf/waf.go"]
Holder["热更新容器<br/>internal/waf/holder.go"]
Admin["管理后台接口<br/>internal/admin/server.go"]
TestEvidence["证据测试<br/>internal/waf/*_evidence_test.go"]
Main --> Load
Main --> Holder
Load --> Engine
Load --> Config
Holder --> Engine
Admin --> Engine
Admin --> Holder
TestEvidence --> Engine
TestEvidence --> Holder
```

**图表来源**
- [main.go:119-151](file://cmd/warden/main.go#L119-L151)
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [server.go:784-863](file://internal/admin/server.go#L784-L863)

**章节来源**
- [main.go:119-151](file://cmd/warden/main.go#L119-L151)
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [holder.go:14-99](file://internal/waf/holder.go#L14-L99)

## 核心组件

WAF 处理器由三个核心部分组成：

| 组件 | 职责 | 关键行为 |
|---|---|---|
| 引擎构建器 | 根据规则文本和动态配置创建 Coraza WAF 引擎 | 读取规则文件、生成动态指令、注册错误回调、返回可用引擎 |
| 热更新容器 | 持有当前生效的 WAF 引擎和包装后的 HTTP 处理器 | 原子切换引擎、每次请求读取最新处理器、恢复 RemoteAddr |
| 规则加载器 | 按“数据库优先”策略加载规则文本 | 支持首次迁移、在线编辑覆盖、动态 `waf_rules` 合并 |

这些组件共同保证：

- 规则变更必须经过编译验证。
- 线上引擎不会被坏规则破坏。
- 下一请求即可使用新引擎。
- 审计日志只记录实际阻断事件。
- IPv6 客户端地址能被 Coraza 正确识别。

**章节来源**
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [load.go:15-45](file://internal/waf/load.go#L15-L45)

## 架构总览

WAF 处理器位于沃盾 HTTP 中间件链中，处于频率限制、CC 防护之后，多站点路由之前。请求进入后，Coraza 中间件负责规则检测；命中阻断则直接返回响应，未命中则继续交给上游业务。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Server as "HTTP 服务器"
participant Holder as "WAF 热更新容器"
participant Coraza as "Coraza 中间件"
participant Router as "多站点路由器"
participant Backend as "上游业务"
Client->>Server : "HTTP 请求"
Server->>Holder : "Handler()"
Holder->>Holder : "读取当前引擎"
Holder->>Coraza : "WrapHandler(引擎, 内层处理器)"
Coraza->>Coraza : "执行 SecRule 检测"
alt "命中阻断规则"
Coraza-->>Client : "返回拦截响应"
else "未命中阻断规则"
Coraza->>Router : "转发请求"
Router->>Backend : "反向代理到上游"
Backend-->>Router : "上游响应"
Router-->>Client : "业务响应"
end
```

**图表来源**
- [main.go:181-200](file://cmd/warden/main.go#L181-L200)
- [holder.go:76-89](file://internal/waf/holder.go#L76-L89)
- [waf.go:43-64](file://internal/waf/waf.go#L43-L64)

## 详细组件分析

### 引擎构建器

引擎构建器负责把静态规则和动态配置合并成 Coraza 可执行的 WAF 实例。它对外暴露两个入口：

- 从规则文件路径创建引擎。
- 从规则文本和动态配置创建引擎。

内部逻辑包括：

- 解析绝对路径并读取规则文件。
- 调用动态规则构建函数生成额外指令。
- 使用 `WithDirectives` 同时注入静态规则和动态规则。
- 注册错误回调，仅对产生阻断动作的规则计数和写审计日志。
- 返回可用的 Coraza WAF 对象。

动态规则构建会根据 `waf_rules` 配置生成扫描器 UA 拦截、扫描路径拦截、脚本 UA 拦截、无 Referer 的 CC 热点路径拦截以及自定义路径拦截。所有路径都会进行正则转义，避免用户输入改变匹配语义。

```mermaid
flowchart TD
Start["开始构建引擎"] --> ReadFile["读取规则文件"]
ReadFile --> BuildDynamic["构建动态规则"]
BuildDynamic --> CreateWAF["创建 Coraza WAF"]
CreateWAF --> RegisterCallback["注册错误回调"]
RegisterCallback --> ReturnEngine["返回引擎"]
ReadFile --> Error["读取失败"]
Error --> ReturnError["返回错误"]
```

**图表来源**
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)

**章节来源**
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [waf.go:67-133](file://internal/waf/waf.go#L67-L133)

### 热更新容器

热更新容器是 WAF 处理器的运行时核心。它保存内层处理器和当前生效的 WAF 引擎，并通过原子指针实现无锁切换。

关键设计点：

- `Init` 设置内层处理器，通常是最靠近业务的路由器。
- `SetEngine` 用原子指针替换整个 `entry`，包含 WAF 引擎和已包装好的处理器。
- `Handler` 每次请求读取当前引擎，若未就绪则返回服务不可用。
- 在进入 Coraza 前，会把标准 IPv6 形式 `RemoteAddr` 转换为 Coraza 能正确解析的形式。
- 在调用内层处理器前，恢复原始 `RemoteAddr`，避免下游 ClientIP 解析失败。

这种设计让规则热更新不需要重启进程，也不需要加锁保护请求路径。

```mermaid
classDiagram
class Holder {
-next http.Handler
-engine atomic.Pointer[entry]
+Init(next)
+SetEngine(engine)
+Handler() http.Handler
+Engine() coraza.WAF
}
class Entry {
-waf coraza.WAF
-handler http.Handler
}
Holder --> Entry : "原子持有"
```

**图表来源**
- [holder.go:14-26](file://internal/waf/holder.go#L14-L26)
- [holder.go:57-99](file://internal/waf/holder.go#L57-L99)

**章节来源**
- [holder.go:14-99](file://internal/waf/holder.go#L14-L99)

### 规则加载器

规则加载器负责按“数据库优先”的策略选择规则来源，并在首次启动时自动迁移。

加载顺序如下：

1. 如果数据库中存在 `waf_rules`，则用其覆盖内存中的动态配置。
2. 如果数据库中存在 `coraza.conf`，则直接使用。
3. 否则读取本地规则文件，并尝试写入数据库，使后续启动优先走数据库。
4. 最终统一调用引擎构建器创建 WAF 实例。

该流程保证管理后台在线编辑的内容优先于磁盘文件，同时保留首次部署时的平滑迁移体验。

```mermaid
flowchart TD
Start["开始加载规则"] --> CheckWAFRules["检查 waf_rules"]
CheckWAFRules --> MergeConfig["合并动态配置"]
MergeConfig --> CheckConf["检查 coraza.conf"]
CheckConf --> FromDB{"数据库有规则？"}
FromDB --> |是| UseDB["使用数据库规则"]
FromDB --> |否| ReadFile["读取本地规则文件"]
ReadFile --> Migrate["迁移入库"]
Migrate --> UseFile["使用本地规则"]
UseDB --> Build["构建引擎"]
UseFile --> Build
Build --> End["返回引擎"]
```

**图表来源**
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [load.go:47-60](file://internal/waf/load.go#L47-L60)

**章节来源**
- [load.go:15-60](file://internal/waf/load.go#L15-L60)

### 管理后台热更新流程

管理后台提供保存规则的 API。保存前会先编译验证，只有成功才落库并发布配置，最后原子切换引擎。

流程要点：

- 接收 `coraza_conf` 和 `waf_rules`。
- 合并现有规则与请求内容。
- 调用引擎构建器进行编译验证。
- 验证失败返回 400，不修改数据库，不影响线上引擎。
- 验证成功后保存两条规则记录。
- 发布新的只读配置快照。
- 调用容器的 `SetEngine` 完成原子切换。
- 记录规则变更审计事件。

```mermaid
sequenceDiagram
participant Admin as "管理后台"
participant API as "规则保存接口"
participant Builder as "引擎构建器"
participant Store as "规则存储"
participant Holder as "热更新容器"
Admin->>API : "提交 coraza_conf 和 waf_rules"
API->>Builder : "编译验证"
alt "验证失败"
Builder-->>API : "返回编译错误"
API-->>Admin : "400 拒绝保存"
else "验证成功"
Builder-->>API : "返回可用引擎"
API->>Store : "保存 coraza_conf"
API->>Store : "保存 waf_rules"
API->>Holder : "SetEngine(新引擎)"
API-->>Admin : "200 热加载成功"
end
```

**图表来源**
- [server.go:784-863](file://internal/admin/server.go#L784-L863)
- [rules_test.go:70-116](file://internal/admin/rules_test.go#L70-L116)

**章节来源**
- [server.go:784-863](file://internal/admin/server.go#L784-L863)
- [rules_test.go:70-116](file://internal/admin/rules_test.go#L70-L116)

### 初始化流程与资源管理

启动入口负责完整初始化 WAF 相关资源：

1. 加载配置并确定数据库驱动和数据源。
2. 初始化攻击日志和审计日志。
3. 计算规则文件的绝对路径。
4. 调用规则加载器构建初始 WAF 引擎。
5. 归一化各模块配置。
6. 创建管理后台服务器。
7. 创建 WAF 热更新容器并设置内层路由器。
8. 将容器处理器注入中间件链最外层。
9. 启动 HTTP 服务器并监听端口。
10. 收到终止信号后优雅关闭服务器、攻击日志和审计日志。

资源管理方面，访问日志、攻击日志、审计日志、防火墙持久化、可信 IP 持久化和灰名单持久化都在启动阶段打开，并在退出时关闭或释放。

```mermaid
flowchart TD
Start["进程启动"] --> LoadConfig["加载配置"]
LoadConfig --> InitLogs["初始化日志"]
InitLogs --> ResolveRules["解析规则路径"]
ResolveRules --> BuildEngine["构建初始引擎"]
BuildEngine --> NormalizeCfg["归一化配置"]
NormalizeCfg --> InitAdmin["初始化管理后台"]
InitAdmin --> InitHolder["初始化热更新容器"]
InitHolder --> BuildChain["构建中间件链"]
BuildChain --> Listen["监听端口"]
Listen --> Serve["处理请求"]
Serve --> Signal{"收到终止信号？"}
Signal --> |否| Serve
Signal --> |是| Shutdown["优雅关闭"]
```

**图表来源**
- [main.go:39-151](file://cmd/warden/main.go#L39-L151)
- [main.go:153-270](file://cmd/warden/main.go#L153-L270)

**章节来源**
- [main.go:39-151](file://cmd/warden/main.go#L39-L151)
- [main.go:153-270](file://cmd/warden/main.go#L153-L270)

### 与中间件链的集成和数据传递

WAF 处理器通过 HTTP 处理器接口接入中间件链。启动时，路由器和 WAF 容器被组装成一条从外到内的处理链：

- 最外层是真实客户端 IP 解析中间件。
- 其后是黑名单、URL 白黑名单、IP 白名单、CC 防护、频率限制。
- WAF 容器位于较靠前的位置，确保规则检测发生在业务路由之前。
- 内层是多站点路由器，按 Host 反代到上游。

数据传递方面：

- 真实客户端 IP 在最外层解析后写入请求上下文或 RemoteAddr。
- WAF 容器在进入 Coraza 前修正 IPv6 地址格式。
- Coraza 中间件读取请求头、URI、客户端地址执行规则。
- 阻断时直接返回响应。
- 放行时继续调用内层处理器。
- 内层处理器返回前恢复原始 RemoteAddr，避免下游解析异常。

```mermaid
graph LR
RealIP["真实客户端 IP 解析"] --> Blocklist["IP 黑名单"]
Blocklist --> URLMiddleware["URL 白黑名单"]
URLMiddleware --> Whitelist["IP 白名单"]
Whitelist --> CC["CC 防护"]
CC --> RateLimit["频率限制"]
RateLimit --> WAFHolder["WAF 热更新容器"]
WAFHolder --> Coraza["Coraza 中间件"]
Coraza --> Router["多站点路由器"]
Router --> Backend["上游业务"]
```

**图表来源**
- [main.go:181-200](file://cmd/warden/main.go#L181-L200)
- [holder.go:76-89](file://internal/waf/holder.go#L76-L89)

**章节来源**
- [main.go:181-200](file://cmd/warden/main.go#L181-L200)
- [holder.go:35-89](file://internal/waf/holder.go#L35-L89)

## 依赖关系分析

WAF 处理器依赖配置模型、规则存储、审计日志、指标系统和 Coraza 引擎。

```mermaid
graph TB
WAF["WAF 引擎构建器"]
Holder["WAF 热更新容器"]
Loader["规则加载器"]
Config["配置模型"]
Store["规则存储"]
Audit["审计日志"]
Metrics["指标系统"]
Coraza["Coraza v3 引擎"]
Loader --> Config
Loader --> Store
Loader --> WAF
WAF --> Config
WAF --> Audit
WAF --> Metrics
WAF --> Coraza
Holder --> WAF
Holder --> Coraza
```

**图表来源**
- [waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [load.go:1-13](file://internal/waf/load.go#L1-L13)
- [holder.go:1-12](file://internal/waf/holder.go#L1-L12)

耦合关系特点：

- 引擎构建器依赖配置模型和 Coraza 类型。
- 热更新容器依赖 Coraza HTTP 包装器。
- 规则加载器依赖配置模型和规则存储。
- 审计日志和指标系统在阻断回调中写入。
- 管理后台通过引擎构建器和热更新容器完成安全更新。

潜在风险点：

- 规则编译失败会影响管理后台保存流程。
- 数据库不可用会影响首次迁移和在线编辑。
- IPv6 地址格式不正确会导致远程地址相关规则失效。
- 未初始化引擎的请求会返回服务不可用。

**章节来源**
- [waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [load.go:1-13](file://internal/waf/load.go#L1-L13)
- [holder.go:1-12](file://internal/waf/holder.go#L1-L12)

## 性能考虑

WAF 处理器的性能设计围绕低开销、零锁请求路径和可控的资源消耗展开。

主要优化点：

- 热更新容器使用原子指针，请求路径只需一次无锁读取。
- 规则编译只在保存或启动时执行，不在请求路径上。
- 动态规则构建使用字符串构建器，避免频繁分配。
- 路径正则转义只在构建时执行。
- 错误回调只对阻断类规则计数和写审计日志，避免 log/pass 规则虚高指标。
- 自定义拦截状态码返回 HTTP 响应，而不是直接断连，便于负载均衡和监控。
- 审计日志和访问日志支持轮转，避免单文件无限增长。
- 启动时一次性构建引擎，运行期不再重复解析规则。

建议的性能调优方向：

- 控制动态规则数量，避免过长的正则分支。
- 合理设置扫描器 UA 和扫描路径，减少误匹配范围。
- 谨慎启用宽泛的自定义拦截路径。
- 观察审计日志大小，按需调整轮转策略。
- 在高并发场景下关注 Coraza 规则数量和正则复杂度。
- 使用 `DetectionOnly` 模式先观察误报，再切换到阻断模式。

[本节为通用性能指导，不直接分析具体代码文件]

## 故障排查指南

常见 WAF 问题及排查方向如下：

| 现象 | 可能原因 | 排查方法 |
|---|---|---|
| 规则修改后不生效 | 未通过管理后台保存，或仍在使用旧引擎 | 检查 `/api/rules` 返回的规则来源，确认是否调用过保存接口 |
| 保存规则返回 400 | 规则语法错误或截断 | 查看错误信息中的编译失败原因 |
| 线上引擎被坏规则影响 | 保存流程未先编译验证 | 确认保存接口先调用引擎构建器，失败时不落库 |
| IPv6 客户端地址规则不命中 | RemoteAddr 格式不符合 Coraza 预期 | 检查容器是否在进入 Coraza 前转换地址格式 |
| 拦截率指标偏高 | log/pass 规则也被计入阻断 | 确认错误回调只统计阻断类规则 |
| 自定义路径拦截返回异常状态码 | 自定义状态码配置不当 | 检查 `CustomBlockStatus` 默认值和实际值 |
| 扫描路径漏过双斜杠地址 | 路径模板拼接导致正则锚点异常 | 检查路径前导斜杠处理和正则转义 |
| 服务启动失败 | 规则文件缺失或数据库连接失败 | 查看启动日志和 `logs/startup-error.log` |

调试技巧：

- 使用管理后台保存规则前先做编译验证。
- 通过标准输出中的 `[coraza][...]` 日志定位命中的规则 ID 和严重度。
- 开启审计日志，记录 IP、URI、规则 ID、严重度和消息。
- 使用最小规则集复现问题，逐步扩大范围。
- 先用 `DetectionOnly` 观察误报，再切换到阻断。
- 检查 `waf_rules` 是否被数据库覆盖。
- 对比热更新前后的处理器行为，确认原子切换是否生效。

**章节来源**
- [waf.go:43-64](file://internal/waf/waf.go#L43-L64)
- [holder.go:76-89](file://internal/waf/holder.go#L76-L89)
- [server.go:784-863](file://internal/admin/server.go#L784-L863)
- [README.md:800-886](file://README.md#L800-L886)

## 结论

WAF 处理器以 Coraza v3 为核心，提供了可热更新、可审计、可观测的安全规则执行能力。它通过引擎构建器、热更新容器和规则加载器三者协作，实现了以下目标：

- 规则变更先编译验证，保障线上稳定性。
- 原子切换引擎，实现无重启热更新。
- 精确记录阻断事件，避免指标失真。
- 正确处理 IPv6 地址，保证远程地址相关规则可用。
- 与中间件链无缝集成，保持清晰的请求处理顺序。
- 提供完整的初始化流程和资源管理。

在实际使用中，应遵循“先检测、后阻断”的原则，结合审计日志和指标系统持续优化规则，避免过度宽松或过度严格。

[本节为总结性内容，不直接分析具体代码文件]

## 附录：规则编写与最佳实践

### 规则来源优先级

- 管理后台在线编辑的 `coraza.conf` 优先于磁盘文件。
- `waf_rules` 动态配置可覆盖默认扫描器和脚本 UA 行为。
- 首次启动会自动把磁盘规则迁移到数据库。

### 推荐编写步骤

1. 先在 `SecRuleEngine DetectionOnly` 模式下观察误报。
2. 确认审计日志中的命中符合预期。
3. 逐步收紧正则范围，避免宽泛匹配。
4. 使用明确的状态码返回拦截响应。
5. 为重要规则添加可读消息和唯一 ID。
6. 通过管理后台保存并验证热更新效果。
7. 确认阻断率、误报率和审计日志一致后再切换到阻断模式。

### 动态规则注意事项

- 扫描器 UA 列表会被拼接成正则分支，空项会被丢弃。
- 扫描路径会去除前导斜杠，避免双斜杠匹配异常。
- 自定义拦截路径会进行正则转义，防止元字符改变语义。
- 自定义拦截默认返回 403，可通过配置修改。
- 脚本 UA 拦截可叠加自定义 UA 列表。

### 性能与安全平衡

- 规则越多、正则越复杂，CPU 占用越高。
- 宽泛规则容易误伤正常用户。
- 审计日志会增加 I/O 压力。
- 建议在高频路径上使用更精确的匹配条件。
- 对敏感接口单独制定规则，避免全局放宽。

### 常见问题修复参考

- 扫描路径漏过双斜杠地址已在路径处理中修复。
- 误报过高可通过收窄正则和移除宽泛分支解决。
- 自定义拦截状态码异常可通过配置字段修正。
- 规则编译失败会阻止落库和切换，不会污染线上引擎。

**章节来源**
- [waf.go:67-133](file://internal/waf/waf.go#L67-L133)
- [load.go:15-60](file://internal/waf/load.go#L15-L60)
- [l09_evidence_test.go:287-316](file://internal/waf/l09_evidence_test.go#L287-L316)
- [README.md:689-876](file://README.md#L689-L876)