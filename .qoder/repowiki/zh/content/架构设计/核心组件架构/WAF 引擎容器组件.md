# WAF 引擎容器组件

<cite>
**本文引用的文件**
- [internal/waf/holder.go](file://internal/waf/holder.go)
- [internal/waf/waf.go](file://internal/waf/waf.go)
- [internal/waf/load.go](file://internal/waf/load.go)
- [rules/coraza.conf](file://rules/coraza.conf)
- [internal/config/config.go](file://internal/config/config.go)
- [internal/config/holder.go](file://internal/config/holder.go)
- [internal/store/store.go](file://internal/store/store.go)
- [internal/admin/server.go](file://internal/admin/server.go)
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
10. [附录](#附录)

## 简介
本组件负责在 Warden 中封装 Coraza WAF 引擎，提供线程安全、可热更新的规则加载与请求拦截能力。其设计目标包括：
- 以 Holder 模式封装 Coraza 引擎实例，实现无锁、原子切换的热更新。
- 将 coraza.conf 静态规则与 waf_rules 动态配置统一编译为可执行引擎。
- 支持从数据库优先加载规则，并自动迁移文件规则到数据库。
- 保证多 goroutine 并发访问下的安全性与一致性。
- 提供完整的生命周期管理、错误处理与扩展点说明。

## 项目结构
WAF 引擎容器位于 internal/waf 包，围绕三个关键文件组织：
- holder.go：Holder 容器，持有当前生效的 WAF 引擎与 HTTP 处理器包装链，提供原子切换与请求路由。
- waf.go：引擎构建与动态规则生成，负责把配置文件与结构化配置转换为 Coraza 指令。
- load.go：规则来源解析与“数据库优先”策略，负责读取 coraza.conf 与 waf_rules，并触发迁移。

```mermaid
graph TB
A["应用入口"] --> B["Holder.Handler()"]
B --> C["Holder.SetEngine(engine)"]
C --> D["Coraza WAF 引擎"]
D --> E["HTTP 处理器包装链"]
E --> F["上游业务处理器"]
G["LoadOrBuildEngine()"] --> H["loadRulesText()"]
H --> I["store.LoadRule / SaveRule"]
I --> J["rules 表coraza.conf"]
G --> K["NewFromText()"]
K --> L["BuildRules()"]
L --> M["waf_rules 动态规则"]
```

**图表来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [internal/waf/waf.go:19-134](file://internal/waf/waf.go#L19-L134)
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)
- [internal/store/store.go:93-147](file://internal/store/store.go#L93-L147)

**章节来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [internal/waf/waf.go:19-134](file://internal/waf/waf.go#L19-L134)
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)

## 核心组件
- Holder：线程安全的 WAF 引擎容器，使用 atomic.Pointer 保存 entry（包含 coraza.WAF 与 http.Handler），通过 SetEngine 原子替换，Handler 每次读取最新引擎。
- New/NewFromText：根据规则文本与结构化配置创建 Coraza 引擎；NewFromText 是热更新与启动加载的统一入口。
- BuildRules：把 WAFRulesConfig 转换为 SecRule 指令，生成扫描器 UA/路径、脚本 UA、CC 无 Referer 阻断、自定义阻断等动态规则。
- LoadOrBuildEngine：按“数据库优先”策略加载 coraza.conf 与 waf_rules，必要时从文件迁移入库。

**章节来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [internal/waf/waf.go:19-134](file://internal/waf/waf.go#L19-L134)
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)

## 架构总览
WAF 引擎容器的整体交互如下：
- 启动阶段：LoadOrBuildEngine 读取规则（DB 优先或文件迁移），调用 NewFromText 编译验证，得到 coraza.WAF。
- 运行阶段：Holder.Handler 返回请求处理器，内部通过 txhttp.WrapHandler 包装 Coraza，并在进入内层前恢复 RemoteAddr 标准形式。
- 热更新阶段：管理后台先编译验证新规则，成功后保存到 rules 表，再原子切换 Holder.engine，下一请求立即生效。

```mermaid
sequenceDiagram
participant Admin as "管理后台"
participant Store as "规则存储(store)"
participant WAF as "WAF.NewFromText"
participant Holder as "Holder"
participant Coraza as "Coraza WAF"
participant Upstream as "上游处理器"
Admin->>Store : "保存 coraza.conf / waf_rules"
Admin->>WAF : "NewFromText(规则文本, 动态配置)"
WAF-->>Admin : "返回 coraza.WAF 或错误"
Admin->>Store : "SaveRule(成功则持久化)"
Admin->>Holder : "SetEngine(newEngine)"
Note over Holder : "原子切换，无锁"
Client->>Holder : "HTTP 请求"
Holder->>Coraza : "txhttp.WrapHandler 处理"
Coraza-->>Upstream : "放行或阻断"
```

**图表来源**
- [internal/admin/server.go:827-863](file://internal/admin/server.go#L827-L863)
- [internal/waf/waf.go:32-65](file://internal/waf/waf.go#L32-L65)
- [internal/waf/holder.go:57-90](file://internal/waf/holder.go#L57-L90)
- [internal/store/store.go:134-147](file://internal/store/store.go#L134-L147)

## 详细组件分析

### Holder 设计与热更新机制
Holder 采用“复制-修改-替换”的原子指针模式：
- 字段 engine 使用 atomic.Pointer[entry]，entry 同时持有 coraza.WAF 与已包装的 http.Handler。
- SetEngine 构造新的 entry 并原子写入，不修改既有对象；Handler 每次读取最新 entry，无需加锁。
- IPv6 RemoteAddr 特殊处理：在进入 Coraza 前将 "[ip]:port" 转为 "ip:port"，并在进入内层前恢复标准形式，避免下游 ClientIP 解析失败。
- 未初始化时 Handler 返回 503，SetEngine 未设置 next 时退化为直通错误处理器。

```mermaid
classDiagram
class Holder {
-next : http.Handler
-engine : atomic.Pointer[entry]
+Init(next)
+SetEngine(engine)
+Handler() http.Handler
+Engine() coraza.WAF
}
class entry {
+waf : coraza.WAF
+handler : http.Handler
}
Holder --> entry : "持有"
```

**图表来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)

**章节来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)

### 引擎初始化流程
- New(rulesFile, wr)：读取规则文件内容后委托给 NewFromText。
- NewFromText(rulesText, wr)：
  - 若 wr 为空则使用默认 WAFRulesConfig。
  - 调用 BuildRules(wr) 生成动态 SecRule 指令。
  - 使用 coraza.NewWAF 组合 WithDirectives(rulesText)、WithDirectives(dynamic) 与错误回调。
  - 错误回调仅对 disruptive 命中计数与写审计日志，避免 log/pass 规则导致指标虚高。

```mermaid
flowchart TD
Start(["NewFromText 入口"]) --> CheckWR["wr 是否为 nil"]
CheckWR --> |是| UseDefault["使用默认 WAFRulesConfig"]
CheckWR --> |否| KeepWR["保留传入配置"]
UseDefault --> Build["BuildRules(wr)"]
KeepWR --> Build
Build --> Compose["coraza.NewWAF<br/>WithDirectives(rulesText)<br/>WithDirectives(dynamic)"]
Compose --> ErrorCallback["WithErrorCallback(disruptive 才计数/审计)"]
ErrorCallback --> Return(["返回 coraza.WAF"])
```

**图表来源**
- [internal/waf/waf.go:19-65](file://internal/waf/waf.go#L19-L65)

**章节来源**
- [internal/waf/waf.go:19-65](file://internal/waf/waf.go#L19-L65)

### 规则管理与 coraza.conf 处理
- coraza.conf 提供基础规则与安全开关（如 SecRuleEngine、SecRequestBodyAccess、内置 SQLi/XSS/RCE/Path Traversal 检测）。
- 动态规则由 waf_rules 生成，包括：
  - Scanner UA 匹配（id:910001）
  - Scanner Path 匹配（id:910002）
  - CC 热点路径无 Referer 阻断（id:910003）
  - 脚本 UA 阻断（id:910004）
  - 自定义阻断路径（id:910100+）
- BuildRules 会进行正则转义与归一化处理，避免空分支与元字符导致的语义错误或编译失败。

```mermaid
flowchart TD
Conf["coraza.conf 基础规则"] --> Merge["合并动态规则"]
Dynamic["waf_rules 配置"] --> Gen["BuildRules 生成 SecRule"]
Gen --> Escape["escapeRx 正则转义"]
Escape --> Normalize["nonBlank 过滤空白项"]
Normalize --> Append["追加到 directives"]
Append --> Engine["coraza.NewWAF 编译"]
```

**图表来源**
- [rules/coraza.conf:1-44](file://rules/coraza.conf#L1-L44)
- [internal/waf/waf.go:67-134](file://internal/waf/waf.go#L67-L134)

**章节来源**
- [rules/coraza.conf:1-44](file://rules/coraza.conf#L1-L44)
- [internal/waf/waf.go:67-134](file://internal/waf/waf.go#L67-L134)

### 动态规则切换与“数据库优先”
- LoadOrBuildEngine 优先从 rules 表读取 coraza.conf 与 waf_rules；若无记录则从文件读取并自动迁移入库。
- 管理后台在线编辑规则时，必须先经 NewFromText 编译验证，成功后再 SaveRule 持久化，最后调用 SetEngine 原子切换。
- 该流程确保任何变更都经过编译校验，避免非法规则影响生产流量。

```mermaid
sequenceDiagram
participant Loader as "LoadOrBuildEngine"
participant Store as "store.LoadRule/SaveRule"
participant File as "文件系统"
participant Builder as "NewFromText"
Loader->>Store : "读取 waf_rules (key=WAFRules)"
alt 存在
Store-->>Loader : "返回 JSON 配置"
else 不存在
Store-->>Loader : "ok=false"
end
Loader->>Store : "读取 coraza.conf (key=CorazaConf)"
alt 存在
Store-->>Loader : "返回规则文本"
else 不存在
Loader->>File : "读取 rules_file"
File-->>Loader : "返回规则文本"
Loader->>Store : "SaveRule(迁移入库)"
end
Loader->>Builder : "NewFromText(规则文本, waf_rules)"
Builder-->>Loader : "返回 coraza.WAF"
```

**图表来源**
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)
- [internal/store/store.go:114-147](file://internal/store/store.go#L114-L147)

**章节来源**
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)
- [internal/store/store.go:114-147](file://internal/store/store.go#L114-L147)

### 线程安全与并发访问控制
- Holder.engine 使用 atomic.Pointer，SetEngine 与 Handler().Load 均为原子操作，无共享锁竞争。
- 配置 Holder（config.Holder）同样使用 atomic.Pointer[Config]，遵循“发布即只读”约定，读取方只需 Load 取快照。
- 管理后台更新配置时使用 config.Clone 深拷贝，避免切片/映射共享导致的数据竞争。

**章节来源**
- [internal/waf/holder.go:14-99](file://internal/waf/holder.go#L14-L99)
- [internal/config/holder.go:8-43](file://internal/config/holder.go#L8-L43)

### 生命周期管理
- 启动：LoadOrBuildEngine 完成规则加载与引擎构建。
- 运行：Holder.Handler 作为请求入口，内部通过 txhttp.WrapHandler 接入 Coraza。
- 停止：组件本身不主动关闭资源；Coraza 引擎随进程退出回收，HTTP 处理器链由上层服务管理。
- 清理：规则迁移与持久化由 store 层负责，JSON 兜底写入用于降级场景。

**章节来源**
- [internal/waf/load.go:15-60](file://internal/waf/load.go#L15-L60)
- [internal/waf/holder.go:57-90](file://internal/waf/holder.go#L57-L90)
- [internal/store/store.go:210-236](file://internal/store/store.go#L210-L236)

### 错误处理与故障恢复
- 规则编译失败：NewFromText 返回错误，管理后台据此拒绝保存并提示用户修正。
- 规则文件缺失：loadRulesText 返回明确错误，阻止启动。
- 数据库不可用：store.Load 回退到 JSON 文件，保证启动不中断；Save 同时尝试 DB 与 JSON，失败时返回复合错误以便诊断。
- 审计与指标：仅对 disruptive 命中计数与审计，避免误报。

**章节来源**
- [internal/waf/waf.go:32-65](file://internal/waf/waf.go#L32-L65)
- [internal/waf/load.go:47-60](file://internal/waf/load.go#L47-L60)
- [internal/store/store.go:161-236](file://internal/store/store.go#L161-L236)

### 扩展点说明
- 自定义检测规则：在 coraza.conf 中添加 SecRule，或通过管理后台在线编辑后热加载。
- 动作处理器：通过 coraza.WithErrorCallback 注入审计与指标逻辑，可扩展告警、上报等副作用。
- 动态规则扩展：在 BuildRules 中新增基于 WAFRulesConfig 的 SecRule 生成逻辑，保持 escapeRx 与 nonBlank 防护。

**章节来源**
- [internal/waf/waf.go:32-65](file://internal/waf/waf.go#L32-L65)
- [internal/waf/waf.go:67-134](file://internal/waf/waf.go#L67-L134)

## 依赖关系分析
- internal/waf 依赖 internal/config（WAFRulesConfig）、internal/auditlog（审计）、internal/metrics（指标）。
- internal/waf 依赖 github.com/corazawaf/coraza/v3（WAF 引擎与 HTTP 连接器）。
- internal/store 提供规则持久化，支持 sqlite/mysql/postgres，并通过 sqlutil.Dialect 适配方言。

```mermaid
graph TB
WAF["internal/waf"] --> CFG["internal/config"]
WAF --> AUD["internal/auditlog"]
WAF --> MET["internal/metrics"]
WAF --> CORAZA["github.com/corazawaf/coraza/v3"]
STORE["internal/store"] --> SQL["sqlutil"]
WAF --> STORE
```

**图表来源**
- [internal/waf/waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [internal/store/store.go:40-91](file://internal/store/store.go#L40-L91)

**章节来源**
- [internal/waf/waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [internal/store/store.go:40-91](file://internal/store/store.go#L40-L91)

## 性能考虑
- 原子切换：Holder.engine 使用 atomic.Pointer，SetEngine 与 Handler 读取均为 O(1)，无锁开销。
- 规则编译：NewFromText 仅在规则变更时执行，热更新不影响在途请求。
- 正则优化：BuildRules 使用 escapeRx 与 nonBlank，避免空分支与无效分支带来的匹配成本。
- 审计节流：仅对 disruptive 命中计数与审计，降低高频 log/pass 规则的开销。
- 数据库连接：store.openDB 对远程驱动使用共享池，减少重复建表与连接开销。

[本节为通用指导，不直接分析具体文件]

## 故障排查指南
- 规则编译失败：检查管理后台保存时的错误信息，确认 SecRule 语法完整；参考测试用例中的合法/非法示例。
- 规则未生效：确认 LoadOrBuildEngine 是否从数据库读取；检查 rules 表是否存在对应 key；查看日志中“规则来自数据库”提示。
- IPv6 地址匹配异常：确认 corazaRemoteAddr 转换逻辑是否被正确调用；检查 REMOTE_ADDR 是否在 Coraza 中解析正确。
- 数据库不可用：观察 store.Load 的回退日志；确认 JSON 兜底文件是否可用；检查 Save 的复合错误信息。

**章节来源**
- [internal/waf/waf_test.go:20-49](file://internal/waf/waf_test.go#L20-L49)
- [internal/waf/load.go:47-60](file://internal/waf/load.go#L47-L60)
- [internal/store/store.go:161-236](file://internal/store/store.go#L161-L236)

## 结论
WAF 引擎容器通过 Holder 的原子指针模式实现了无锁热更新，结合 coraza.conf 与 waf_rules 的动态生成机制，提供了灵活且高性能的规则管理能力。其“数据库优先”的策略与完善的错误处理确保了在生产环境中的稳定性与可运维性。扩展点清晰，便于按需添加自定义检测规则与动作处理器。

[本节为总结，不直接分析具体文件]

## 附录
- 配置项参考：WAFRulesConfig 字段定义与默认值见 internal/config/config.go。
- 规则模板：rules/coraza.conf 提供基础安全规则与注释说明。
- 管理后台集成：internal/admin/server.go 展示了“先编译、后保存、再切换”的标准流程。

**章节来源**
- [internal/config/config.go:497-523](file://internal/config/config.go#L497-L523)
- [rules/coraza.conf:1-44](file://rules/coraza.conf#L1-L44)
- [internal/admin/server.go:827-863](file://internal/admin/server.go#L827-L863)