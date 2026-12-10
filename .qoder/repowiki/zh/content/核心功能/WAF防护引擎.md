# WAF防护引擎

<cite>
**本文引用的文件**
- [waf.go](file://internal/waf/waf.go)
- [load.go](file://internal/waf/load.go)
- [holder.go](file://internal/waf/holder.go)
- [coraza.conf](file://rules/coraza.conf)
- [config.go](file://internal/config/config.go)
- [cc_defense.go](file://internal/proxy/cc_defense.go)
- [auditlog.go](file://internal/auditlog/auditlog.go)
- [metrics.go](file://internal/metrics/metrics.go)
- [config.json](file://config.json)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能考量](#性能考量)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：规则配置示例](#附录：规则配置示例)

## 简介
本仓库实现了一个基于 OWASP Coraza v3 的 Web 应用防火墙（WAF）防护引擎，提供静态规则加载、动态规则构建与热更新能力。系统通过配置文件中的 waf_rules 字段实时生成拦截规则，覆盖扫描器 UA、敏感路径、脚本 UA、CC 热点路径无 Referer 拦截以及自定义阻断路径等场景；同时内置 SQL 注入、XSS、RCE、路径穿越等常见攻击检测。错误回调机制将阻断事件写入审计日志并上报监控指标，便于取证与观测。

## 项目结构
WAF 相关代码集中在 internal/waf 包，配合 rules/coraza.conf 作为基础规则集，并通过 config.json 的 waf_rules 进行动态扩展。Holder 负责原子切换 WAF 引擎，LoadOrBuildEngine 负责从数据库或文件加载规则文本，NewFromText 负责编译验证并创建引擎。

```mermaid
graph TB
A["配置加载<br/>config.json"] --> B["配置归一化<br/>WAFRulesConfig.Normalize()"]
B --> C["动态规则构建<br/>BuildRules()"]
D["基础规则文件<br/>rules/coraza.conf"] --> E["规则文本合并<br/>NewFromText()"]
C --> E
E --> F["Coraza WAF 引擎<br/>coraza.NewWAF()"]
F --> G["Holder 持有引擎<br/>SetEngine()/Handler()"]
G --> H["请求处理链<br/>txhttp.WrapHandler()"]
H --> I["错误回调<br/>metrics + auditlog"]
```

**图表来源**
- [config.go:497-523](file://internal/config/config.go#L497-L523)
- [waf.go:35-65](file://internal/waf/waf.go#L35-L65)
- [holder.go:57-90](file://internal/waf/holder.go#L57-L90)
- [auditlog.go:54-79](file://internal/auditlog/auditlog.go#L54-L79)
- [metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)

**章节来源**
- [waf.go:1-134](file://internal/waf/waf.go#L1-L134)
- [load.go:1-61](file://internal/waf/load.go#L1-L61)
- [holder.go:1-100](file://internal/waf/holder.go#L1-L100)
- [coraza.conf:1-44](file://rules/coraza.conf#L1-L44)
- [config.go:497-523](file://internal/config/config.go#L497-L523)

## 核心组件
- 规则加载与构建
  - NewFromText：从规则文本与动态配置构建 Coraza WAF 引擎，注册错误回调。
  - BuildRules：把 waf_rules 配置转换为 SecRule 指令，支持 ScannerUAs、ScannerPaths、BlockScriptUA、CCNoRefererBlock、CustomBlockPaths。
  - LoadOrBuildEngine：DB 优先加载 coraza.conf 与 waf_rules，支持在线编辑后生效。
- 引擎持有与热更新
  - Holder：原子指针保存 entry{waf, handler}，每次请求读取当前处理器，SetEngine 原子切换，无需重启。
- 审计与指标
  - 错误回调中仅对 disruptive 命中计数并写审计日志，避免 log/pass 类规则虚高指标。
  - metrics.WAFBlocked 自增，auditlog.Record 记录拦截详情。

**章节来源**
- [waf.go:19-65](file://internal/waf/waf.go#L19-L65)
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [holder.go:14-90](file://internal/waf/holder.go#L14-L90)
- [auditlog.go:14-79](file://internal/auditlog/auditlog.go#L14-L79)
- [metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)

## 架构总览
WAF 引擎在启动时根据 rules_file 与 waf_rules 构建，随后由 Holder 包装 HTTP 处理器。请求进入 Handler 时，若 RemoteAddr 为 IPv6 标准形式则做格式转换，交由 Coraza 的 txhttp 中间件执行规则匹配；命中阻断时触发错误回调，更新指标并写审计日志。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Holder as "Holder.Handler()"
participant Coraza as "Coraza txhttp"
participant Rules as "SecRule 匹配"
participant Metrics as "metrics"
participant Audit as "auditlog"
Client->>Holder : HTTP 请求
Holder->>Holder : 标准化 RemoteAddr(IPv6)
Holder->>Coraza : ServeHTTP(w, r)
Coraza->>Rules : phase : 1/2 规则匹配
alt 命中阻断(disruptive)
Rules-->>Coraza : MatchedRule
Coraza->>Metrics : WAFBlocked.Inc()
Coraza->>Audit : Record(Event{type : waf_blocked,...})
Coraza-->>Client : 阻断响应
else 未命中
Coraza-->>Client : 放行至上游
end
```

**图表来源**
- [holder.go:76-90](file://internal/waf/holder.go#L76-L90)
- [waf.go:35-65](file://internal/waf/waf.go#L35-L65)
- [auditlog.go:54-79](file://internal/auditlog/auditlog.go#L54-L79)
- [metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)

## 详细组件分析

### 规则加载与动态构建
- 规则来源优先级
  - DB 优先：rules 表 coraza.conf 有记录则使用；否则读取 rules_file 并迁移入库。
  - 动态 waf_rules：rules 表 waf_rules 有记录则覆盖内存配置，支持管理后台在线编辑。
- 编译验证
  - 任何变更必须先经 NewFromText 编译验证，成功后才落库/切换，确保规则语法正确。
- 动态规则生成
  - ScannerUAs：按 User-Agent 正则匹配，id:910001，phase:1，drop。
  - ScannerPaths：按 REQUEST_URI 正则匹配，id:910002，phase:1，drop；前导斜杠归一化处理。
  - BlockScriptUA：默认拦截 Go-http-client、python-requests、curl、wget、axios、okhttp、Java 等，可追加 CustomScriptUAs，id:910004，phase:1，drop。
  - CCNoRefererBlock：当启用且配置了 CCPaths 时，对热点路径无 Referer 的请求拦截，id:910003，chain，phase:1，drop。
  - CustomBlockPaths：逐条生成 id:910100+i 的规则，返回自定义状态码（默认 403），phase:1，deny。

```mermaid
flowchart TD
Start(["开始"]) --> Normalize["Normalize() 归一化配置"]
Normalize --> CheckUA{"ScannerUAs 非空?"}
CheckUA --> |是| GenUA["生成 UA 正则规则(id:910001)"]
CheckUA --> |否| Next1["继续"]
GenUA --> Next1
Next1 --> CheckPath{"ScannerPaths 非空?"}
CheckPath --> |是| GenPath["生成 URI 正则规则(id:910002)"]
CheckPath --> |否| Next2["继续"]
GenPath --> Next2
Next2 --> CheckScript{"BlockScriptUA 开启?"}
CheckScript --> |是| GenScript["生成脚本 UA 规则(id:910004)"]
CheckScript --> |否| Next3["继续"]
GenScript --> Next3
Next3 --> CheckCC{"CCNoRefererBlock 开启且 CCPaths 非空?"}
CheckCC --> |是| GenCC["生成热点路径无 Referer 规则(id:910003)"]
CheckCC --> |否| Next4["继续"]
GenCC --> Next4
Next4 --> Custom{"CustomBlockPaths 非空?"}
Custom --> |是| GenCustom["逐条生成自定义阻断规则(id:910100+)"]
Custom --> |否| End(["结束"])
GenCustom --> End
```

**图表来源**
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)
- [config.go:497-523](file://internal/config/config.go#L497-L523)

**章节来源**
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [waf.go:35-65](file://internal/waf/waf.go#L35-L65)
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)
- [config.go:497-523](file://internal/config/config.go#L497-L523)

### 安全检测模式与规则语法
- 空 UA 检测
  - 缺失头 &REQUEST_HEADERS:User-Agent "@eq 0" 与空值 REQUEST_HEADERS:User-Agent "@rx ^\s*$" 两条规则互补，id:900030/900031，phase:1，deny。
- 内置攻击检测（phase:2 参数检测）
  - SQL 注入：union/select/sleep/benchmark/waitfor delay/pg_sleep/if(...sleep...) 等特征，id:920001。
  - XSS：<script/javascript/onerror/onload/img onerror/alert/document.cookie 等特征，id:920002。
  - RCE：eval/exec/system/passthru/shell_exec/popen/cmd.exe /bin/(sh|bash)/whoami/net user/powershell 等特征，id:920003。
- 路径穿越检测（phase:1）
  - 匹配 ../ 及 URL 编码变体，id:920004，deny。

```mermaid
classDiagram
class CorazaConf {
+SecRuleEngine On
+SecRequestBodyAccess On
+SecResponseBodyAccess Off
+空UA检测(id : 900030/900031)
+SQL注入(id : 920001)
+XSS(id : 920002)
+RCE(id : 920003)
+路径穿越(id : 920004)
}
class DynamicRules {
+ScannerUAs(id : 910001)
+ScannerPaths(id : 910002)
+CCNoRefererBlock(id : 910003)
+BlockScriptUA(id : 910004)
+CustomBlockPaths(id : 910100+)
}
CorazaConf <.. DynamicRules : "合并到同一WAF实例"
```

**图表来源**
- [coraza.conf:1-44](file://rules/coraza.conf#L1-L44)
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)

**章节来源**
- [coraza.conf:1-44](file://rules/coraza.conf#L1-L44)

### 错误回调与审计日志
- 回调触发条件
  - 仅当 MatchedRule.Disruptive() 为真时才计数与写审计日志，避免 log/pass 类规则导致指标虚高。
- 审计事件
  - Event.Type="waf_blocked"，包含 IP、URI、规则 ID、严重度、消息，便于取证还原。
- 指标上报
  - metrics.WAFBlocked.Inc() 自增，供 Prometheus 导出与告警阈值计算。

```mermaid
sequenceDiagram
participant WAF as "Coraza WAF"
participant CB as "ErrorCallback"
participant M as "metrics"
participant A as "auditlog"
WAF->>CB : MatchedRule(mr)
CB->>CB : mr.Disruptive()?
alt 是
CB->>M : WAFBlocked.Inc()
CB->>A : Record(Event{type : waf_blocked,IP,URI,Detail})
else 否
CB-->>WAF : 仅打印日志
end
```

**图表来源**
- [waf.go:47-63](file://internal/waf/waf.go#L47-L63)
- [auditlog.go:54-79](file://internal/auditlog/auditlog.go#L54-L79)
- [metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)

**章节来源**
- [waf.go:47-63](file://internal/waf/waf.go#L47-L63)
- [auditlog.go:54-79](file://internal/auditlog/auditlog.go#L54-L79)
- [metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)

### 动态规则管理与热更新
- 管理后台在线编辑
  - 通过 store.LoadRule/SaveRule 读写 rules 表的 coraza.conf 与 waf_rules，变更后经 NewFromText 编译验证再 SetEngine 原子切换。
- 热更新流程
  - NewFromText 编译成功 → StoreEntry{waf, handler} → 下一请求立即使用新处理器，无锁无重启。

```mermaid
sequenceDiagram
participant Admin as "管理后台"
participant Store as "store.LoadRule/SaveRule"
participant WAF as "NewFromText"
participant Holder as "Holder.SetEngine"
Admin->>Store : 更新 coraza.conf / waf_rules
Store-->>Admin : 持久化结果
Admin->>WAF : 编译验证(rulesText + dynamic)
WAF-->>Admin : 成功/失败
alt 成功
Admin->>Holder : SetEngine(newWAF)
Holder-->>Admin : 原子切换完成
else 失败
Admin-->>Admin : 回滚/提示错误
end
```

**图表来源**
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [waf.go:35-65](file://internal/waf/waf.go#L35-L65)
- [holder.go:57-74](file://internal/waf/holder.go#L57-L74)

**章节来源**
- [load.go:15-45](file://internal/waf/load.go#L15-L45)
- [holder.go:57-74](file://internal/waf/holder.go#L57-L74)

### CC 热点路径保护
- 热点路径识别
  - 通过 rate_limit.hot_path_patterns 与 cc_defense 联动，结合 CCNoRefererBlock 对无 Referer 的高频路径进行拦截。
- 行为检测
  - ipBehaviorTracker 检测请求间隔均匀性与路径单一性，识别脚本化 bot。
- 令牌桶限流
  - dualRateLimiter 与 perIPLimiter 分别控制全局与每 IP 速率，防止泛洪。

```mermaid
flowchart TD
Req["请求到达"] --> Static{"静态资源?"}
Static --> |是| Pass["放行"]
Static --> |否| BotCheck{"行为检测"}
BotCheck --> |bot-like| Block["挑战/拦截"]
BotCheck --> |正常| RateLimit{"令牌桶允许?"}
RateLimit --> |是| Pass
RateLimit --> |否| Challenge["下发挑战"]
```

**图表来源**
- [cc_defense.go:48-84](file://internal/proxy/cc_defense.go#L48-L84)
- [cc_defense.go:512-644](file://internal/proxy/cc_defense.go#L512-L644)
- [cc_defense.go:273-341](file://internal/proxy/cc_defense.go#L273-L341)

**章节来源**
- [cc_defense.go:48-84](file://internal/proxy/cc_defense.go#L48-L84)
- [cc_defense.go:273-341](file://internal/proxy/cc_defense.go#L273-L341)
- [cc_defense.go:512-644](file://internal/proxy/cc_defense.go#L512-L644)

## 依赖关系分析
- 模块耦合
  - waf 包依赖 config（WAFRulesConfig）、auditlog、metrics。
  - holder 包依赖 coraza/http 中间件，负责处理器包装与远程地址标准化。
  - load 包依赖 store 进行规则持久化。
- 外部依赖
  - Coraza v3 提供 WAF 引擎与 HTTP 中间件。
  - Prometheus 文本输出由 metrics.PrometheusText 提供。

```mermaid
graph LR
Config["config.Config"] --> WAF["waf.NewFromText"]
Rules["rules/coraza.conf"] --> WAF
WAF --> Holder["holder.Holder"]
Holder --> Coraza["coraza/http"]
WAF --> Metrics["metrics"]
WAF --> Audit["auditlog"]
Load["waf.LoadOrBuildEngine"] --> Store["store.LoadRule/SaveRule"]
```

**图表来源**
- [waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [holder.go:1-12](file://internal/waf/holder.go#L1-L12)
- [load.go:1-13](file://internal/waf/load.go#L1-L13)
- [metrics.go:1-116](file://internal/metrics/metrics.go#L1-L116)
- [auditlog.go:1-97](file://internal/auditlog/auditlog.go#L1-L97)

**章节来源**
- [waf.go:1-17](file://internal/waf/waf.go#L1-L17)
- [holder.go:1-12](file://internal/waf/holder.go#L1-L12)
- [load.go:1-13](file://internal/waf/load.go#L1-L13)

## 性能考量
- 规则匹配优化
  - nonBlank 过滤空白项，避免空分支导致全匹配。
  - escapeRx 转义路径元字符，防止正则语义变化或编译失败。
- 审计日志落盘
  - 每秒最多 fsync 一次，兼顾持久性与吞吐。
- 内存与并发
  - Holder 使用 atomic.Pointer 原子切换，避免锁竞争。
  - CC 防御中 tokenBucket 使用互斥锁保证原子状态转移，避免 CAS 丢失更新。
- 建议
  - 合理设置 ScannerPaths/CustomBlockPaths，减少不必要的正则复杂度。
  - 调整 CCNoRefererBlock 与 CCPaths，聚焦高频热点路径。
  - 监控 metrics.WAFBlocked 与 BlockedTotal，结合告警阈值调优。

[本节为通用指导，不直接分析具体文件]

## 故障排查指南
- 规则编译失败
  - 检查 waf_rules 是否包含非法正则或空分支；确认 BuildRules 生成的 SecRule 语法正确。
- 误拦截
  - 审查对应规则的 phase 与动作（deny/drop vs log/pass）；确认 Disruptive 判定是否符合预期。
- 指标异常
  - 若 WAFBlocked 虚高，检查是否存在 log/pass 规则被误计；仅在 Disruptive 时计数。
- 审计日志缺失
  - 确认 auditlog.Init 已启用且 path 非空；Record 写失败仅打日志不阻塞请求。
- IPv6 地址解析
  - 确认 corazaRemoteAddr 已将 "[ip]:port" 转为 "ip:port"，避免 @ipMatch 规则失效。

**章节来源**
- [waf.go:67-77](file://internal/waf/waf.go#L67-L77)
- [waf.go:47-63](file://internal/waf/waf.go#L47-L63)
- [auditlog.go:36-79](file://internal/auditlog/auditlog.go#L36-L79)
- [holder.go:35-55](file://internal/waf/holder.go#L35-L55)

## 结论
本 WAF 防护引擎以 Coraza v3 为核心，结合静态规则与动态配置，实现了灵活的规则加载、热更新与审计监控。通过合理的规则设计与性能优化，可在保障业务可用性的同时有效抵御常见 Web 攻击与 CC 滥用。建议在生产环境中先以 DetectionOnly 观察，逐步调整为 On，并结合指标与审计日志持续调优。

[本节为总结，不直接分析具体文件]

## 附录：规则配置示例
以下示例基于 config.json 的 waf_rules 字段，展示常见场景的配置方式与效果说明。

- 自定义拦截路径
  - custom_block_paths: 添加需要阻断的路径，如 "/admin"、"/api/"。
  - custom_block_status: 设置返回状态码，默认 403。
  - 效果：生成 id:910100+i 的规则，phase:1，deny，返回指定状态码。
- 脚本 UA 拦截
  - block_script_ua: true，可选 custom_script_uas 追加自定义 UA。
  - 效果：生成 id:910004 的规则，拦截 Go-http-client、python-requests、curl、wget、axios、okhttp、Java 等。
- CC 热点路径保护
  - cc_paths: 配置热点路径正则，如 "^/pub/news/4($|;|\?)"。
  - cc_no_referer_block: true，对无 Referer 的请求拦截。
  - 效果：生成 id:910003 的规则，chain 匹配 &REQUEST_HEADERS:Referer "@eq 0"。
- 扫描器 UA 与路径
  - scanner_uas: 添加已知扫描器 UA，如 zgrab、sqlmap、nikto。
  - scanner_paths: 添加敏感路径，如 /phpmyadmin、/.env、/actuator。
  - 效果：生成 id:910001/910002 的规则，phase:1，drop。

**章节来源**
- [config.json:51-100](file://config.json#L51-L100)
- [waf.go:79-127](file://internal/waf/waf.go#L79-L127)
- [config.go:497-523](file://internal/config/config.go#L497-L523)