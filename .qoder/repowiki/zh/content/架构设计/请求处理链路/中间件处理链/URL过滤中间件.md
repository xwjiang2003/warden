# URL过滤中间件

<cite>
**本文引用的文件**   
- [internal/proxy/access.go](file://internal/proxy/access.go)
- [internal/proxy/access_test.go](file://internal/proxy/access_test.go)
- [internal/config/config.go](file://internal/config/config.go)
- [README.md](file://README.md)
- [web/admin.html](file://web/admin.html)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构中的位置](#项目结构中的位置)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能考量与优化建议](#性能考量与优化建议)
8. [常见问题排查](#常见问题排查)
9. [结论](#结论)

## 简介
URL 过滤中间件负责在请求进入业务代理之前，基于路径前缀对请求进行白名单放行或黑名单拦截。它位于 WAF、CC 防护和频率限制等慢速检测链路之前，是“快路径”的重要组成部分：命中白名单的请求会跳过限流与 CC 挑战，但仍会经过 WAF 包装后的处理器；命中黑名单的请求直接返回禁止响应。

该中间件通过配置项 `url_allowlist` 与 `url_blocklist` 提供能力，并在管理后台提供可视化编辑入口。

**章节来源**
- [README.md:388-389](file://README.md#L388-L389)
- [internal/config/config.go:66-68](file://internal/config/config.go#L66-L68)

## 项目结构中的位置
URL 过滤逻辑集中在代理层的访问控制模块中，并通过 HTTP 中间件形式接入请求处理链。配置文件定义顶层字段，管理后台页面提供输入界面。

```mermaid
graph TB
A["HTTP 请求"] --> B["URL 过滤中间件<br/>internal/proxy/access.go"]
B --> C{"黑名单命中?"}
C --> |是| D["返回 403 禁止响应"]
C --> |否| E{"白名单命中?"}
E --> |是| F["交给 WAF 包装后的处理器<br/>rawProxy.ServeHTTP"]
E --> |否| G["继续后续中间件<br/>next.ServeHTTP"]
```

**图表来源**
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

**章节来源**
- [internal/proxy/access.go:1-92](file://internal/proxy/access.go#L1-L92)
- [internal/config/config.go:66-68](file://internal/config/config.go#L66-L68)
- [web/admin.html:704-712](file://web/admin.html#L704-L712)

## 核心组件
- URL 过滤中间件：实现黑名单优先拦截、白名单优先放行、未命中则继续后续处理链。
- 路径规范化函数：折叠 `.`/`..` 与重复斜杠，避免路径穿越绕过。
- 规则清洗函数：丢弃空白项、补齐前导 `/`、规范化规则本身，防止规则写法被利用绕过。
- 配置字段：`url_allowlist` 与 `url_blocklist`，类型为字符串数组。

**章节来源**
- [internal/proxy/access.go:33-64](file://internal/proxy/access.go#L33-L64)
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)
- [internal/config/config.go:66-68](file://internal/config/config.go#L66-L68)

## 架构总览
URL 过滤中间件在整体请求链路中的位置如下：先做 IP 黑名单检查，再进行 URL 白/黑名单判断，随后是 IP 白名单、CC 防护、频率限制、WAF 检测、多站点路由。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Proxy as "代理层"
participant Access as "URL 过滤中间件"
participant WAF as "WAF 包装处理器"
participant Next as "后续中间件"
Client->>Proxy : "HTTP 请求"
Proxy->>Access : "传入请求"
Access->>Access : "规范化路径"
Access->>Access : "匹配黑名单"
alt "黑名单命中"
Access-->>Client : "403 禁止"
else "黑名单未命中"
Access->>Access : "匹配白名单"
alt "白名单命中"
Access->>WAF : "交给 rawProxy"
WAF-->>Client : "上游响应"
else "白名单未命中"
Access->>Next : "继续后续处理链"
Next-->>Client : "最终响应"
end
end
```

**图表来源**
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

**章节来源**
- [README.md:157-186](file://README.md#L157-L186)
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

## 详细组件分析

### URL 过滤中间件
- 黑名单优先：命中即返回 403，不进入后续处理。
- 白名单次之：命中后调用 `rawProxy`，即 WAF 包装后的处理器，因此仍受 WAF 规则保护。
- 未命中：继续调用 `next`，进入限流、CC、WAF 等后续链路。
- 空列表短路：若白名单与黑名单均为空，直接返回 `next`，避免无谓开销。

```mermaid
flowchart TD
Start(["进入中间件"]) --> Clean["规范化请求路径"]
Clean --> CheckBlock["遍历黑名单<br/>前缀匹配"]
CheckBlock --> BlockHit{"命中?"}
BlockHit --> |是| Deny["返回 403"]
BlockHit --> |否| CheckAllow["遍历白名单<br/>前缀匹配"]
CheckAllow --> AllowHit{"命中?"}
AllowHit --> |是| RawProxy["调用 rawProxy<br/>WAF 包装处理器"]
AllowHit --> |否| Next["调用 next<br/>后续中间件"]
Deny --> End(["结束"])
RawProxy --> End
Next --> End
```

**图表来源**
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

**章节来源**
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

### 路径规范化与规则清洗
- 请求路径规范化：使用标准库路径清理，折叠 `.`/`..` 与重复斜杠，确保 `/x/../admin` 与 `/admin` 等价，防止路径穿越绕过黑名单。
- 规则清洗：
  - 丢弃空白项，避免空规则导致所有请求被放行。
  - 补齐前导 `/`，保证规则与请求路径一致。
  - 对规则本身也执行路径清理，防止规则写法被利用绕过。

```mermaid
flowchart TD
Input["原始规则列表"] --> Trim["去除首尾空白"]
Trim --> Empty{"为空?"}
Empty --> |是| Drop["丢弃该项"]
Empty --> |否| Prefix["补齐前导 /"]
Prefix --> Clean["path.Clean 规范化"]
Clean --> Dot{"结果为 . ?"}
Dot --> |是| Drop
Dot --> |否| Keep["保留为有效规则"]
```

**图表来源**
- [internal/proxy/access.go:44-64](file://internal/proxy/access.go#L44-L64)

**章节来源**
- [internal/proxy/access.go:33-64](file://internal/proxy/access.go#L33-L64)

### 配置选项与使用场景
- 配置字段：
  - `url_allowlist`：URL 白名单，字符串数组。
  - `url_blocklist`：URL 黑名单，字符串数组。
- 使用场景：
  - 静态资源免检：将图片、JS、CSS、字体等路径加入白名单，减少误伤与检测开销。
  - 敏感路径拦截：将管理后台、调试接口、扫描器常见路径加入黑名单，快速阻断探测。
  - 健康检查放行：将健康检查路径加入白名单，避免被限流或挑战。
- 管理后台：提供文本域输入，每行一个路径前缀，保存后生效。

**章节来源**
- [internal/config/config.go:66-68](file://internal/config/config.go#L66-L68)
- [README.md:388-389](file://README.md#L388-L389)
- [web/admin.html:704-712](file://web/admin.html#L704-L712)

### 与 WAF 规则的关系及配合方式
- URL 白名单命中后，请求会交给 `rawProxy`，即 WAF 包装后的处理器，因此仍受 WAF 规则保护。
- URL 黑名单命中后直接返回禁止响应，不再进入 WAF。
- 建议：
  - 将明显安全的静态资源加入白名单，减少 WAF 压力。
  - 将高危路径加入黑名单，提前阻断，避免进入 WAF 规则引擎。
  - 结合 WAF 的自定义拦截路径，形成多层防护。

**章节来源**
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)
- [README.md:56-63](file://README.md#L56-L63)

## 依赖关系分析
URL 过滤中间件依赖以下内部包：
- 攻击日志记录：用于黑名单命中记录。
- 自定义拦截页：用于返回禁止响应。
- 指标统计：用于 IP 黑名单拦截计数（IP 黑名单中间件）。
- 真实客户端 IP：用于 IP 黑名单匹配（IP 黑名单中间件）。

```mermaid
graph LR
Access["URL 过滤中间件"] --> AttackLog["攻击日志记录"]
Access --> BlockPage["自定义拦截页"]
Access --> Metrics["指标统计"]
Access --> ClientIP["真实客户端 IP"]
```

**图表来源**
- [internal/proxy/access.go:1-13](file://internal/proxy/access.go#L1-L13)

**章节来源**
- [internal/proxy/access.go:1-13](file://internal/proxy/access.go#L1-L13)

## 性能考量与优化建议
- 时间复杂度：
  - 黑名单与白名单均为线性遍历，复杂度 O(N)，N 为规则数量。
  - 路径规范化与字符串前缀匹配为常量级开销。
- 空间复杂度：
  - 规则清洗生成新切片，额外空间 O(N)。
- 优化建议：
  - 保持规则精简，避免过多条目导致匹配开销上升。
  - 将高频匹配的白名单放在前面，减少平均比较次数。
  - 定期审查并清理无效规则，降低 N。
  - 对于复杂匹配需求，考虑在 WAF 层使用正则表达式，而非在 URL 过滤层堆砌大量前缀规则。

[本节为通用性能指导，不直接分析具体代码文件]

## 常见问题排查
- 问题：路径穿越绕过黑名单。
  - 现象：请求 `/x/../admin` 未被拦截。
  - 原因：未规范化路径时，前缀不匹配。
  - 解决：中间件已对请求路径规范化，确保 `/x/../admin` 等价于 `/admin`。
- 问题：空白白名单项导致所有请求放行。
  - 现象：一条空白规则让所有请求跳过限流/CC。
  - 原因：`HasPrefix(p, "")` 恒为 true。
  - 解决：规则清洗已丢弃空白项，请检查配置是否包含空白行。
- 问题：白名单命中后未走 WAF。
  - 现象：白名单路径绕过 WAF 检测。
  - 原因：错误地将裸反代处理器传给 `rawProxy`。
  - 解决：确保 `rawProxy` 是 WAF 包装后的处理器。

**章节来源**
- [internal/proxy/access_test.go:9-22](file://internal/proxy/access_test.go#L9-L22)
- [internal/proxy/access_test.go:24-36](file://internal/proxy/access_test.go#L24-L36)
- [internal/proxy/access_test.go:38-49](file://internal/proxy/access_test.go#L38-L49)
- [internal/proxy/access.go:33-64](file://internal/proxy/access.go#L33-L64)
- [internal/proxy/access.go:66-91](file://internal/proxy/access.go#L66-L91)

## 结论
URL 过滤中间件通过路径前缀匹配实现高效的白名单放行与黑名单拦截，是 WAF 与 CC 防护之外的第一道防线。其设计注重安全性（路径规范化、规则清洗）与性能（线性匹配、空列表短路），并与 WAF 规则协同工作，形成多层防护体系。建议在生产环境中合理配置白名单与黑名单，保持规则精简，并结合 WAF 规则实现更精细的防护策略。

[本节为总结性内容，不直接分析具体代码文件]