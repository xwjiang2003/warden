# 真实IP中间件

<cite>
**本文引用的文件**   
- [internal/util/clientip.go](file://internal/util/clientip.go)
- [internal/util/clientip_test.go](file://internal/util/clientip_test.go)
- [internal/util/realip_test.go](file://internal/util/realip_test.go)
- [cmd/warden/main.go](file://cmd/warden/main.go)
- [cmd/l04lab/main.go](file://cmd/l04lab/main.go)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能考量](#性能考量)
8. [反向代理配置示例与注意事项](#反向代理配置示例与注意事项)
9. [安全风险与防护措施](#安全风险与防护措施)
10. [故障排查指南](#故障排查指南)
11. [结论](#结论)

## 简介

真实 IP 中间件负责在反向代理、WAF、限流、CC 防御、白名单、黑名单、访问日志等模块之间，提供唯一且安全的客户端 IP 解析入口。它不直接读取 `r.RemoteAddr`，也不无条件信任 `X-Forwarded-For` 或 `X-Real-IP`；只有当直连对端属于可信代理时，才会从转发头中按安全策略提取真实客户端 IP，并把结果写回 `r.RemoteAddr`，使下游组件无需关心代理细节。

该实现的核心目标是：

- 防止攻击者通过伪造 `X-Forwarded-For` 绕过限流、归属拦截或 IP 白名单。
- 支持单机同机部署（例如 nginx 与 warden 在同一台机器）的零配置场景。
- 支持多级可信代理链，并正确跳过所有可信节点。
- 保证 IPv4 与 IPv6 地址格式、端口处理、方括号形式均能正确解析。
- 保证 WAF 引擎（如 Coraza）只看到最终的真实客户端 IP。

## 项目结构

真实 IP 功能集中在 `internal/util` 包中，并通过启动流程注入到 HTTP 服务最外层。

```mermaid
graph TB
A["HTTP 请求"] --> B["RealIPMiddleware<br/>真实IP中间件"]
B --> C["ClientIPResolver.ClientIP<br/>可信代理解析器"]
C --> D["normalizeIPInto<br/>IP 规范化与校验"]
C --> E["Trusts<br/>可信代理判断"]
B --> F["写回 r.RemoteAddr<br/>删除 X-Forwarded-For / X-Real-IP"]
F --> G["WAF / 限流 / CC / 日志"]
```

**图表来源**
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [cmd/warden/main.go:206-210](file://cmd/warden/main.go#L206-L210)

**章节来源**
- [internal/util/clientip.go:1-257](file://internal/util/clientip.go#L1-L257)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)
- [cmd/warden/main.go:206-210](file://cmd/warden/main.go#L206-L210)

## 核心组件

### ClientIPResolver：可信代理解析器

`ClientIPResolver` 是每进程全局唯一的解析器实例，负责：

- 解析用户配置的 `trusted_proxies`。
- 支持单个 IP 和 CIDR 网段。
- 可选信任本机回环地址。
- 判断某个对端 IP 是否可信。
- 从请求中提取真实客户端 IP。

它的设计要点包括：

| 能力 | 说明 |
|---|---|
| 单 IP 精确匹配 | 不带 `/` 的配置项会走精确匹配表，避免与网段重复登记。 |
| CIDR 网段匹配 | 带 `/` 的配置项会被解析为网段，分别存入 IPv4 与 IPv6 列表。 |
| 非法条目容错 | 非法 IP 或非法 CIDR 会打印告警并被跳过，不影响其余配置。 |
| 全网段警告 | 掩码长度为 0 的网段会打印“等同于无条件信任”的警告。 |
| 本机回环默认信任 | 开启 `trustLocalProxy` 后自动追加 `127.0.0.0/8` 与 `::1/128`。 |
| 非并发写入 | 应在启动时构造一次，之后只读使用。 |

**章节来源**
- [internal/util/clientip.go:34-99](file://internal/util/clientip.go#L34-L99)
- [internal/util/clientip.go:101-131](file://internal/util/clientip.go#L101-L131)
- [internal/util/clientip_test.go:139-167](file://internal/util/clientip_test.go#L139-L167)

### RealIPMiddleware：中间件契约

`RealIPMiddleware` 是 HTTP 中间件，负责：

1. 调用 `ClientIP` 解析真实客户端 IP。
2. 把结果写回 `r.RemoteAddr`，保留原始端口。
3. 删除 `X-Forwarded-For` 与 `X-Real-IP`。
4. 继续调用下游处理器。

它必须挂在中间件链的最外层，因为 WAF、限流、CC 防御、日志等组件可能只认 `RemoteAddr`。

**章节来源**
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/util/realip_test.go:12-51](file://internal/util/realip_test.go#L12-L51)
- [internal/util/realip_test.go:76-102](file://internal/util/realip_test.go#L76-L102)

### 全局配置入口

启动阶段通过 `SetTrustedProxies` 设置全局可信代理列表，并在日志中输出实际生效的信任范围。

**章节来源**
- [internal/util/clientip.go:205-220](file://internal/util/clientip.go#L205-L220)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)

## 架构总览

真实 IP 解析在应用启动时完成配置，在每次请求时执行热路径逻辑。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Proxy as "反向代理"
participant Middleware as "RealIPMiddleware"
participant Resolver as "ClientIPResolver"
participant Downstream as "WAF / 限流 / 日志"
Client->>Proxy : "携带 X-Forwarded-For / X-Real-IP"
Proxy->>Middleware : "以可信代理对端发起连接"
Middleware->>Resolver : "ClientIP(request)"
Resolver->>Resolver : "判断对端是否可信"
Resolver->>Resolver : "从右向左扫描 XFF 链"
Resolver-->>Middleware : "返回真实客户端 IP"
Middleware->>Middleware : "写回 r.RemoteAddr"
Middleware->>Middleware : "删除 X-Forwarded-For / X-Real-IP"
Middleware->>Downstream : "传递已改写 RemoteAddr 的请求"
Downstream-->>Client : "基于真实 IP 做限流、拦截、记录"
```

**图表来源**
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:238-256](file://internal/util/clientip.go#L238-L256)
- [cmd/warden/main.go:206-210](file://cmd/warden/main.go#L206-L210)

## 详细组件分析

### 客户端真实 IP 获取与解析机制

解析流程遵循以下优先级：

1. 如果直连对端不可信或无法解析，则忽略所有转发头，直接使用对端地址。
2. 如果直连对端可信，则从 `X-Forwarded-For` 从右向左扫描，跳过可信代理，取第一个不可信地址作为真实客户端 IP。
3. 如果 `X-Forwarded-For` 整条链都是可信代理或全是非法值，则退回最近一跳的对端地址。
4. 如果 `X-Forwarded-For` 缺失或不可用，则尝试 `X-Real-IP`，但仍要求该地址本身不可信。
5. 最终仍无法确定时，回退到直连对端地址。

```mermaid
flowchart TD
Start["进入 ClientIP"] --> PeerCheck["解析对端 RemoteAddr"]
PeerCheck --> PeerValid{"对端可解析且可信?"}
PeerValid --> |否| ReturnPeer["返回对端地址"]
PeerValid --> |是| HasXFF{"存在 X-Forwarded-For?"}
HasXFF --> |是| ScanXFF["从右向左扫描 XFF 链"]
ScanXFF --> FoundUntrusted{"找到不可信 IP?"}
FoundUntrusted --> |是| ReturnXFF["返回该不可信 IP"]
FoundUntrusted --> |否| HasXRI{"存在 X-Real-IP?"}
HasXFF --> |否| HasXRI
HasXRI --> |是| XRIValid{"X-Real-IP 不可信?"}
XRIValid --> |是| ReturnXRI["返回 X-Real-IP"]
XRIValid --> |否| ReturnPeer
HasXRI --> |否| ReturnPeer
```

**图表来源**
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)

**章节来源**
- [internal/util/clientip.go:10-32](file://internal/util/clientip.go#L10-L32)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip_test.go:49-120](file://internal/util/clientip_test.go#L49-L120)

### 头部处理规则

| 头部 | 处理方式 | 安全约束 |
|---|---|---|
| `X-Forwarded-For` | 从右向左扫描，跳过可信代理 | 链首伪造值会被跳过 |
| `X-Real-IP` | 仅在 `X-Forwarded-For` 不可用时使用 | 自身必须不可信 |
| `r.RemoteAddr` | 始终参与可信代理判断 | 不可信对端时完全忽略转发头 |

**章节来源**
- [internal/util/clientip.go:145-160](file://internal/util/clientip.go#L145-L160)
- [internal/util/clientip_test.go:21-47](file://internal/util/clientip_test.go#L21-L47)
- [internal/util/clientip_test.go:122-137](file://internal/util/clientip_test.go#L122-L137)

### IP 地址格式验证

`normalizeIPInto` 负责将转发头中的一段整理为合法 IP：

- 去除两端空白。
- 移除可选端口，兼容 `1.2.3.4:5678` 与 `[2001:db8::1]:443`。
- 容忍带方括号的裸 IPv6。
- 使用标准库进行 IP 解析。
- 解析失败时返回空串，表示该段不是合法 IP。

**章节来源**
- [internal/util/clientip.go:163-189](file://internal/util/clientip.go#L163-L189)
- [internal/util/clientip_test.go:87-90](file://internal/util/clientip_test.go#L87-L90)
- [internal/util/clientip_test.go:109-111](file://internal/util/clientip_test.go#L109-L111)

### 不同部署环境下的 IP 解析策略

| 部署场景 | 可信代理配置 | 行为 |
|---|---|---|
| 直连对外 | 未配置可信代理，且关闭本机回环信任 | 完全忽略转发头，使用直连对端 |
| 同机 nginx | 默认开启本机回环信任 | 无需显式配置即可解析真实 IP |
| 前置 nginx | 配置 `127.0.0.1/32` | 从 XFF 链尾取真实客户端 |
| 多级代理 | 配置全部可信代理网段 | 跳过所有可信节点，取第一个不可信地址 |
| 对端不可信 | 对端不在可信列表中 | 即使携带伪造 XFF 也使用对端地址 |

**章节来源**
- [internal/util/clientip.go:44-99](file://internal/util/clientip.go#L44-L99)
- [internal/util/clientip_test.go:21-47](file://internal/util/clientip_test.go#L21-L47)
- [internal/util/clientip_test.go:194-224](file://internal/util/clientip_test.go#L194-L224)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)

### 中间件与 WAF 集成

`RealIPMiddleware` 必须位于 WAF 之前，原因如下：

- Coraza 的 HTTP 连接器只读取 `r.RemoteAddr`。
- 如果不写回，WAF 看到的将是前置 nginx 的 `127.0.0.1`。
- 规则中的 `REMOTE_ADDR` 判定会失真。
- 命中日志中的 `[client ...]` 也会失去取证价值。

测试用例通过真实 Coraza 引擎验证了这一点：安装中间件后，规则能命中真实客户端 IP；未安装时不会命中。

**章节来源**
- [internal/util/clientip.go:222-237](file://internal/util/clientip.go#L222-L237)
- [internal/util/realip_test.go:104-160](file://internal/util/realip_test.go#L104-L160)
- [cmd/warden/main.go:206-210](file://cmd/warden/main.go#L206-L210)

## 依赖关系分析

```mermaid
classDiagram
class ClientIPResolver {
-trustedV4 []*net.IPNet
-trustedV6 []*net.IPNet
-trustedIP map[string]bool
-localProxy bool
-entries int
+NewClientIPResolver(trustedProxies, trustLocalProxy) *ClientIPResolver
+Len() int
+Trusts(ip net.IP) bool
+ClientIP(req *http.Request) string
}
class RealIPMiddleware {
+ServeHTTP(w http.ResponseWriter, r *http.Request)
}
class GlobalConfig {
+SetTrustedProxies(trustedProxies, trustLocalProxy) *ClientIPResolver
+TrustedProxies() int
+TrustLocalProxy() bool
}
class NormalizeIP {
+normalizeIP(s string) string
+normalizeIPInto(s string) (string, net.IP)
+peerIP(remoteAddr string) string
}
ClientIPResolver --> NormalizeIP : "使用"
RealIPMiddleware --> ClientIPResolver : "调用"
GlobalConfig --> ClientIPResolver : "管理全局实例"
```

**图表来源**
- [internal/util/clientip.go:34-99](file://internal/util/clientip.go#L34-L99)
- [internal/util/clientip.go:138-189](file://internal/util/clientip.go#L138-L189)
- [internal/util/clientip.go:205-256](file://internal/util/clientip.go#L205-L256)

**章节来源**
- [internal/util/clientip.go:34-99](file://internal/util/clientip.go#L34-L99)
- [internal/util/clientip.go:138-189](file://internal/util/clientip.go#L138-L189)
- [internal/util/clientip.go:205-256](file://internal/util/clientip.go#L205-L256)

## 性能考量

解析器在热路径上做了以下优化：

- 每个候选地址只解析一次。
- `normalizeIPInto` 同时返回规范化字符串与已解析的 `net.IP`，避免重复解析。
- 单 IP 与 CIDR 分开存储，减少不必要的遍历。
- 可信代理判断优先查精确匹配表，再查网段列表。
- 全局解析器在启动时构建，请求期只做只读操作。

这些设计避免了“解析 → 字符串 → 再解析”的往返开销，适合高并发场景。

**章节来源**
- [internal/util/clientip.go:135-138](file://internal/util/clientip.go#L135-L138)
- [internal/util/clientip.go:170-189](file://internal/util/clientip.go#L170-L189)
- [internal/util/clientip.go:110-131](file://internal/util/clientip.go#L110-L131)

## 反向代理配置示例与注意事项

### 常见配置方式

| 场景 | 建议配置 | 说明 |
|---|---|---|
| 同机 nginx | 不配置 `trusted_proxies`，保持 `trust_local_proxy=true` | 默认信任 `127.0.0.0/8` 与 `::1/128` |
| 前置 nginx | 配置 `127.0.0.1/32` | 仅信任本机 nginx |
| 多台可信代理 | 配置全部可信代理网段 | 使用 CIDR 精确控制信任范围 |
| 直连对外 | 不配置可信代理，关闭本机回环信任 | 完全忽略转发头 |

### 关键注意事项

1. **不要使用覆盖全网段的 CIDR。** 掩码长度为 0 的网段会打印警告，因为它等同于无条件信任所有转发头。
2. **不要把公网地址加入可信代理列表。** 一旦可信，客户端伪造的 XFF 就可能被采信。
3. **确保 nginx 使用 `$proxy_add_x_forwarded_for`。** 这样真实地址会追加到链尾，解析器从右向左扫描才能拿到真实客户端。
4. **不要在业务代码中直接读取 `r.RemoteAddr` 或自行解析 XFF。** 应统一使用 `ClientIP`。
5. **中间件必须放在 WAF 之前。** 否则 WAF 看到的是直连对端。
6. **IPv6 客户端需要保留方括号。** 中间件使用 `JoinHostPort` 生成标准形式，避免下游解析失败。

**章节来源**
- [internal/util/clientip.go:44-99](file://internal/util/clientip.go#L44-L99)
- [internal/util/clientip.go:238-256](file://internal/util/clientip.go#L238-L256)
- [cmd/l04lab/main.go:107-130](file://cmd/l04lab/main.go#L107-L130)

## 安全风险与防护措施

### 主要风险

| 风险 | 表现 | 防护措施 |
|---|---|---|
| 伪造 XFF 绕过限流 | 攻击者每请求更换 XFF，绕过每 IP 限流 | 只对可信代理采信转发头 |
| 伪装归属地 | 自称国内住宅 IP，躲过归属拦截 | 从右向左扫描，跳过可信代理 |
| 冒充白名单 IP | 自称 `127.0.0.1` 直通 | 对端不可信时完全忽略转发头 |
| 全网段误配 | 配置 `0.0.0.0/0` 导致无条件信任 | 启动时打印警告 |
| 直连绕过代理 | 攻击者直接连接 warden 端口 | 严格校验对端是否在可信列表 |
| IPv6 解析错误 | 拼接出 `2001:db8::99:51000` 导致解析失败 | 使用 `JoinHostPort` 生成标准形式 |

### 防护原则

- **最小信任原则：** 只信任明确配置的可信代理。
- **默认拒绝原则：** 未配置可信代理时，完全不信任任何转发头。
- **链尾优先原则：** 从右向左扫描 XFF，跳过可信代理。
- **双重校验原则：** 对端必须可信，转发头才可能被采信。
- **头部清理原则：** 解析完成后删除 `X-Forwarded-For` 与 `X-Real-IP`，避免二次解析。

**章节来源**
- [internal/util/clientip.go:16-30](file://internal/util/clientip.go#L16-L30)
- [internal/util/clientip.go:74-77](file://internal/util/clientip.go#L74-L77)
- [internal/util/clientip.go:145-160](file://internal/util/clientip.go#L145-L160)
- [internal/util/clientip.go:233-237](file://internal/util/clientip.go#L233-L237)
- [internal/util/clientip_test.go:194-224](file://internal/util/clientip_test.go#L194-L224)

## 故障排查指南

### 常见问题

| 现象 | 可能原因 | 排查方法 |
|---|---|---|
| 所有请求都显示 `127.0.0.1` | 中间件未挂在 WAF 之前 | 检查 `util.RealIPMiddleware` 包裹顺序 |
| 伪造 XFF 生效 | 对端不在可信代理列表 | 检查 `trusted_proxies` 配置 |
| 真实 IP 为空 | `X-Forwarded-For` 全是非法值 | 检查代理是否正确追加真实地址 |
| IPv6 客户端限流异常 | 端口拼接格式错误 | 确认使用 `JoinHostPort` |
| 白名单被绕过 | 配置了覆盖全网段的 CIDR | 检查是否有掩码为 0 的网段 |
| 日志中 IP 不一致 | 下游再次读取 XFF | 确认中间件已删除转发头 |

### 调试建议

1. 查看启动日志中的 `trusted_proxies` 输出，确认实际生效的信任范围。
2. 使用测试程序验证信任链表行为。
3. 检查 nginx 是否使用 `$proxy_add_x_forwarded_for`。
4. 确认中间件位于所有以 IP 为判据的组件之前。
5. 使用 `ClientIP` 而非直接读取 `r.RemoteAddr`。

**章节来源**
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)
- [cmd/l04lab/main.go:132-145](file://cmd/l04lab/main.go#L132-L145)
- [internal/util/realip_test.go:76-102](file://internal/util/realip_test.go#L76-L102)

## 结论

真实 IP 中间件通过严格的可信代理模型、从右向左的 XFF 扫描策略、完整的 IP 格式验证以及中间件层面的头部清理，提供了安全可靠的客户端 IP 解析能力。它既支持同机 nginx 的零配置场景，也能应对多级代理、IPv6、WAF 集成等复杂部署。

在实际使用中，应始终遵循最小信任原则，只配置必要的可信代理网段，并确保中间件位于 WAF 和其他 IP 相关组件的最外层。这样可以有效防止伪造 XFF 带来的限流绕过、归属欺骗和白名单穿透等安全风险。