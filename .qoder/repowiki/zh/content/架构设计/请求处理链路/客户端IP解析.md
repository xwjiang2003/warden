# 客户端IP解析

<cite>
**本文引用的文件**   
- [internal/util/clientip.go](file://internal/util/clientip.go)
- [internal/util/clientip_test.go](file://internal/util/clientip_test.go)
- [internal/util/realip_test.go](file://internal/util/realip_test.go)
- [internal/router/router.go](file://internal/router/router.go)
- [internal/config/config.go](file://internal/config/config.go)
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
7. [性能考虑](#性能考虑)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：部署配置示例](#附录部署配置示例)

## 简介
本文件聚焦“客户端 IP 解析”能力，系统性说明 RealIPMiddleware 的工作原理、X-Forwarded-For 与 X-Real-IP 的解析策略、可信代理信任链验证机制、本机回环地址自动信任策略、安全加固要点（头部合法性、长度与格式校验）、以及不同部署场景下的配置建议与常见问题排查方法。目标是帮助读者在不深入源码的情况下，也能正确理解并安全地使用该模块。

## 项目结构
客户端 IP 解析相关代码集中在 util 包，并在路由层与反向代理转发中配合使用；配置项由顶层 Config 提供，启动时注入全局解析器。

```mermaid
graph TB
A["应用入口<br/>cmd/warden/main.go"] --> B["配置加载<br/>internal/config/config.go"]
B --> C["全局可信代理解析器<br/>internal/util/clientip.go"]
C --> D["中间件：RealIPMiddleware<br/>internal/util/clientip.go"]
D --> E["WAF / 限流 / 归属判断等下游中间件"]
E --> F["反向代理重写转发头<br/>internal/router/router.go"]
```

**图表来源**
- [cmd/warden/main.go:90-100](file://cmd/warden/main.go#L90-L100)
- [internal/config/config.go:70-81](file://internal/config/config.go#L70-L81)
- [internal/util/clientip.go:205-214](file://internal/util/clientip.go#L205-L214)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

**章节来源**
- [internal/util/clientip.go:1-257](file://internal/util/clientip.go#L1-L257)
- [internal/router/router.go:1-136](file://internal/router/router.go#L1-L136)
- [internal/config/config.go:42-81](file://internal/config/config.go#L42-L81)
- [cmd/warden/main.go:90-100](file://cmd/warden/main.go#L90-L100)

## 核心组件
- ClientIPResolver：按可信代理列表解析真实客户端 IP，支持 IPv4/IPv6、CIDR 与单 IP、本机回环信任开关。
- ClientIP：全项目获取客户端 IP 的唯一入口，限流、CC 防御、IP 归属、白/黑名单、攻击日志、访问日志都必须走这里。
- RealIPMiddleware：在请求进入 WAF 与所有以 IP 为判据的中间件之前，解析并写回 r.RemoteAddr，同时删除上游转发头，避免二次解析。
- Router.ReverseProxy.Rewrite：将已解析的真实客户端 IP 写入下游 X-Real-IP 与 X-Forwarded-For，阻断伪造传播。

关键职责边界：
- 解析与安全判定：ClientIPResolver.ClientIP
- 中间件集成与 RemoteAddr 改写：RealIPMiddleware
- 下游转发头重建：Router.ReverseProxy.Rewrite

**章节来源**
- [internal/util/clientip.go:10-32](file://internal/util/clientip.go#L10-L32)
- [internal/util/clientip.go:34-42](file://internal/util/clientip.go#L34-L42)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

## 架构总览
下图展示从请求进入、可信代理校验、XFF/XRI 解析、RemoteAddr 改写到下游转发的完整链路。

```mermaid
sequenceDiagram
participant C as "客户端"
participant N as "前置代理/Nginx"
participant W as "Warden(RealIPMiddleware)"
participant R as "Router(ReverseProxy)"
participant B as "后端服务"
C->>N : HTTP 请求
N->>W : 携带 X-Forwarded-For / X-Real-IP
W->>W : 校验对端是否可信
alt 对端可信
W->>W : 从右向左扫描 XFF，跳过可信段取首个不可信 IP
W->>W : 若 XFF 无效则尝试 X-Real-IP仍需不可信
W->>W : 写回 r.RemoteAddr = 真实IP : 端口
W->>W : 删除 X-Forwarded-For / X-Real-IP
else 对端不可信
W->>W : 忽略转发头，以对端为准
end
W->>R : 继续处理
R->>R : 用 ClientIP 重建 X-Real-IP / X-Forwarded-For
R->>B : 转发请求
```

**图表来源**
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

## 详细组件分析

### 可信代理信任链与解析算法
- 信任判定：仅当直连对端（r.RemoteAddr）本身是可信代理时，才采信转发头；否则一律以对端地址为准，转发头完全忽略。
- X-Forwarded-For 解析：从右向左扫描，跳过可信代理网段，第一个不可信地址即为真实客户端。即使链首被伪造也取不到。
- 回退策略：XFF 缺失或全部为可信代理/非法值时，回退到 X-Real-IP，但仍要求该地址不在可信网段内，防止客户端伪造 X-Real-IP 冒充可信代理网段内的地址。
- 本机回环信任：trustLocalProxy=true 时额外信任 127.0.0.0/8 与 ::1/128，对应“nginx/Tomcat 与本进程同机”的常见部署。

```mermaid
flowchart TD
Start(["进入 ClientIP"]) --> PeerCheck["解析对端 IP 并判断是否可信"]
PeerCheck --> |不可信| UsePeer["返回对端 IP忽略转发头"]
PeerCheck --> |可信| ReadXFF["读取 X-Forwarded-For"]
ReadXFF --> HasXFF{"存在且非空？"}
HasXFF --> |否| TryXRI["尝试 X-Real-IP需不可信"]
HasXFF --> |是| ScanRight["从右向左扫描 XFF"]
ScanRight --> Found{"找到不可信 IP？"}
Found --> |是| ReturnXFF["返回该 IP"]
Found --> |否| TryXRI
TryXRI --> XRIValid{"X-Real-IP 合法且不可信？"}
XRIValid --> |是| ReturnXRI["返回 X-Real-IP"]
XRIValid --> |否| UsePeer
UsePeer --> End(["结束"])
ReturnXFF --> End
ReturnXRI --> End
```

**图表来源**
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)

**章节来源**
- [internal/util/clientip.go:10-32](file://internal/util/clientip.go#L10-L32)
- [internal/util/clientip.go:44-99](file://internal/util/clientip.go#L44-L99)
- [internal/util/clientip.go:109-131](file://internal/util/clientip.go#L109-L131)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)

### RealIPMiddleware：RemoteAddr 改写与转发头清理
- 必须挂在中间件链最外层，确保 WAF 与所有以 IP 为判据的中间件在其下游。
- 解析完成后立即删除 X-Forwarded-For 与 X-Real-IP，避免下游二次解析导致同一请求在不同层得到不同 IP。
- 端口沿用原始对端的真实端口，保证下游（如 Coraza）能正确解析 REMOTE_PORT。

```mermaid
sequenceDiagram
participant M as "RealIPMiddleware"
participant P as "ClientIP"
participant H as "下游处理器"
M->>P : 调用 ClientIP(r)
alt 解析成功
P-->>M : 真实客户端 IP
M->>M : r.RemoteAddr = JoinHostPort(IP, 原端口)
M->>M : 删除 X-Forwarded-For / X-Real-IP
else 解析失败
M->>M : 保持原 RemoteAddr
end
M->>H : next.ServeHTTP(w, r)
```

**图表来源**
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)

**章节来源**
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)

### 反向代理转发头重建
- 使用 Rewrite 而非 Director，避免 Go 默认行为覆盖 X-Forwarded-For。
- 用解析后的真实客户端 IP 覆盖转发头，而不是把客户端自带的 XFF 原样往下传，阻断伪造传播。
- 若无法解析出客户端 IP，则删除 X-Forwarded-For，避免向后端泄露无效信息。

**章节来源**
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

### 配置与启动注入
- 配置项：trusted_proxies（CIDR 或单个 IP）、trust_local_proxy（缺省 true）。
- 启动时通过 SetTrustedProxies 注入全局解析器，之后只读使用。

**章节来源**
- [internal/config/config.go:70-81](file://internal/config/config.go#L70-L81)
- [internal/config/config.go:128-131](file://internal/config/config.go#L128-L131)
- [cmd/warden/main.go:90-100](file://cmd/warden/main.go#L90-L100)
- [internal/util/clientip.go:205-214](file://internal/util/clientip.go#L205-L214)

## 依赖关系分析
- 配置层：Config 提供 trusted_proxies 与 trust_local_proxy。
- 解析层：ClientIPResolver 负责可信代理匹配与 IP 规范化。
- 中间件层：RealIPMiddleware 负责 RemoteAddr 改写与转发头清理。
- 路由层：Router.ReverseProxy.Rewrite 负责下游转发头重建。

```mermaid
classDiagram
class Config {
+[]string TrustedProxies
+*bool TrustLocalProxy
+TrustLocalProxyEnabled() bool
}
class ClientIPResolver {
-[]net.IPNet trustedV4
-[]net.IPNet trustedV6
-map~string,bool~ trustedIP
-bool localProxy
-int entries
+NewClientIPResolver(trustedProxies, trustLocalProxy)
+Len() int
+Trusts(ip) bool
+ClientIP(req) string
}
class RealIPMiddleware {
+ServeHTTP(w, r)
}
class Router {
+newReverseProxy(target, al) http.Handler
}
Config --> ClientIPResolver : "初始化参数"
ClientIPResolver --> RealIPMiddleware : "被调用解析"
RealIPMiddleware --> Router : "下游转发头重建"
```

**图表来源**
- [internal/config/config.go:70-81](file://internal/config/config.go#L70-L81)
- [internal/util/clientip.go:34-42](file://internal/util/clientip.go#L34-L42)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

**章节来源**
- [internal/config/config.go:70-81](file://internal/config/config.go#L70-L81)
- [internal/util/clientip.go:34-42](file://internal/util/clientip.go#L34-L42)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/util/clientip.go:222-256](file://internal/util/clientip.go#L222-L256)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

## 性能考虑
- 热路径优化：每请求都要走 ClientIP，因此每个候选地址只解析一次（normalizeIPInto 同时给出规范化字符串与 net.IP），避免“解析→字符串→再解析”的往返。
- 连接复用：Router 使用共享 Transport，提高 MaxIdleConnsPerHost，减少连接抖动与 TIME_WAIT 问题。
- 建议：在高并发场景下，合理设置 IdleConnTimeout 与上游超时，避免连接池耗尽或频繁重建。

**章节来源**
- [internal/util/clientip.go:135-138](file://internal/util/clientip.go#L135-L138)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)

## 故障排查指南
- 现象：规则中的 REMOTE_ADDR 命中的是 nginx 的 127.0.0.1 而非真实客户端 IP。
  - 原因：RealIPMiddleware 未挂在 WAF 之前，或 trusted_proxies 未包含前置代理地址。
  - 处理：确保中间件在最外层，并将可信代理加入 trusted_proxies；同机部署可开启 trust_local_proxy。
- 现象：IPv6 客户端 IP 失真或限流桶异常。
  - 原因：RemoteAddr 拼接错误导致 SplitHostPort 失败。
  - 处理：确认 RealIPMiddleware 使用 JoinHostPort 生成 "[ip]:port"，测试用例覆盖了 IPv6 方括号场景。
- 现象：下游仍看到 X-Forwarded-For / X-Real-IP。
  - 原因：中间件未删除转发头或下游自行保留。
  - 处理：确认 RealIPMiddleware 已执行删除逻辑；Router 仅在 Rewrite 阶段重建转发头。
- 现象：容器环境对端地址被 docker-proxy 改写为 127.0.0.1。
  - 原因：trust_local_proxy 默认 true 会信任回环对端，导致失真。
  - 处理：显式关闭 trust_local_proxy，并精确配置 trusted_proxies。

**章节来源**
- [internal/util/realip_test.go:20-50](file://internal/util/realip_test.go#L20-L50)
- [internal/util/realip_test.go:76-102](file://internal/util/realip_test.go#L76-L102)
- [internal/util/clientip_test.go:21-47](file://internal/util/clientip_test.go#L21-L47)
- [internal/util/clientip_test.go:226-253](file://internal/util/clientip_test.go#L226-L253)

## 结论
RealIPMiddleware 与 ClientIPResolver 共同构建了“可信代理信任链 + 从右向左扫描 + 本机回环信任开关”的安全模型，既保证了在受控代理环境下准确还原真实客户端 IP，又有效防止了 X-Forwarded-For 与 X-Real-IP 的伪造攻击。结合 Router 的转发头重建，形成端到端的一致性与安全性保障。生产部署应严格配置 trusted_proxies，并根据网络拓扑决定是否启用 trust_local_proxy。

## 附录：部署配置示例
- 直连对外（无前置代理）
  - trusted_proxies：空
  - trust_local_proxy：false
  - 效果：完全忽略转发头，始终以对端为准，防止绕过限流与白名单。
- Nginx 前置（同机）
  - trusted_proxies：["127.0.0.1/32"]
  - trust_local_proxy：true（默认）
  - 效果：零配置即可取到真实 IP；Nginx 使用 $proxy_add_x_forwarded_for 追加真实地址。
- 多级负载均衡器
  - trusted_proxies：["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
  - trust_local_proxy：false
  - 效果：跳过所有可信代理网段，从右向左取首个不可信地址作为真实客户端 IP。
- 容器化部署（docker-proxy 改写对端）
  - trusted_proxies：精确列出可信代理 CIDR
  - trust_local_proxy：false
  - 效果：避免因回环信任导致的对端失真。

**章节来源**
- [internal/config/config.go:70-81](file://internal/config/config.go#L70-L81)
- [internal/util/clientip.go:44-99](file://internal/util/clientip.go#L44-L99)
- [internal/util/clientip.go:205-214](file://internal/util/clientip.go#L205-L214)
- [cmd/l04lab/main.go:107-130](file://cmd/l04lab/main.go#L107-L130)