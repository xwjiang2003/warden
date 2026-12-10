# Nginx 前置部署

<cite>
**本文引用的文件**   
- [README.md](file://README.md)
- [config.json](file://config.json)
- [docker-compose.yml](file://docker-compose.yml)
- [internal/util/clientip.go](file://internal/util/clientip.go)
- [internal/router/router.go](file://internal/router/router.go)
- [internal/admin/server.go](file://internal/admin/server.go)
- [internal/config/config.go](file://internal/config/config.go)
- [cmd/warden/tls_test.go](file://cmd/warden/tls_test.go)
- [internal/util/util.go](file://internal/util/util.go)
</cite>

## 目录
1. [引言](#引言)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能调优](#性能调优)
8. [故障排查](#故障排查)
9. [结论](#结论)

## 引言
本文面向使用 Nginx 作为 Warden（沃盾）前置反向代理的部署场景，给出可落地的最佳实践。重点覆盖：
- TLS 卸载与证书配置
- 请求头处理与 X-Forwarded-For 正确传递
- 超时、连接复用与 keepalive 优化
- 多实例负载均衡
- 安全加固与常见排错建议

Warden 本身支持在 Go 侧终止 TLS，但推荐由 Nginx 统一做 TLS 卸载，便于集中管理证书、协议版本与加密套件，并把 WAF 能力放在内网入口之后。

## 项目结构
与 Nginx 前置部署直接相关的代码集中在以下位置：
- 反向代理与上游连接池：`internal/router/router.go`
- 真实客户端 IP 解析与可信代理模型：`internal/util/clientip.go`
- 默认配置与 TLS 配置归一化：`config.json`、`internal/config/config.go`
- 管理后台对可信代理配置的校验：`internal/admin/server.go`
- 内置 TLS 行为与 ACME 测试用例：`cmd/warden/tls_test.go`
- README 中的 Nginx 方案 A 示例与部署说明：`README.md`
- Docker Compose 中关于真实客户端 IP 的拓扑说明：`docker-compose.yml`

```mermaid
graph TB
Client["客户端"] --> Nginx["Nginx<br/>TLS 卸载 / 反向代理"]
Nginx --> Warden["Warden :81<br/>CC 防护 / WAF / 限流"]
Warden --> Backend["业务后端<br/>Tomcat :8002"]
```

**图示来源** 
- [README.md:480-512](file://README.md#L480-L512)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)

**章节来源**
- [README.md:480-512](file://README.md#L480-L512)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)

## 核心组件
- Nginx 作为反向代理，负责：
  - TLS 卸载
  - 设置 `proxy_http_version 1.1` 与 `Connection ""` 以启用 keepalive
  - 注入 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`
  - 合理设置连接、读、写超时
- Warden 负责：
  - 基于可信代理解析真实客户端 IP
  - 转发给上游时重写 `X-Forwarded-For` 与 `X-Real-IP`，阻断伪造链传播
  - 共享上游连接池，避免频繁建连与端口耗尽

**章节来源**
- [README.md:480-512](file://README.md#L480-L512)
- [internal/util/clientip.go:10-32](file://internal/util/clientip.go#L10-L32)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

## 架构总览
Nginx 前置的典型链路如下：

```mermaid
sequenceDiagram
participant C as "客户端"
participant N as "Nginx"
participant W as "Warden : 81"
participant B as "业务后端 : 8002"
C->>N : HTTPS 请求
N->>N : TLS 卸载
N->>W : HTTP/1.1 + keepalive<br/>Host / X-Real-IP / XFF / XFP
W->>W : 解析真实客户端 IP<br/>可信代理从右往左跳过
W->>B : 重写 XFF / X-Real-IP<br/>复用连接池
B-->>W : 响应
W-->>N : 响应
N-->>C : HTTPS 响应
```

**图示来源** 
- [README.md:480-512](file://README.md#L480-L512)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

## 详细组件分析

### Nginx 反向代理关键配置要点
- 必须开启 HTTP/1.1 并清空 `Connection` 头，配合 upstream 的 `keepalive` 实现连接复用。
- 超时配置不应短于 Warden 的读/写超时，否则会出现大量上游提前关闭的错误。
- 请求头应注入 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`。
- 若希望 Nginx 侧也清理伪造值，可将 `X-Forwarded-For` 改为覆盖写 `$remote_addr`；Warden 仍会从右侧跳过可信代理，两者可同时使用。

**章节来源**
- [README.md:486-512](file://README.md#L486-L512)
- [README.md:524-528](file://README.md#L524-L528)

### X-Forwarded-For 的正确传递与 IP 识别
- Warden 的安全模型要求：只有直连对端是可信代理时才采信转发头；否则一律以对端地址为准。
- 解析顺序：
  1. 优先从 `X-Forwarded-For` 从右往左扫描，跳过可信代理，取第一个不可信地址。
  2. 若 `X-Forwarded-For` 缺失或不可用，回退到 `X-Real-IP`，但仍要求该地址不可信。
  3. 最终都不可用时，使用 TCP 对端地址。
- 转发给上游时，Warden 会用解析后的真实客户端 IP 覆盖 `X-Forwarded-For` 与 `X-Real-IP`，防止伪造链继续向后传播。

```mermaid
flowchart TD
Start(["进入 Warden"]) --> CheckPeer["检查直连对端是否可信"]
CheckPeer --> |否| UsePeer["使用 TCP 对端地址"]
CheckPeer --> |是| TryXFF["尝试解析 X-Forwarded-For"]
TryXFF --> XFFValid{"找到不可信地址?"}
XFFValid --> |是| UseXFF["使用该地址"]
XFFValid --> |否| TryXRI["尝试 X-Real-IP"]
TryXRI --> XRIValid{"地址不可信?"}
XRIValid --> |是| UseXRI["使用该地址"]
XRIValid --> |否| UsePeer
UseXFF --> Forward["转发给上游时重写 XFF/X-Real-IP"]
UseXRI --> Forward
UsePeer --> Forward
Forward --> End(["完成"])
```

**图示来源** 
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/router/router.go:110-120](file://internal/router/router.go#L110-L120)

**章节来源**
- [internal/util/clientip.go:10-32](file://internal/util/clientip.go#L10-L32)
- [internal/util/clientip.go:138-161](file://internal/util/clientip.go#L138-L161)
- [internal/router/router.go:92-120](file://internal/router/router.go#L92-L120)

### Keepalive 与连接复用
- Nginx 侧：
  - upstream 中配置 `keepalive` 数量，保持与 Warden 的连接复用。
  - 必须设置 `proxy_http_version 1.1` 与 `proxy_set_header Connection ""`。
- Warden 侧：
  - 所有反向代理共享一个 `http.Transport`，提高空闲连接数，避免 Windows 临时端口耗尽。
  - 空闲连接回收时间早于上游（如 Tomcat）的连接超时，避免复用已被上游关闭的连接。
  - Dialer 层开启 TCP KeepAlive，减少握手开销。

```mermaid
classDiagram
class NginxUpstream {
+keepalive 数量
+proxy_http_version 1.1
+Connection 空
}
class WardenTransport {
+MaxIdleConns
+MaxIdleConnsPerHost
+IdleConnTimeout
+DialContext KeepAlive
}
NginxUpstream --> WardenTransport : "长连接复用"
```

**图示来源** 
- [README.md:486-512](file://README.md#L486-L512)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)

**章节来源**
- [README.md:486-512](file://README.md#L486-L512)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)

### TLS 与证书配置
Warden 支持两种 TLS 模式：
- 手动证书：提供 `cert_file` 与 `key_file`，监听 443。
- ACME 自动证书：通过 Let's Encrypt 申请与续期，需要 80 端口用于 HTTP-01 校验。

注意事项：
- 若使用 Nginx 前置（方案 A），不建议同时启用 ACME，因为 80 端口通常被 Nginx 占用。
- 证书续期缓存目录需持久化（Docker 场景放入 data 卷）。
- 最低 TLS 版本为 1.2；WAF、CC、限流等能力不受影响。

**章节来源**
- [README.md:610-651](file://README.md#L610-L651)
- [internal/config/config.go:111-126](file://internal/config/config.go#L111-L126)
- [cmd/warden/tls_test.go:104-149](file://cmd/warden/tls_test.go#L104-L149)
- [cmd/warden/tls_test.go:151-239](file://cmd/warden/tls_test.go#L151-L239)

### 负载均衡与多实例
- 当存在多个 Warden 实例时，可在 Nginx 的 upstream 中列出多个 server，按权重或轮询分发。
- 每个 Warden 实例独立维护 CC、限流、可信 IP 等状态；如需全局一致，建议使用外部存储后端（MySQL/PostgreSQL）。
- 多站点路由也可在 Warden 内部按 Host 区分，未命中走默认 backend。

**章节来源**
- [README.md:555-566](file://README.md#L555-L566)
- [internal/router/router.go:42-67](file://internal/router/router.go#L42-L67)

### 超时与错误处理
- Nginx 的 `proxy_connect_timeout`、`proxy_read_timeout`、`proxy_send_timeout` 应与 Warden 的 `read_timeout_sec`、`write_timeout_sec` 对齐，避免上游提前关闭。
- Warden 在被拦截或限速时返回明确的状态码，而不是静默断连，让 Nginx 走正常错误路径，避免连接重建风暴。

**章节来源**
- [README.md:486-512](file://README.md#L486-L512)
- [internal/util/util.go:39-67](file://internal/util/util.go#L39-L67)

## 依赖关系分析
Nginx 与 Warden 的关键依赖关系如下：
- Nginx 依赖 Warden 提供的 HTTP 服务，并通过 keepalive 复用连接。
- Warden 依赖上游业务后端，共享连接池并控制空闲超时。
- 真实客户端 IP 解析依赖可信代理配置，管理后台保存前会校验非法条目。

```mermaid
graph LR
Nginx["Nginx"] --> Warden["Warden"]
Warden --> Upstream["业务后端"]
Warden --> Config["配置与可信代理"]
Admin["管理后台"] --> Config
```

**图示来源** 
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)
- [internal/admin/server.go:375-383](file://internal/admin/server.go#L375-L383)

**章节来源**
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)
- [internal/admin/server.go:375-383](file://internal/admin/server.go#L375-L383)

## 性能调优
- Nginx：
  - 开启 `keepalive`，合理设置连接数。
  - 超时与 Warden 对齐，避免频繁重试。
- Warden：
  - 调整 `read_timeout_sec`、`write_timeout_sec`、`idle_timeout_sec`。
  - 根据流量规模调整 `conn_limit.max_conns_per_sec` 与 `burst`。
  - 上游连接池的 `IdleConnTimeout` 要早于上游回收时间，避免连接抖动。
- 存储：
  - SQLite 使用 WAL 与忙重试，多连接并发写不丢数据。
  - 企业多实例可选 MySQL/PostgreSQL。

**章节来源**
- [config.json:1-127](file://config.json#L1-L127)
- [internal/router/router.go:18-34](file://internal/router/router.go#L18-L34)
- [README.md:222-243](file://README.md#L222-L243)

## 故障排查
常见问题与建议：
- 日志中出现大量 nginx 的 IP：确认 `trusted_proxies` 是否正确填写跨机部署的 Nginx 地址。
- 容器部署下真实 IP 失真：参考 docker-compose 注释，选择 host 网络、nginx 前置或外部 nginx 前置。
- 管理后台保存配置失败：检查 `trusted_proxies` 是否为合法 CIDR 或单个 IP，避免全网段。
- TLS 启动失败：手动证书需同时提供 cert 与 key；ACME 需确保 80 端口未被占用且域名已解析。

**章节来源**
- [README.md:597-608](file://README.md#L597-L608)
- [internal/admin/server.go:375-383](file://internal/admin/server.go#L375-L383)
- [cmd/warden/tls_test.go:140-149](file://cmd/warden/tls_test.go#L140-L149)

## 结论
Nginx 前置部署 Warden 的核心在于：
- 正确的 TLS 卸载与证书管理
- 严格的请求头处理与 X-Forwarded-For 传递
- 合理的超时与 keepalive 配置
- 清晰的可信代理模型与多实例负载均衡
- 结合 Warden 的 CC 防护、WAF 与限流能力，构建高可用、高性能的入口防护层