# HTTPS/TLS 配置

<cite>
**本文引用的文件**   
- [cmd/warden/main.go](file://cmd/warden/main.go)
- [internal/config/config.go](file://internal/config/config.go)
- [cmd/warden/tls_test.go](file://cmd/warden/tls_test.go)
- [internal/config/tls_test.go](file://internal/config/tls_test.go)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能与安全建议](#性能与安全建议)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)

## 简介

本指南围绕项目的 HTTPS 与 TLS 能力，说明如何启用安全监听、手动证书部署、ACME 自动证书申请与续期、TLS 协议版本与加密套件策略，以及证书热更新机制。文档同时给出常见错误的排查思路，并明确当前实现的能力边界：例如客户端证书验证、证书链加载方式、证书过期监控告警等在当前代码中未直接提供，需要结合外部工具或反向代理补充。

## 项目结构

HTTPS/TLS 相关逻辑主要分布在入口启动流程与配置模块中：

- 入口程序负责解析配置、创建 HTTP 服务器、根据 TLS 配置选择纯 HTTP、手动证书或 ACME 模式。
- 配置模块定义 TLS 配置结构、默认值归一化、以及是否启用 TLS 的判断方法。
- 测试文件覆盖纯 HTTP、手动证书、ACME 校验端口跳转、证书缓存目录创建等关键路径。

```mermaid
graph TB
A["入口程序<br/>cmd/warden/main.go"] --> B["HTTP 服务器<br/>net/http.Server"]
A --> C["TLS 配置模型<br/>internal/config/config.go"]
A --> D["ACME 管理器<br/>autocert.Manager"]
A --> E["手动证书<br/>cert_file + key_file"]
B --> F["TLS 监听 :443"]
D --> G["HTTP-01 校验监听<br/>http_listen"]
E --> F
G --> H["Let's Encrypt 预演或正式环境"]
```

**图表来源**   
- [cmd/warden/main.go:305-371](file://cmd/warden/main.go#L305-L371)
- [internal/config/config.go:83-126](file://internal/config/config.go#L83-L126)

**章节来源**   
- [cmd/warden/main.go:39-270](file://cmd/warden/main.go#L39-L270)
- [internal/config/config.go:42-126](file://internal/config/config.go#L42-L126)

## 核心组件

### TLS 配置模型

TLS 配置位于顶层配置的 `tls` 字段中，支持两种启用方式：

| 配置项 | 含义 | 默认行为 | 注意事项 |
|---|---|---|---|
| `enabled` | 是否启用 TLS | 关闭 | 关闭时保持纯 HTTP，兼容既有部署 |
| `cert_file` | 手动证书 PEM 文件路径 | 无 | 必须与 `key_file` 同时提供 |
| `key_file` | 私钥 PEM 文件路径 | 无 | 相对路径相对于可执行目录 |
| `acme` | 是否启用 ACME 自动证书 | 无 | 开启后需配置域名列表 |
| `acme_domains` | 申请证书的域名 | 无 | 至少一个，且需解析到本机 |
| `acme_email` | ACME 账户邮箱 | 无 | 用于续期通知 |
| `acme_dir` | 证书缓存目录 | `data/acme` | Docker 部署应持久化该目录 |
| `acme_staging` | 使用 Let's Encrypt 预演环境 | 关闭 | 正式部署务必关闭 |
| `http_listen` | ACME HTTP-01 校验监听地址 | `:80` | 仅在 ACME 模式启用 |

配置在加载时会进行归一化：若未设置 `http_listen`，则默认为 `:80`；若未设置 `acme_dir`，则默认为 `data/acme`；当 `enabled=true` 但只提供了证书或私钥之一时，保留原值并在启动阶段报错，从而给出更明确的错误提示。

**章节来源**   
- [internal/config/config.go:83-126](file://internal/config/config.go#L83-L126)
- [internal/config/tls_test.go:5-17](file://internal/config/tls_test.go#L5-L17)
- [internal/config/tls_test.go:19-40](file://internal/config/tls_test.go#L19-L40)
- [internal/config/tls_test.go:42-55](file://internal/config/tls_test.go#L42-L55)

### 启动流程中的 TLS 分支

入口程序在启动 HTTP 服务器前，会根据 `tls.enabled` 决定监听方式：

- 未启用 TLS：调用普通 `Serve`，保持纯 HTTP。
- 启用 ACME：创建 `autocert.Manager`，设置域名白名单、证书缓存目录、可选邮箱和预演环境；另起协程监听 `http_listen` 处理 HTTP-01 校验与非 challenge 请求的 HTTPS 跳转；主监听走 `ServeTLS`，并通过 `GetCertificate` 动态获取证书。
- 手动证书：校验 `cert_file` 与 `key_file` 必须同时存在；相对路径会转换为相对于可执行目录的绝对路径；随后以 `ServeTLS` 加载证书和私钥。

```mermaid
flowchart TD
Start(["服务启动"]) --> CheckEnabled{"tls.enabled 是否为真"}
CheckEnabled --> |否| PlainHTTP["普通 Serve<br/>纯 HTTP"]
CheckEnabled --> |是| CheckACME{"acme 是否为真"}
CheckACME --> |是| ACME["创建 autocert.Manager<br/>准备 http_listen 与证书缓存"]
ACME --> ValidateDomains{"acme_domains 是否为空"}
ValidateDomains --> |为空| ErrorACME["返回错误：至少需要一个域名"]
ValidateDomains --> |非空| StartACME["启动 HTTP-01 校验监听<br/>主监听走 ServeTLS"]
CheckACME --> |否| ManualCert{"cert_file 与 key_file 是否齐全"}
ManualCert --> |不齐全| ErrorManual["返回错误：需同时提供证书与私钥"]
ManualCert --> |齐全| StartManual["加载证书与私钥<br/>ServeTLS"]
```

**图表来源**   
- [cmd/warden/main.go:305-371](file://cmd/warden/main.go#L305-L371)

**章节来源**   
- [cmd/warden/main.go:305-371](file://cmd/warden/main.go#L305-L371)
- [cmd/warden/tls_test.go:76-102](file://cmd/warden/tls_test.go#L76-L102)
- [cmd/warden/tls_test.go:104-149](file://cmd/warden/tls_test.go#L104-L149)
- [cmd/warden/tls_test.go:151-160](file://cmd/warden/tls_test.go#L151-L160)
- [cmd/warden/tls_test.go:162-239](file://cmd/warden/tls_test.go#L162-L239)

## 架构总览

下图展示 TLS 相关组件之间的交互关系：入口程序读取配置，创建 HTTP 服务器，并根据配置选择 ACME 或手动证书模式；ACME 模式下额外启动 HTTP-01 校验监听，并与 Let's Encrypt 通信；手动证书模式直接加载本地证书与私钥。

```mermaid
graph TB
Main["入口程序<br/>cmd/warden/main.go"] --> Config["TLS 配置<br/>internal/config/config.go"]
Main --> Server["HTTP 服务器<br/>net/http.Server"]
Main --> ACME["ACME 管理器<br/>autocert.Manager"]
Main --> Cert["手动证书<br/>PEM 文件"]
ACME --> LE["Let's Encrypt<br/>预演或正式环境"]
Server --> ListenTLS["TLS 监听 :443"]
ACME --> ListenHTTP["HTTP-01 监听 :80"]
```

**图表来源**   
- [cmd/warden/main.go:305-371](file://cmd/warden/main.go#L305-L371)
- [internal/config/config.go:83-126](file://internal/config/config.go#L83-L126)

## 详细组件分析

### 手动证书配置

手动证书模式要求同时提供证书文件和私钥文件。配置中的路径可以是相对路径，启动时会被转换为相对于可执行目录的绝对路径。若只配置了证书或只配置了私钥，启动会失败并提示需要同时提供两者。

证书文件格式方面，当前实现通过标准库加载 PEM 格式的证书与私钥。测试用例展示了自签证书的生成方式，包括证书块与私钥块的编码格式。对于证书链，Go 标准库通常接受包含多个证书的 PEM 文件作为证书链，但当前代码并未显式解析中间证书链，因此建议将完整链放入证书文件中，或由前置反向代理完成链拼接。

私钥保护方面，配置文件本身在保存时会设置为仅属主可读权限，避免明文敏感信息被其他用户读取。证书与私钥文件应由操作系统级权限控制，建议仅允许运行进程的用户访问。

```mermaid
sequenceDiagram
participant User as "运维人员"
participant Config as "配置模块"
participant Main as "入口程序"
participant Server as "HTTP 服务器"
User->>Config : 设置 enabled=true、cert_file、key_file
Config->>Main : 归一化默认值
Main->>Server : 构建 TLS 配置并启动 ServeTLS
Server-->>User : 提供 HTTPS 服务
```

**图表来源**   
- [cmd/warden/main.go:359-371](file://cmd/warden/main.go#L359-L371)
- [internal/config/config.go:111-126](file://internal/config/config.go#L111-L126)

**章节来源**   
- [cmd/warden/main.go:359-371](file://cmd/warden/main.go#L359-L371)
- [internal/config/config.go:111-126](file://internal/config/config.go#L111-L126)
- [cmd/warden/tls_test.go:104-149](file://cmd/warden/tls_test.go#L104-L149)

### ACME 自动证书申请与续期

ACME 模式通过 `autocert.Manager` 自动向 CA 申请证书并管理续期。启动时：

1. 校验 `acme_domains` 不能为空。
2. 创建证书缓存目录，默认值为 `data/acme`，Docker 部署时应将该目录持久化。
3. 配置域名白名单、邮箱、缓存目录。
4. 若启用 `acme_staging`，则使用 Let's Encrypt 预演环境，避免消耗正式配额。
5. 启动独立的 HTTP-01 校验监听，默认 `:80`，用于 CA 验证域名所有权。
6. 主监听走 `ServeTLS`，并通过 `GetCertificate` 动态获取证书，从而实现证书热更新。

```mermaid
sequenceDiagram
participant Main as "入口程序"
participant Manager as "autocert.Manager"
participant HTTP as "HTTP-01 监听"
participant CA as "Let's Encrypt"
participant Client as "客户端"
Main->>Manager : 初始化域名、邮箱、缓存目录
Main->>HTTP : 启动 HTTP-01 校验
HTTP->>CA : 响应域名验证挑战
CA->>Manager : 下发证书
Manager->>Main : GetCertificate 返回证书
Client->>Main : 发起 HTTPS 请求
Main->>Manager : 获取最新证书
Manager-->>Client : 返回证书并完成握手
```

**图表来源**   
- [cmd/warden/main.go:318-356](file://cmd/warden/main.go#L318-L356)

**章节来源**   
- [cmd/warden/main.go:318-356](file://cmd/warden/main.go#L318-L356)
- [cmd/warden/tls_test.go:162-239](file://cmd/warden/tls_test.go#L162-L239)

### TLS 协议版本与加密套件

当前实现强制最低 TLS 版本为 1.2，适用于 ACME 模式和手动证书模式。这意味着 TLS 1.0 与 TLS 1.1 将被拒绝，符合现代安全基线。

加密套件方面，当前代码未显式设置 `CipherSuites`，因此使用 Go 标准库的默认套件集合。默认套件通常已排除已知弱套件，但仍建议在生产环境中根据业务兼容性评估是否需要进一步收紧。若需要自定义套件，可在 `TLSConfig` 中设置 `CipherSuites` 字段。

**章节来源**   
- [cmd/warden/main.go:340-343](file://cmd/warden/main.go#L340-L343)
- [cmd/warden/main.go:370-371](file://cmd/warden/main.go#L370-L371)

### 证书热更新机制

ACME 模式下的证书热更新由 `autocert.Manager` 与 `GetCertificate` 共同实现：

- 证书首次申请成功后写入缓存目录。
- 每次 TLS 握手时，`GetCertificate` 会从缓存或 CA 拉取最新证书。
- 证书续期由 `autocert.Manager` 内部调度，无需重启服务。
- 证书缓存目录需持久化，否则重启后可能重新申请证书。

手动证书模式下，证书变更需要重启服务才能生效，因为证书在启动时一次性加载。

```mermaid
stateDiagram-v2
[*] --> 空闲
空闲 --> 申请中 : "首次连接或证书缺失"
申请中 --> 已缓存 : "CA 下发成功"
申请中 --> 失败 : "网络或域名校验失败"
已缓存 --> 续期中 : "接近过期"
续期中 --> 已缓存 : "续期成功"
续期中 --> 失败 : "续期失败"
失败 --> 申请中 : "重试"
已缓存 --> [*] : "服务停止"
```

**图表来源**   
- [cmd/warden/main.go:318-356](file://cmd/warden/main.go#L318-L356)

**章节来源**   
- [cmd/warden/main.go:318-356](file://cmd/warden/main.go#L318-L356)

### 客户端证书验证

当前代码未实现客户端证书验证（mTLS）。若需要双向认证，建议在反向代理层（如 Nginx、Apache）或网关层完成客户端证书校验，再将可信请求转发给本服务。

**章节来源**   
- [cmd/warden/main.go:305-371](file://cmd/warden/main.go#L305-L371)
- [internal/config/config.go:83-126](file://internal/config/config.go#L83-L126)

### 证书过期监控与告警

当前代码未内置证书过期监控与告警逻辑。建议通过以下方式补充：

- 定期查询证书有效期，例如通过系统任务或监控脚本。
- 将证书到期时间暴露为指标，接入 Prometheus 等监控系统。
- 配置告警规则，在证书即将过期时发送邮件、钉钉、企业微信或飞书通知。
- 若使用 ACME 模式，确保 `acme_email` 正确配置，以便接收 CA 的续期通知。

**章节来源**   
- [internal/config/config.go:99-105](file://internal/config/config.go#L99-L105)

## 依赖关系分析

TLS 功能依赖以下组件：

- 配置模块提供 TLS 配置结构与默认值。
- 入口程序负责组合配置与 HTTP 服务器。
- ACME 模式依赖 `golang.org/x/crypto/acme` 与 `autocert`。
- 手动证书模式依赖标准库的 `crypto/tls` 与文件系统权限。

```mermaid
graph LR
Config["配置模块<br/>internal/config/config.go"] --> Main["入口程序<br/>cmd/warden/main.go"]
Main --> HTTP["net/http.Server"]
Main --> ACME["golang.org/x/crypto/acme"]
Main --> Autocert["autocert"]
Main --> TLS["crypto/tls"]
```

**图表来源**   
- [cmd/warden/main.go:1-37](file://cmd/warden/main.go#L1-L37)
- [internal/config/config.go:1-12](file://internal/config/config.go#L1-L12)

**章节来源**   
- [cmd/warden/main.go:1-37](file://cmd/warden/main.go#L1-L37)
- [internal/config/config.go:1-12](file://internal/config/config.go#L1-L12)

## 性能与安全建议

### 性能建议

- ACME 模式下，证书缓存目录应放在持久化卷上，避免频繁重新申请证书。
- 限制 HTTP-01 校验端口的访问范围，仅允许 CA 访问。
- 合理设置超时参数，防止慢速攻击占用连接资源。
- 手动证书模式适合证书稳定、变更频率低的场景；ACME 模式适合多域名、频繁变更的场景。

### 安全建议

- 强制最低 TLS 版本为 1.2，避免使用过时协议。
- 谨慎配置加密套件，优先使用强算法套件。
- 私钥文件与配置文件应设置最小权限，仅允许运行用户访问。
- ACME 预演环境仅用于测试，正式部署务必关闭。
- 域名必须解析到本机，否则 HTTP-01 校验会失败。
- 若需要客户端证书验证，请在反向代理层实现。

[本节为通用指导，不直接分析具体文件]

## 故障排查指南

### 常见问题与解决方法

| 问题现象 | 可能原因 | 排查方向 |
|---|---|---|
| 启动时报错缺少证书或私钥 | 只配置了 `cert_file` 或 `key_file` 之一 | 同时提供证书与私钥 |
| ACME 模式启动失败 | `acme_domains` 为空 | 至少配置一个域名 |
| HTTP-01 校验失败 | 域名未解析到本机或端口被占用 | 检查 DNS 与 `http_listen` 端口 |
| 证书缓存目录不存在 | 未持久化 `acme_dir` | 将 `data/acme` 挂载到持久卷 |
| HTTPS 握手失败 | 证书链不完整或客户端信任链缺失 | 确保证书文件包含完整链，或调整客户端信任配置 |
| 证书未自动续期 | 缓存目录不可写或网络无法访问 CA | 检查目录权限与网络连通性 |
| 客户端证书验证失败 | 未启用 mTLS | 在反向代理层配置客户端证书校验 |

**章节来源**   
- [cmd/warden/main.go:318-371](file://cmd/warden/main.go#L318-L371)
- [cmd/warden/tls_test.go:140-160](file://cmd/warden/tls_test.go#L140-L160)
- [cmd/warden/tls_test.go:162-239](file://cmd/warden/tls_test.go#L162-L239)

## 结论

本项目提供了完整的 HTTPS 与 TLS 基础能力，支持手动证书与 ACME 自动证书两种模式，并强制最低 TLS 版本为 1.2。ACME 模式通过 `autocert.Manager` 实现证书申请、缓存与热更新，适合自动化运维场景。手动证书模式简单直接，适合证书稳定的部署。

对于客户端证书验证、证书链显式解析、证书过期监控告警等功能，当前代码未直接实现，建议结合反向代理、监控系统与外部脚本补充。生产环境应重点关注私钥保护、加密套件策略、域名解析与端口开放，以及证书缓存目录的持久化与权限控制。

[本节为总结性内容，不直接分析具体文件]