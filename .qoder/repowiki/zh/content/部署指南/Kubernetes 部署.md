# Kubernetes 部署

<cite>
**本文引用的文件**   
- [Dockerfile](file://Dockerfile)
- [config.json](file://config.json)
- [docker-compose.yml](file://docker-compose.yml)
- [main.go](file://cmd/warden/main.go)
- [config.go](file://internal/config/config.go)
- [holder.go](file://internal/config/holder.go)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能与扩缩容](#性能与扩缩容)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录：Kubernetes 资源清单](#附录kubernetes-资源清单)

## 简介
本指南面向在 Kubernetes 环境中部署 Warden（沃盾）的运维与平台工程师。文档基于仓库中的容器镜像构建方式、默认配置、启动流程与持久化策略，给出可直接落地的 Deployment、Service、ConfigMap、Secret、Ingress、StatefulSet、HPA 等资源设计思路与注意事项，并说明监控与日志采集集成要点。

Warden 是一个 Go 编写的 Web 应用防火墙与访问控制网关，提供限流、CC 防护、IP 归属检测、审计日志、管理后台等能力；默认监听业务端口与管理端口，支持 SQLite 或 MySQL/PostgreSQL 存储后端，支持 ACME 自动证书或手动证书。

## 项目结构
- 容器镜像通过多阶段构建生成，运行阶段使用非 root 用户，暴露业务端口与管理端口，并提供健康检查端点。
- 默认配置文件包含监听地址、上游后端、规则路径、日志轮转、限流与 CC 防护、管理员账号等关键参数。
- Compose 示例展示了卷挂载、环境变量、健康检查与可选数据库后端的编排方式，可作为 K8s 持久化与配置注入的参考。

```mermaid
graph TB
A["Dockerfile<br/>多阶段构建"] --> B["镜像层<br/>二进制 + 配置 + 规则 + 数据"]
C["config.json<br/>运行时配置"] --> D["Pod 内 /app/config.json"]
E["docker-compose.yml<br/>卷与环境变量"] --> F["K8s ConfigMap/Secret/Volume"]
G["cmd/warden/main.go<br/>启动与监听"] --> H["HTTP Server<br/>:81 业务 / :9090 管理"]
I["internal/config/config.go<br/>配置模型与默认值"] --> G
```

**图示来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)
- [config.json:1-127](file://config.json#L1-L127)
- [docker-compose.yml:28-72](file://docker-compose.yml#L28-L72)
- [main.go:39-270](file://cmd/warden/main.go#L39-L270)
- [config.go:42-109](file://internal/config/config.go#L42-L109)

**章节来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)
- [config.json:1-127](file://config.json#L1-L127)
- [docker-compose.yml:28-72](file://docker-compose.yml#L28-L72)

## 核心组件
- 入口程序负责加载配置、初始化日志与规则引擎、启动 HTTP 服务、处理 TLS/ACME、注册健康检查端点，并在优雅关闭时刷新日志。
- 配置系统提供强类型结构体、默认值归一化、随机密钥生成与持久化，支持热更新快照。
- 容器镜像定义工作目录、非 root 用户、健康检查、环境变量与端口暴露。

```mermaid
classDiagram
class Config {
+string Listen
+string Backend
+string RulesFile
+AccessLogRotateConfig AccessLogRotate
+RateLimitConfig RateLimit
+CCDefenseConfig CCDefense
+AdminConfig Admin
+TLSConfig TLS
+StoreConfig Store
+EnabledTLS() bool
}
class Holder {
+Load() *Config
+Store(*Config) void
+Clone(*Config) *Config
}
class Main {
+main() void
+startServer(srv, ln, cfg, exeDir) error
}
Main --> Config : "加载/使用"
Main --> Holder : "并发只读快照"
```

**图示来源**
- [config.go:42-109](file://internal/config/config.go#L42-L109)
- [holder.go:8-42](file://internal/config/holder.go#L8-L42)
- [main.go:39-270](file://cmd/warden/main.go#L39-L270)

**章节来源**
- [main.go:39-270](file://cmd/warden/main.go#L39-L270)
- [config.go:42-109](file://internal/config/config.go#L42-L109)
- [holder.go:8-42](file://internal/config/holder.go#L8-L42)

## 架构总览
Warden 以单进程 HTTP 服务形式运行，对外暴露业务端口（默认 :81）与管理端口（默认 :9090）。可通过 Ingress 将外部流量转发到 Service，由 Service 负载均衡到多个 Pod。若启用 TLS，可在 Ingress 终止 TLS，或在 Pod 内通过 ACME/手动证书完成 TLS 终止。

```mermaid
graph TB
Client["客户端"] --> Ingress["Ingress<br/>TLS 终止/路由"]
Ingress --> SVC["Service<br/>ClusterIP"]
SVC --> POD1["Pod 1<br/>:81 业务 / :9090 管理"]
SVC --> POD2["Pod 2<br/>:81 业务 / :9090 管理"]
POD1 --> STORE["存储后端<br/>SQLite/MySQL/PG"]
POD2 --> STORE
POD1 --> LOGS["日志卷<br/>logs/rules/data"]
POD2 --> LOGS
```

**图示来源**
- [main.go:209-270](file://cmd/warden/main.go#L209-L270)
- [config.go:42-109](file://internal/config/config.go#L42-L109)
- [docker-compose.yml:47-72](file://docker-compose.yml#L47-L72)

## 详细组件分析

### 启动与监听流程
- 解析命令行参数，确定可执行目录与工作目录。
- 从 JSON 配置加载配置，按驱动选择 SQLite 或 MySQL/PostgreSQL，必要时二次加载覆盖。
- 初始化审计日志、攻击日志、WAF 引擎、限流与 CC 防护中间件、管理后台服务器。
- 注册健康检查端点，创建连接限制监听器，启动 HTTP 服务；根据 TLS 配置选择纯 HTTP、ACME 或手动证书模式。
- 优雅关闭时等待在途请求结束，刷新攻击与审计日志。

```mermaid
sequenceDiagram
participant OS as "操作系统"
participant Main as "main()"
participant Store as "store.Load"
participant WAF as "waf.LoadOrBuildEngine"
participant Admin as "admin.NewServer"
participant HTTP as "http.Server"
OS->>Main : 启动进程
Main->>Store : 加载配置(含存储驱动)
Store-->>Main : 返回配置对象
Main->>WAF : 初始化规则引擎
Main->>Admin : 启动管理后台
Main->>HTTP : 注册 /healthz 与业务路由
HTTP-->>OS : 监听端口( : 81/ : 443)
Note over Main,HTTP : 根据 TLS 配置选择 Serve/ServeTLS/ACME
```

**图示来源**
- [main.go:39-270](file://cmd/warden/main.go#L39-L270)
- [config.go:42-109](file://internal/config/config.go#L42-L109)

**章节来源**
- [main.go:39-270](file://cmd/warden/main.go#L39-L270)

### 配置系统与热更新
- 配置结构体集中定义所有运行时参数，包括监听、上游、规则、日志、限流、CC 防护、管理员、TLS、存储等。
- 启动时进行默认值归一化与安全校验，生成随机挑战签名密钥并持久化。
- 使用 Holder 保存当前生效配置，支持原子替换与深拷贝，保证并发读取安全。

```mermaid
flowchart TD
Start(["应用启动"]) --> LoadCfg["读取 config.json"]
LoadCfg --> Normalize["ApplyDefaults 与 Normalize"]
Normalize --> KeyGen{"挑战密钥缺失?"}
KeyGen --> |是| GenKey["生成随机密钥并持久化"]
KeyGen --> |否| SkipKey["跳过"]
GenKey --> BuildHolder["创建 Holder(只读快照)"]
SkipKey --> BuildHolder
BuildHolder --> Ready(["服务就绪"])
```

**图示来源**
- [config.go:557-624](file://internal/config/config.go#L557-L624)
- [holder.go:8-42](file://internal/config/holder.go#L8-L42)

**章节来源**
- [config.go:42-109](file://internal/config/config.go#L42-L109)
- [config.go:557-624](file://internal/config/config.go#L557-L624)
- [holder.go:8-42](file://internal/config/holder.go#L8-L42)

### 容器镜像与健康检查
- 多阶段构建：构建阶段编译二进制，运行阶段仅包含运行时依赖与非 root 用户。
- 暴露端口：业务端口与管理端口。
- 健康检查：探测 /healthz，用于 K8s Liveness/Readiness。
- 环境变量：如 TZ、WARDEN_PPROF 等。

```mermaid
flowchart TD
Build["golang 构建阶段"] --> Bin["输出二进制"]
Run["alpine 运行阶段"] --> Files["复制二进制/配置/规则/数据"]
Files --> Expose["EXPOSE 81/9090"]
Expose --> Health["HEALTHCHECK /healthz"]
Health --> Ready["Pod 健康"]
```

**图示来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)

**章节来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)

### 持久化与存储后端
- 默认使用 SQLite，单文件存储，适合单机或小规模部署。
- 企业级或多实例场景可选 MySQL/PostgreSQL，首次启动会自动建表并从配置与规则迁移。
- 卷挂载建议：配置、规则、数据、日志分别持久化，避免升级丢失。

```mermaid
flowchart TD
Init(["首次启动"]) --> CheckDriver{"存储驱动"}
CheckDriver --> |sqlite| UseSQLite["使用 data/warden.db"]
CheckDriver --> |mysql/postgres| ConnectDB["连接远端数据库"]
UseSQLite --> Migrate["迁移配置与规则"]
ConnectDB --> Migrate
Migrate --> Running(["正常运行"])
```

**图示来源**
- [main.go:59-85](file://cmd/warden/main.go#L59-L85)
- [config.go:31-40](file://internal/config/config.go#L31-L40)
- [docker-compose.yml:74-121](file://docker-compose.yml#L74-L121)

**章节来源**
- [main.go:59-85](file://cmd/warden/main.go#L59-L85)
- [config.go:31-40](file://internal/config/config.go#L31-L40)
- [docker-compose.yml:74-121](file://docker-compose.yml#L74-L121)

### TLS 与 Ingress 集成
- 支持两种 TLS 模式：手动证书（cert_file/key_file）与 ACME 自动证书（acme=true，域名需解析到本机）。
- ACME 模式下会额外监听 HTTP-01 校验端口，并将非校验请求 301 跳转到 HTTPS。
- 在 Kubernetes 中，推荐在 Ingress 终止 TLS，将明文流量转发到 Service；如需端到端加密，可在 Pod 内启用 TLS。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Ingress as "Ingress(TLS 终止)"
participant SVC as "Service"
participant Pod as "Warden Pod"
Client->>Ingress : HTTPS 请求
Ingress->>SVC : 转发(HTTP/TCP)
SVC->>Pod : 转发到 : 81 或 : 443
Pod-->>Client : 响应
Note over Ingress,Pod : 可根据策略选择 Ingress 终止或 Pod 内 TLS
```

**图示来源**
- [main.go:305-372](file://cmd/warden/main.go#L305-L372)
- [config.go:83-109](file://internal/config/config.go#L83-L109)

**章节来源**
- [main.go:305-372](file://cmd/warden/main.go#L305-L372)
- [config.go:83-109](file://internal/config/config.go#L83-L109)

## 依赖关系分析
- main.go 依赖 internal/config、internal/store、internal/waf、internal/admin、internal/proxy 等模块。
- 配置系统在启动期完成默认值归一化与安全校验，并通过 Holder 提供并发安全的只读快照。
- 容器镜像依赖 alpine 基础镜像、ca-certificates、tzdata，以及二进制与静态资源。

```mermaid
graph LR
Main["main.go"] --> Cfg["internal/config/config.go"]
Main --> Store["internal/store"]
Main --> WAF["internal/waf"]
Main --> Admin["internal/admin"]
Main --> Proxy["internal/proxy"]
Docker["Dockerfile"] --> Runtime["alpine + ca-certificates + tzdata"]
```

**图示来源**
- [main.go:1-37](file://cmd/warden/main.go#L1-L37)
- [config.go:1-12](file://internal/config/config.go#L1-L12)
- [Dockerfile:36-44](file://Dockerfile#L36-L44)

**章节来源**
- [main.go:1-37](file://cmd/warden/main.go#L1-L37)
- [config.go:1-12](file://internal/config/config.go#L1-L12)
- [Dockerfile:36-44](file://Dockerfile#L36-L44)

## 性能与扩缩容
- 限流与连接限制：通过 RateLimit 与 ConnLimit 配置保护后端与自身资源，避免突发流量导致 OOM 或 CPU 飙升。
- 指标采集：内置 metrics 中间件统计总请求数，便于接入 Prometheus。
- HPA 建议：
  - 基于 CPU 利用率扩缩容：设置 requests/limits 与 HPA 目标 CPU 百分比。
  - 基于自定义指标扩缩容：导出 QPS、延迟、错误率等指标，结合 Prometheus Adapter 或 KEDA 实现更精细的扩缩容策略。
- 反亲和性：通过 podAntiAffinity 确保同一节点不调度多个副本，提升高可用性。

[本节为通用指导，不直接分析具体文件]

## 故障排查指南
- 健康检查失败：确认 /healthz 可达，端口映射正确，且 Pod 已就绪。
- 配置加载失败：检查 config.json 路径与权限，确保敏感字段（密码、密钥）正确注入。
- 存储后端不可用：MySQL/PostgreSQL 连接串是否正确，网络是否可达，首次启动是否成功建表。
- TLS 问题：ACME 域名解析是否正确，HTTP-01 校验端口是否开放；手动证书路径与权限是否正确。
- 日志与审计：确认日志卷挂载正确，轮转策略合理，审计日志路径可写。

**章节来源**
- [Dockerfile:62-67](file://Dockerfile#L62-L67)
- [config.go:557-624](file://internal/config/config.go#L557-L624)
- [main.go:305-372](file://cmd/warden/main.go#L305-L372)

## 结论
通过在 Kubernetes 中使用 Deployment、Service、ConfigMap、Secret、Ingress 与 HPA，可以实现 Warden 的高可用、可扩展与易维护部署。结合持久化卷与存储后端，保障配置与数据安全；通过监控与日志采集，实现可观测性与快速排障。建议在正式环境优先采用 Ingress 终止 TLS，按需启用 Pod 内 TLS，并根据业务指标精细化扩缩容。

[本节为总结，不直接分析具体文件]

## 附录：Kubernetes 资源清单
以下为在 Kubernetes 环境下部署 Warden 的资源清单建议。请根据实际环境调整命名空间、镜像版本、存储类、证书与网络策略。

- Namespace
  - 名称：warden
  - 标签：app=warden

- ConfigMap
  - 名称：warden-config
  - 键：config.json
  - 内容：来自 config.json 的运行时配置（监听、上游、规则、日志、限流、CC 防护、管理员等）
  - 用途：将配置与代码分离，便于热更新与版本管理

- Secret
  - 名称：warden-secret
  - 键：admin.password、smtp_password、challenge_cookie_key（如需要）
  - 用途：注入敏感信息，避免明文出现在 ConfigMap 或 YAML 中

- PersistentVolumeClaim
  - 名称：warden-data
  - 容量：根据数据量设定（SQLite 单文件或 MySQL/PG 数据）
  - 存储类：根据集群存储类选择
  - 用途：持久化数据与规则

- PersistentVolumeClaim
  - 名称：warden-logs
  - 容量：根据日志量设定
  - 存储类：根据集群存储类选择
  - 用途：持久化访问日志与审计日志

- PersistentVolumeClaim
  - 名称：warden-rules
  - 容量：较小（规则文件）
  - 存储类：根据集群存储类选择
  - 用途：持久化 WAF 规则

- Deployment
  - 名称：warden-deployment
  - 副本数：至少 2（配合反亲和性）
  - 镜像：warden:1.1.0（或指定版本）
  - 环境变量：TZ、WARDEN_PPROF
  - 卷挂载：config.json、rules、data、logs
  - 资源限制：requests/limits（CPU/Memory）
  - 健康检查：liveness/readiness 探测 /healthz
  - 反亲和性：podAntiAffinity 确保不同节点

- Service
  - 名称：warden-service
  - 类型：ClusterIP
  - 端口：81（业务）、9090（管理，内部使用）
  - 选择器：app=warden

- Ingress
  - 名称：warden-ingress
  - TLS：证书引用 Secret
  - 路由规则：/ 指向 warden-service:81
  - 注解：nginx.ingress.kubernetes.io/ssl-redirect、tls 终止等

- StatefulSet（可选）
  - 名称：warden-statefulset
  - 用途：当需要稳定网络标识或有序部署时使用
  - 卷：每个 Pod 独立 PVC（data、logs、rules）
  - 注意：通常 Deployment 更适合无状态网关，StatefulSet 仅在特定需求下使用

- HPA
  - 名称：warden-hpa
  - 目标：Deployment/StatefulSet
  - 指标：CPU 利用率或自定义指标（QPS、延迟、错误率）
  - 范围：minReplicas/maxReplicas

- Monitoring（Prometheus）
  - 指标：/metrics（由 metrics 中间件导出）
  - 抓取：Prometheus scrape_config 指向 Service 或 Pod
  - 告警：基于拦截率、后端错误率、攻击突增等模板

- Logging（ELK Stack）
  - 日志：access.log、audit.log
  - 采集：Fluent Bit/Fluentd 收集 Pod 日志
  - 存储：Elasticsearch
  - 可视化：Kibana

[本节为概念性清单，不直接分析具体文件]