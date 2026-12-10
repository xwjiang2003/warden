# Docker 容器化部署

<cite>
**本文引用的文件**
- [Dockerfile](file://Dockerfile)
- [docker-compose.yml](file://docker-compose.yml)
- [.dockerignore](file://.dockerignore)
- [docs/docker-verify.md](file://docs/docker-verify.md)
- [cmd/warden/main.go](file://cmd/warden/main.go)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能与优化](#性能与优化)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录](#附录)

## 简介
本指南面向生产环境，提供 Warden（沃盾）的 Docker 容器化部署完整方案。内容涵盖多阶段构建、非 root 用户运行、数据卷持久化、健康检查与自动重启、镜像优化、网络拓扑与真实客户端 IP 处理、日志与监控集成、资源限制以及常见问题的排障方法。所有实践均基于仓库中现有配置与代码行为进行说明，便于直接落地。

## 项目结构
与容器化相关的关键文件如下：
- Dockerfile：定义多阶段构建、运行镜像、非 root 用户、健康检查与启动参数。
- docker-compose.yml：一键拉起服务、端口映射、环境变量、命名卷、健康检查与可选数据库后端。
- .dockerignore：排除本地构建产物、缓存、IDE 文件等，减小构建上下文体积。
- docs/docker-verify.md：Docker 部署验收清单与服务器实测记录，包含镜像大小、用户、健康检查、卷持久化、TLS 与规则热更新等行为验证。
- cmd/warden/main.go：应用入口，实现 /healthz 探活端点、日志轮转、WAF 引擎加载、管理后台、pprof 开关、TLS 启动逻辑等。

```mermaid
graph TB
A["Dockerfile<br/>多阶段构建"] --> B["运行镜像<br/>alpine + warden 二进制"]
C["docker-compose.yml<br/>服务编排"] --> D["命名卷<br/>config/rules/data/logs"]
E[".dockerignore<br/>忽略无关文件"] --> A
F["cmd/warden/main.go<br/>应用入口"] --> G["/healthz 探活"]
H["docs/docker-verify.md<br/>验收与实测"] --> I["镜像大小/用户/健康检查/卷/TLS/规则热更新"]
```

**图示来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)
- [docker-compose.yml:1-121](file://docker-compose.yml#L1-L121)
- [.dockerignore:1-52](file://.dockerignore#L1-L52)
- [cmd/warden/main.go:153-157](file://cmd/warden/main.go#L153-L157)
- [docs/docker-verify.md:1-202](file://docs/docker-verify.md#L1-L202)

**章节来源**
- [Dockerfile:1-68](file://Dockerfile#L1-L68)
- [docker-compose.yml:1-121](file://docker-compose.yml#L1-L121)
- [.dockerignore:1-52](file://.dockerignore#L1-L52)
- [docs/docker-verify.md:1-202](file://docs/docker-verify.md#L1-L202)
- [cmd/warden/main.go:1-394](file://cmd/warden/main.go#L1-L394)

## 核心组件
- 多阶段构建：构建阶段使用 golang:1.23-alpine，关闭 CGO 编译纯 Go 二进制；运行阶段使用 alpine:3.20，仅安装 ca-certificates 与 tzdata，创建非 root 用户 warden，最小化运行时依赖。
- 安全运行：以非 root 用户运行，暴露端口 81（业务）与 9090（管理后台），默认不暴露管理后台端口，需显式开启并设置密码。
- 健康检查：容器内通过 wget 探测 http://127.0.0.1:81/healthz，compose 层也定义了相同健康检查策略。
- 数据持久化：四个命名卷分别挂载到 /app/config.json、/app/rules、/app/data、/app/logs，升级镜像不丢失配置、规则、数据与日志。
- 环境变量：TZ 控制日志时区，WARDEN_PPROF 控制诊断端点开关。
- 真实客户端 IP：默认 trust_local_proxy=false，不采信伪造 XFF；支持 host 网络或 trusted_proxies 配置还原真实 IP。

**章节来源**
- [Dockerfile:15-68](file://Dockerfile#L15-L68)
- [docker-compose.yml:28-72](file://docker-compose.yml#L28-L72)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)
- [cmd/warden/main.go:153-157](file://cmd/warden/main.go#L153-L157)

## 架构总览
下图展示容器化部署的整体交互：Compose 负责编排、卷持久化与健康检查；容器内 warden 进程监听业务与管理端口，提供 /healthz 探活；日志按天轮转；可选 MySQL/PostgreSQL 作为存储后端。

```mermaid
graph TB
subgraph "宿主机"
DC["Docker Compose"]
V1["命名卷 warden-config"]
V2["命名卷 warden-rules"]
V3["命名卷 warden-data"]
V4["命名卷 warden-logs"]
end
subgraph "容器"
IMG["alpine:3.20"]
BIN["/app/warden"]
CFG["/app/config.json"]
RULES["/app/rules/coraza.conf"]
DATA["/app/data/ip2region.xdb + warden.db"]
LOGS["/app/logs/*"]
PORT81[":81 业务"]
PORT9090[":9090 管理后台"]
end
DBM["MySQL可选"]
DBP["PostgreSQL可选"]
DC --> IMG
V1 --> CFG
V2 --> RULES
V3 --> DATA
V4 --> LOGS
IMG --> BIN
BIN --> PORT81
BIN --> PORT9090
BIN --> DBM
BIN --> DBP
```

**图示来源**
- [docker-compose.yml:28-121](file://docker-compose.yml#L28-L121)
- [Dockerfile:35-68](file://Dockerfile#L35-L68)
- [cmd/warden/main.go:59-85](file://cmd/warden/main.go#L59-L85)

## 详细组件分析

### 多阶段构建与镜像分层
- 构建阶段：从 golang:${GO_VERSION} 开始，先复制 go.mod/go.sum 并下载依赖，再复制源码，使用 CGO_ENABLED=0 编译二进制，注入版本号，输出到 /out/warden。
- 运行阶段：从 alpine:${RUNTIME_VERSION} 开始，安装 ca-certificates 与 tzdata，创建组与用户 warden，准备 /app/logs、/app/rules、/app/data 目录并赋权，拷贝二进制、默认配置、规则与 IP 归属库，设置工作目录、用户、端口、环境变量、健康检查与入口命令。

```mermaid
flowchart TD
Start(["构建开始"]) --> Deps["复制 go.mod/go.sum 并下载依赖"]
Deps --> Src["复制源码"]
Src --> Build["CGO_ENABLED=0 编译二进制<br/>注入版本 -ldflags"]
Build --> Runtime["切换到 alpine 运行镜像"]
Runtime --> Install["安装 ca-certificates/tzdata<br/>创建用户 warden 与目录"]
Install --> Copy["拷贝二进制/配置/规则/IP库"]
Copy --> Config["设置 WORKDIR/USER/EXPOSE/ENV"]
Config --> Health["配置 HEALTHCHECK"]
Health --> Entry["设置 ENTRYPOINT/CMD"]
Entry --> End(["构建完成"])
```

**图示来源**
- [Dockerfile:18-68](file://Dockerfile#L18-L68)

**章节来源**
- [Dockerfile:18-68](file://Dockerfile#L18-L68)

### 非 root 用户与安全考虑
- 运行镜像中创建系统用户 warden，并将 /app 下文件属主设置为 warden，ENTRYPOINT 以该用户执行。
- 管理后台默认不暴露端口，避免未认证访问；如需暴露，务必在配置中设置强密码。
- 证书私钥权限问题：容器内非 root 用户无法读取宿主 600 权限的私钥文件，需调整为对容器用户可读（如 644）。

```mermaid
flowchart TD
S(["容器启动"]) --> U["切换 USER warden"]
U --> P["以非 root 权限执行 /app/warden"]
P --> R["监听 :81/:9090"]
R --> C{"是否启用 TLS？"}
C --> |否| H["HTTP 模式"]
C --> |是| T["手动证书或 ACME"]
T --> K{"私钥可读？"}
K --> |否| E["报错：权限不足"]
K --> |是| OK["正常启动"]
```

**图示来源**
- [Dockerfile:35-68](file://Dockerfile#L35-L68)
- [docs/docker-verify.md:188-199](file://docs/docker-verify.md#L188-L199)

**章节来源**
- [Dockerfile:35-68](file://Dockerfile#L35-L68)
- [docs/docker-verify.md:188-199](file://docs/docker-verify.md#L188-L199)

### 数据卷持久化策略
- 四个命名卷分别对应配置、规则、数据与日志，确保升级镜像不丢失关键数据。
- config.json 使用命名卷以便管理后台保存配置可写回，无需重启即可生效。
- data 目录包含 warden.db 与 ip2region.xdb，后者随镜像分发，缺失时 IP 归属功能静默降级。

```mermaid
graph LR
Cfg["/app/config.json"] --> V1["warden-config"]
Rules["/app/rules"] --> V2["warden-rules"]
Data["/app/data"] --> V3["warden-data"]
Logs["/app/logs"] --> V4["warden-logs"]
```

**图示来源**
- [docker-compose.yml:47-55](file://docker-compose.yml#L47-L55)
- [Dockerfile:40-51](file://Dockerfile#L40-L51)

**章节来源**
- [docker-compose.yml:47-55](file://docker-compose.yml#L47-L55)
- [Dockerfile:40-51](file://Dockerfile#L40-L51)

### 健康检查与自动重启
- 容器内 HEALTHCHECK 每 30 秒探测一次 /healthz，超时 3 秒，启动宽限期 10 秒，重试 3 次。
- compose 层同样定义 healthcheck，保证编排层感知服务状态。
- restart: unless-stopped 保证异常退出后自动重启。

```mermaid
sequenceDiagram
participant Orchestrator as "编排器"
participant Container as "容器"
participant App as "warden 进程"
Orchestrator->>Container : 启动容器
Container->>App : 执行 ENTRYPOINT/CMD
App-->>Container : 监听 : 81/ : 9090
Orchestrator->>Container : HEALTHCHECK 探测 /healthz
Container->>App : GET /healthz
App-->>Container : 返回 ok
Orchestrator-->>Container : 标记 healthy
```

**图示来源**
- [Dockerfile:56-67](file://Dockerfile#L56-L67)
- [docker-compose.yml:56-62](file://docker-compose.yml#L56-L62)
- [cmd/warden/main.go:153-157](file://cmd/warden/main.go#L153-L157)

**章节来源**
- [Dockerfile:56-67](file://Dockerfile#L56-L67)
- [docker-compose.yml:56-62](file://docker-compose.yml#L56-L62)
- [cmd/warden/main.go:153-157](file://cmd/warden/main.go#L153-L157)

### 网络拓扑与真实客户端 IP
- 直接对外（默认端口映射）：docker-proxy 会改写对端为 127.0.0.1，默认 trust_local_proxy=false，XFF 不被采信，日志显示直连对端。
- host 网络（Linux 专属）：取消 ports 映射，启用 network_mode: "host"，对端即真实 IP，trusted_proxies 无需配置。
- nginx 前置（容器内网）：将 nginx 网段加入 trusted_proxies，warden 从 XFF 右侧跳过可信代理解析出真实 IP。

```mermaid
flowchart TD
A["请求到达"] --> B{"拓扑类型？"}
B --> |直接对外| C["docker-proxy 改写对端为 127.0.0.1"]
C --> D["trust_local_proxy=false → 忽略 XFF"]
B --> |host 网络| E["对端即真实 IP"]
B --> |nginx 前置| F["trusted_proxies 放行 XFF 解析"]
D --> G["日志记录直连对端"]
E --> G
F --> H["日志记录真实客户端 IP"]
```

**图示来源**
- [docker-compose.yml:11-26](file://docker-compose.yml#L11-L26)
- [docker-compose.yml:63-66](file://docker-compose.yml#L63-L66)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)

**章节来源**
- [docker-compose.yml:11-26](file://docker-compose.yml#L11-L26)
- [docker-compose.yml:63-66](file://docker-compose.yml#L63-L66)
- [cmd/warden/main.go:93-106](file://cmd/warden/main.go#L93-L106)

### 环境变量与启动参数
- TZ：控制日志按天轮转的时区，镜像已安装 tzdata。
- WARDEN_PPROF：默认 0 关闭 pprof；非空时启动并强制绑定回环地址。
- 启动参数：ENTRYPOINT 为 /app/warden，CMD 传入 -config config.json。

**章节来源**
- [Dockerfile:53-67](file://Dockerfile#L53-L67)
- [docker-compose.yml:43-46](file://docker-compose.yml#L43-L46)

### 可选存储后端
- 默认 SQLite（单文件，零依赖），首次启动自动迁移配置与规则入库。
- 可选 MySQL/PostgreSQL：在 compose 中注释启用相应服务，并在 docker/config.json 的 store 块配置 driver 与 dsn。

**章节来源**
- [docker-compose.yml:74-121](file://docker-compose.yml#L74-L121)
- [cmd/warden/main.go:59-85](file://cmd/warden/main.go#L59-L85)

## 依赖关系分析
- Dockerfile 依赖 Go 工具链与 Alpine 基础镜像；构建阶段依赖 go.mod/go.sum 进行依赖下载与缓存命中。
- docker-compose.yml 依赖镜像与命名卷；可选依赖 MySQL/PostgreSQL 服务。
- 应用入口 main.go 依赖配置、日志、WAF 引擎、存储后端、管理后台与 pprof 开关。

```mermaid
graph TB
DF["Dockerfile"] --> GO["golang:1.23-alpine"]
DF --> ALP["alpine:3.20"]
DC["docker-compose.yml"] --> IMG["warden 镜像"]
DC --> VOL["命名卷 config/rules/data/logs"]
DC --> DB["MySQL/PostgreSQL可选"]
APP["cmd/warden/main.go"] --> CFG["配置/规则/日志/WAF/存储"]
```

**图示来源**
- [Dockerfile:15-68](file://Dockerfile#L15-L68)
- [docker-compose.yml:28-121](file://docker-compose.yml#L28-L121)
- [cmd/warden/main.go:1-394](file://cmd/warden/main.go#L1-L394)

**章节来源**
- [Dockerfile:15-68](file://Dockerfile#L15-L68)
- [docker-compose.yml:28-121](file://docker-compose.yml#L28-L121)
- [cmd/warden/main.go:1-394](file://cmd/warden/main.go#L1-L394)

## 性能与优化
- 镜像大小优化：
  - 多阶段构建分离构建与运行环境，运行镜像仅含必要依赖与二进制。
  - 使用 CGO_ENABLED=0 编译纯 Go 二进制，避免引入 C 工具链。
  - .dockerignore 排除本地构建产物、缓存、IDE 文件，减少构建上下文体积。
- 缓存层利用：
  - 先复制 go.mod/go.sum 并下载依赖，再复制源码，使依赖层变更时命中缓存。
- 多架构支持：
  - 使用 buildx 构建 linux/amd64 与 linux/arm64 双架构镜像并推送。
- 生产最佳实践：
  - 资源限制：在 compose 中为服务设置 CPU/内存上限，避免争抢。
  - 日志收集：日志按天轮转，建议接入宿主机日志采集（如 journald/filebeat）集中管理。
  - 监控集成：/metrics 可通过中间件上报；pprof 仅在调试时开启并绑定回环。

**章节来源**
- [Dockerfile:18-68](file://Dockerfile#L18-L68)
- [.dockerignore:1-52](file://.dockerignore#L1-L52)
- [docs/docker-verify.md:155-162](file://docs/docker-verify.md#L155-L162)
- [cmd/warden/main.go:136-137](file://cmd/warden/main.go#L136-L137)

## 故障排查指南
- 健康检查失败：
  - 确认 /healthz 可达且返回 ok；检查端口占用与防火墙策略。
  - 查看容器日志与启动错误日志 logs/startup-error.log。
- 真实客户端 IP 失真：
  - 直接对外场景下默认忽略 XFF；改用 host 网络或在 trusted_proxies 中配置前置代理网段。
- 证书权限问题：
  - 私钥文件需对容器用户可读（如 644），否则 TLS 启动失败。
- 卷数据丢失：
  - 确认命名卷存在且正确挂载；升级镜像不会覆盖卷数据。
- 规则热更新无效：
  - 确认规则已保存到 DB 并热加载；重启后仍应生效。

**章节来源**
- [docs/docker-verify.md:49-55](file://docs/docker-verify.md#L49-L55)
- [docs/docker-verify.md:57-90](file://docs/docker-verify.md#L57-L90)
- [docs/docker-verify.md:92-103](file://docs/docker-verify.md#L92-L103)
- [docs/docker-verify.md:188-199](file://docs/docker-verify.md#L188-L199)
- [cmd/warden/main.go:374-382](file://cmd/warden/main.go#L374-L382)

## 结论
通过多阶段构建、非 root 用户运行、命名卷持久化、健康检查与自动重启、镜像优化与多架构支持，Warden 可在生产环境中稳定部署。结合合理的网络拓扑、日志收集与监控集成，可实现高可用与可观测性。遵循本文的配置与排障建议，可快速上线并持续运维。

## 附录
- 常用命令：
  - 构建镜像：docker build --build-arg VERSION=1.1.0 -t warden:1.1.0 .
  - 多架构构建：docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=1.1.0 -t <registry>/warden:1.1.0 --push .
  - 启动服务：docker compose up -d
  - 查看状态：docker compose ps
  - 跟踪日志：docker compose logs -f warden
  - 停止服务：docker compose down（保留卷数据）

**章节来源**
- [docs/docker-verify.md:14-55](file://docs/docker-verify.md#L14-L55)
- [docker-compose.yml:1-26](file://docker-compose.yml#L1-L26)