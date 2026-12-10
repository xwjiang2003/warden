---
kind: build_system
name: Warden 构建与发布体系：Go 交叉编译 + PowerShell 脚本 + 多阶段 Docker
category: build_system
scope:
    - '**'
source_files:
    - go.mod
    - internal/version/version.go
    - embed.go
    - build.ps1
    - package.ps1
    - Dockerfile
    - docker-compose.yml
    - run.sh
---

## 1. 构建系统总览

Warden 是一个纯 Go 项目，没有 Makefile / Magefile / Taskfile 等构建编排文件。构建、打包、镜像构建全部由根目录的 **PowerShell 脚本**（`build.ps1`、`package.ps1`）和 **Dockerfile** 承担，辅以 `run.sh` / `run.bat` 作为分发包的启动入口。

- 模块定义：`go.mod`（module `warden`，`go 1.24.0`），依赖集中在 `go.sum`。
- 单一可执行产物：`./cmd/warden` 是主程序入口；`./cmd/l04lab` 是教学实验程序，不参与发布。
- 静态资源内嵌：`embed.go` 使用 `//go:embed all:web`、`//go:embed web/admin.html`、`//go:embed LICENSE NOTICE` 将前端页面与管理后台 HTML、许可证文件直接编译进二进制，因此发布包无需额外携带 `web/` 目录。

## 2. 关键文件

| 文件 | 作用 |
| --- | --- |
| `go.mod` / `go.sum` | 依赖声明与锁定 |
| `internal/version/version.go` | 版本号常量（默认 `1.3.0`），构建时通过 `-ldflags -X` 覆盖 |
| `embed.go` | `//go:embed` 嵌入 `web/`、`LICENSE`、`NOTICE` |
| `build.ps1` | 跨平台交叉编译（Windows/amd64、Linux/amd64、Linux/arm64）+ 可选 Docker 构建 |
| `package.ps1` | 生成 `dist/warden-v<Version>.zip` 发布包 |
| `Dockerfile` | 多阶段构建（`golang:1.23-alpine` → `alpine:3.20`） |
| `docker-compose.yml` | 本地 Compose 编排 |
| `run.sh` | Linux 启动脚本（按架构挑选二进制） |
| `run.bat` / `env.bat` / `install.bat` / `set-proxy.bat` | Windows 侧辅助脚本 |

## 3. 构建流程与约定

### 3.1 交叉编译（`build.ps1`）

- 强制 `CGO_ENABLED=0`，因为 SQLite 使用 `modernc.org/sqlite` 纯 Go 实现，关闭 CGO 才能在不安装 C 工具链的情况下交叉编译到 Linux。
- 依次调用 `go build ./cmd/warden` 产出三个目标：
  - `warden.exe`（Windows/amd64）
  - `warden`（Linux/amd64）
  - `warden-linux-arm64`（Linux/arm64）
- 支持 `-Version` 参数，通过 `-ldflags "-X warden/internal/version.Version=$Version"` 注入版本。
- 可选 `-DockerBuild` / `-DockerPush`：前者用 `docker build` 仅构建 amd64 镜像，后者用 `docker buildx build --platform linux/amd64,linux/arm64 ... --push` 推送多架构镜像。
- 先执行 `go mod tidy`，失败即中止。

### 3.2 发布打包（`package.ps1`）

- 默认先调用 `build.ps1 -Version <ver>` 完成全平台编译；可用 `-NoBuild` 跳过。
- 校验必需文件存在：`warden.exe`、`warden`、`warden-linux-arm64`、`run.bat`、`run.sh`、`config.json`，缺失则抛错中断。
- 文档类文件（`LICENSE`、`NOTICE`、`README.md`、`CHANGELOG.md`）缺失只告警不中断。
- 输出目录 `dist\warden`，再压缩为 `dist\warden-v<Version>.zip`。
- 显式使用 `.NET ZipFile` 而非 `Compress-Archive`，原因是后者会把路径分隔符写成反斜杠，导致 Linux/macOS 解压后 `rules/coraza.conf` 路径失效。
- 压缩包内容包含：三平台二进制、`run.bat`/`run.sh`、`config.json`、`rules/coraza.conf`、`data/ip2region.xdb`（可通过 `-SkipIPDB` 排除，约省 10MB）、`LICENSE`、`NOTICE`、`README.md`、`CHANGELOG.md`。
- 最后打印 SHA256 校验值。

### 3.3 Docker 镜像（`Dockerfile`）

- 多阶段构建：
  - **builder**：`golang:${GO_VERSION}`（默认 `1.23-alpine`），`CGO_ENABLED=0`，`go build -trimpath -ldflags "-s -w -X warden/internal/version.Version=${VERSION}" -o /out/warden ./cmd/warden`。
  - **runtime**：`alpine:${RUNTIME_VERSION}`（默认 `3.20`），安装 `ca-certificates`、`tzdata`，创建非 root 用户 `warden`，工作目录 `/app`。
- 拷贝：`/app/warden`、`/app/config.json`（来自 `docker/config.json`）、`/app/rules/coraza.conf`、`/app/data/ip2region.xdb`。
- 暴露端口 `81`（WAF 监听）与 `9090`（管理后台，compose 默认不映射即不暴露）。
- 健康检查：`HEALTHCHECK` 探测 `http://127.0.0.1:81/healthz`。
- 默认 `ENTRYPOINT ["/app/warden"]`，`CMD ["-config", "config.json"]`。
- 支持 `--build-arg VERSION=` 注入版本号，与 `build.ps1` 机制一致。
- 注释中给出本地构建与 `docker buildx` 多架构推送的命令示例。

### 3.4 运行脚本（`run.sh`）

- 通过 `uname -m` 自动选择 `warden`（amd64）或 `warden-linux-arm64`（arm64），不支持的架构报错退出。
- 校验 `config.json` 与 `rules/coraza.conf` 存在。
- 补赋执行权限（因 zip 不保留 Unix 权限位），创建 `logs`、`data` 目录，然后 `exec` 启动二进制。

## 4. 版本策略

- 源码默认版本在 `internal/version/version.go` 中硬编码为 `1.3.0`。
- 构建时通过 `-ldflags "-X warden/internal/version.Version=<ver>"` 覆盖，该 flag 同时出现在 `build.ps1` 与 `Dockerfile` 中，保证二进制内版本与发布标签一致。
- `package.ps1` 在未指定 `-Version` 时从 `internal/version/version.go` 正则解析版本号，作为 zip 文件名后缀。

## 5. 约束与规则（基于代码证据）

- **必须关闭 CGO**：`build.ps1` 设置 `CGO_ENABLED=0`，`Dockerfile` 同样以 `CGO_ENABLED=0 go build` 编译，原因是 SQLite 使用 `modernc.org/sqlite` 纯 Go 实现，开启 CGO 会在交叉编译时寻找目标平台 C 工具链而失败。
- **版本号来源唯一**：`package.ps1` 从 `internal/version/version.go` 解析版本号，构建时通过 `-ldflags -X` 覆盖，二者共同构成版本注入通道。
- **发布包必需文件清单**：`package.ps1` 对 `warden.exe`、`warden`、`warden-linux-arm64`、`run.bat`、`run.sh`、`config.json` 做存在性断言，缺失即终止打包。
- **ZIP 路径分隔符必须为 `/`**：`package.ps1` 明确弃用 `Compress-Archive`，改用 `.NET ZipFile` 并手动把路径中的 `\` 替换为 `/`，以避免 Linux/macOS 解压后路径错误。
- **Apache-2.0 合规**：`package.ps1` 始终复制 `LICENSE` 与 `NOTICE`，并在注释中说明这是 Apache-2.0 第 4 条的要求。
- **容器非 root 运行**：`Dockerfile` 创建 `warden` 用户并以 `USER warden` 切换，日志/规则/数据目录归属该用户。
- **pprof 默认关闭**：`Dockerfile` 设置 `ENV WARDEN_PPROF=0`，仅在环境变量非空时启用且强制绑定回环地址。

## 6. CI / 流水线

仓库根目录未发现 `.github/workflows`、`.gitlab-ci.yml`、`Makefile` 等 CI 配置文件，也没有 `mage` 任务定义（`magefile/mage` 仅作为间接依赖出现）。当前构建与发布流程完全由本地 PowerShell 脚本驱动，未见自动化 CI 集成证据。