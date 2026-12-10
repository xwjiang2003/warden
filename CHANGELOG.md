# 更新日志

本文件记录沃盾（warden）各版本的变更。
格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [1.4.0] - 2026-12-10

### 新增

- **Prometheus 格式指标（v1.4.0 F11）**：新增 `GET /metrics` 端点（admin 端口，复用 Basic Auth），
  输出 Prometheus 文本格式（`text/plain; version=0.0.4`）——20 项计数器（total_requests /
  waf_blocked / cc_blocked / cc_challenged / captcha / pow / silent / slider 三态 /
  rate_limit_blocked / conn_limit_dropped / ip_check_blocked / firewall_blocked / whitelist_pass）
  全部带 `# HELP` / `# TYPE` 注释；零依赖纯标准库实现；Prometheus 抓取可配 `basic_auth`。
  与既有 `/api/metrics`（JSON）同一数据源，可无缝接入现有监控栈。

- **攻击报表（v1.4.0 F12）**：新增 `GET /api/reports/attack`（range=h24|d7|d30）与
  `GET /api/reports/attack.csv`（UTF-8 BOM，Excel 直接打开）：
  - 聚合维度：时间趋势（day/hour 分桶、Go 侧补零）、拦截分类分布、TOP IP、TOP 路径、
    TOP 拦截原因（detail 列语义）各 topN=10，全部排除空值；
  - 方言化分桶：`sqlutil.SubstrExpr` 输出 sqlite `substr(col,1,N)` / mysql·pg `LEFT(col,N)`，
    三库同一套聚合 SQL 均可执行（MySQL/PG 后端完整验证）；
  - 管理后台新增「📈 攻击报表」页：统计卡 + 趋势折线 + 分类饼图 + TOP 排行横向柱 +
    时间范围切换 + 一键导出 CSV；
  - 单测覆盖日/时粒度聚合、桶补零、CSV 转义、空库分支及 4 方言 SubstrExpr。

- **审计日志文件化（v1.4.0 F13）**：新增 `logs/audit.log`（JSON 行，可取证）：
  - 四类事件全覆盖：WAF 拦截（`waf_blocked`，含 IP / URI / 规则 ID / 严重度 / 消息）、
    攻击事件（CC 挑战 / IP 归属 / 限速 / 黑名单，经 attacklog 钩子一处接入）、防火墙封禁/解封
    （`firewall_block/unblock`）、配置与规则变更（`config_changed/rules_changed`，含操作方 IP 与方法）；
  - 复用 `access_log_rotate` 的按天/大小轮转（新增 `accesslog.WriteLine`）；`Record` 为旁路：
    未启用零开销、写失败仅日志不阻塞请求路径；
  - 新增配置 `audit_log.enabled / audit_log.path`（默认 `logs/audit.log`）；
  - 后台「攻击日志」页增加分类下拉过滤；单测覆盖 JSON 行字段、禁用 no-op 与轮转路径。

- **告警模板库（v1.4.0 F14）**：`internal/alert` 内置规则评估器（每 60s 扫描 metrics 差值）与
  5 个预设模板——泛洪告警（挑战下发占比）/ 封禁告警（防火墙拉黑）/ 验证码通过率异常（通过率低于阈值）/
  后端摘除（5xx 增量，新增 `metrics.Backend5xx` 与 `warden_backend_5xx`）/ 攻击量突增（拦截量环比倍数）：
  - 模板带默认阈值 + 参数说明，后台「告警通知」页「模板列表 + 一键启用 + 调参」，保存即热生效无需重启；
  - 命中后复用 `cooldown_min` 冷却并经既有 SMTP/Webhook/钉钉/企微/飞书通道通知；兼容保留旧拦截率检测；
  - 新增配置 `alert.templates[]`（仅存启用状态与阈值覆盖）；管理 API `GET/PUT /api/alert_templates`（白名单校验 + 审计）；
  - 启动即建差值基线，首个周期不误报；单测 11 用例（命中/小样本/环比/冷却/禁用分支）。

- **调参向导（v1.4.0 F15）**：后台新增「🧭 调参向导」页，让非专家基于运行数据完成一轮安全调参：
  - `GET /api/diagnostics`：读取 metrics 快照 + 系统 CPU + 最近攻击日志 + 当前配置，按代码内静态规则表
    输出建议卡片（每条含「为什么改 / 建议 / 影响 / 将应用 JSON」）与摘要（CPU / 累计请求 / 累计拦截 /
    挑战下发 / 验证码通过率 / 日志量 / 分类聚合）；
  - 5 条内置规则：用户挑战过载（挑战下发 ≥200 且通过率 <60% → 收窄新 IP 误伤面 + 降低可信 IP 门槛）、
    脚本通过挑战（通过率 >85% → 提高行为路径阈值 + 中风险降档为滑块）、资源紧张（CPU ≥75% →
    限制验证码生成频次 + 关闭防火墙拉黑——大量防火墙规则会拖垮系统性能，默认不建议启用）、
    攻击量突增（拦截占比 ≥30% 且拦截 ≥100 → 一键启用 flood + attack_surge 告警模板）、
    IP 归属过拦截（占比过高 → 人工决策，不可一键应用防误伤）；
  - `POST /api/diagnostics/apply`：按 ID 白名单直改配置（非反射 switch 赋值）→ 写 DB 持久化 →
    `config_changed` 审计 → 按既有「需重启」流程生效；非法/不可应用 ID 拒绝并返回明确错误；
  - 前端「重新诊断 / 应用此建议 / 全部应用」；单测 6 用例（五规则命中阈值 + 低流量不误报 + 应用赋值断言），
    服务器黑盒验收 API 结构、指标可观测、应用生效、审计与错误路径全 PASS（见 `docs/diagnostics-verify.md`）。

- **IPv6 归属处置策略**：ip2region.xdb 仅覆盖 IPv4，此前 IPv6 客户端在 `classify()` 返回 `ok=false`
  后被 `isBlockedBy()` 静默放行——开启 `block_foreign` / `block_cloud` 时**所有 IPv6 来源都不受归属策略约束**
  且无任何日志提示。新增 `ip_check.ipv6_policy`（`pass` / `challenge` / `block`，默认 `pass` 保持兼容）：
  - 公网 IPv6 按策略处置：`pass` 放行、`challenge` 下发中风险挑战（默认矩阵为点选验证码）、
    `block` 直接 403；判定结果统一记攻击日志（类型「IP归属」）与 `ip_check_blocked` 指标；
  - 私有 / 回环 / 链路本地 / 组播等非公网地址无论策略一律放行（与 IPv4 行为一致）；
  - 首次命中输出限频日志（复用 `logThrottler`），避免 IPv6 高基数刷屏。

### 变更

- **构建链与 go.mod 对齐**：`Dockerfile` 基础镜像 `golang:1.23-alpine` → `golang:1.24-alpine`
  （go.mod 声明 `go 1.24.0`，1.23 镜像会因版本不足触发 toolchain 下载，无外网/无代理的构建环境直接失败）；
  构建阶段新增 `ARG GOPROXY`（国内可传 `https://goproxy.cn,direct`）与 `ENV GOTOOLCHAIN=auto` 兜底；
  `docker-compose.yml` 默认镜像 tag 与 `VERSION` 构建参数 `1.1.0` → `1.4.0`。
- **版本号定版**：`internal/version.Version` `1.3.0` → `1.4.0`（F11–F15 代码均已落地，本次定版）。
- **文档与代码对齐**：README 修正 Go 版本要求（1.23+ → 1.24+）、URL 白/黑名单语义（正则 → 规范化后前缀匹配）、
  Linux iptables 集成的「后续规划」表述（v1.3.0 F16 已实现）、`firewall_offender_limit` / `offender_ttl_sec`
  默认值（区分代码 `Normalize()` 兜底值与仓库 `config.json` 取值），并补齐 v1.4.0 新增的
  6 条管理 API（`/metrics`、`/api/reports/attack(.csv)`、`/api/grey_ips`、`/api/alert_templates`、
  `/api/diagnostics(.apply)`、`/api/rules`）与 3 个后台菜单（调参向导 / 攻击报表 / 灰名单）。

## [1.3.0] - 2026-10-25

### 新增

- **Linux 防火墙集成（v1.3.0 F16）**：`firewall_block` 在 Linux（含容器）下从 no-op 变为
  真实内核层封禁——`ipset hash:ip` 集合承载拉黑 IP（内核哈希 O(1) 匹配，规则条数不随 IP
  膨胀）+ 单条 `iptables -I INPUT -m set --match-set warden-block src -j DROP`：
  - 对齐 Windows 性能治理架构：block() 内存态先行（不触碰 ipset）、周期全量重建
    （`ipset restore` 批量 add，单进程）、总量上限 8192、unblock 即时重建；
  - ipset 集合自带内核 timeout（= `firewall_block.expire_min`），IP 到期自动过期，
    进程崩溃也能自清理；
  - 幂等初始化（`ipset create -exist` + `iptables -C/-I`），重启自动重建；
  - **权限要求**：需 root 或 CAP_NET_ADMIN（容器需 `--cap-add=NET_ADMIN` 且宿主机有
    ipset/iptables 命令）；命令缺失或无权限时**优雅降级为仅日志**（保持 v1.2.0 语义）；
  - **产品建议与 Windows 一致：默认关闭、不建议在小型个人部署启用**；企业级 Linux
    网关场景可开启，配合灰名单递进作为纵深防御。

- **存储层数据库兼容（v1.3.0 F17）**：SQLite → 可插拔 sqlite/mysql/postgres：
  - 新增 `internal/sqlutil` 方言层：占位符（PG `$N`）、UPSERT（sqlite `INSERT OR REPLACE` /
    mysql `REPLACE INTO` / pg `ON CONFLICT DO UPDATE`）、自增主键 DDL 自动适配；
  - 五个存储（config/rules、attack_log、trusted_ip、grey_ip、firewall_block）全部按
    `Open(driver, dsn)` 方言签名重构；SQLite 保留 `busy_timeout+WAL+SetMaxOpenConns(1)`，
    MySQL/PG 用默认连接池；
  - 新增 `store` 配置块（`store.driver` / `store.dsn`，默认 sqlite/`data/warden.db`）；
    main 启动逻辑：先以默认库加载并迁移 config.json/rules，若配置了 mysql/postgres 再从
    目标库二次加载覆盖（配置与规则均「DB 优先」语义不变）；
  - 建表 SQL 全部方言自适应（主键列统一 `VARCHAR(255)`，规避 MySQL TEXT 不能作 PK）；
  - 新增方言单测（Placeholders / Upsert / AutoIncPK）；全量回归通过；
  - docker-compose.yml 提供 MySQL 8.4 / PostgreSQL 16 外部存储示例（含 warden 配置片段）。

### 规划中

- v1.3.0 后续：Prometheus 指标 / 攻击报表 / 审计日志 / 告警模板 / 调参向导；
  迁移工具（SQLite 全量历史数据 → MySQL/PG，当前仅配置与规则自动迁移、临时状态冷启动）。

## [1.2.0] - 2026-10-25

### 新增

- **Windows 防火墙拉黑性能治理**：`firewall_block` 在 Windows 服务器实测有两个性能问题：
  ① 原 `block()` 在锁内同步执行 `netsh` 子进程，大批量拉黑时全局请求路径被持锁排队拖垮；
  ② 逐 IP 新增规则导致防火墙规则量无限膨胀（攻击积累上万条 `warden-block-*`），Windows 防火墙
  引擎对每个数据包遍历规则匹配，规则量很大时严重拖垮整体系统性能。修复：
  - `block()` 改为**内存态先行**（拉黑状态/计数/持久化锁内即时完成），**不再触碰 netsh**，
    正常请求路径零阻塞；
  - 规则管理改为**批量规则 + 周期全量重建**：每批 ≤50 个 IP 聚合为一条 `warden-block-batch-N`
    （in/out 各一），由独立 goroutine 每 60s 单 PowerShell 进程「清空旧规则 → 逐批重建」；
    规则总数 = ceil(活跃IP/50)，8192 个活跃 IP 仅约 164 条规则，引擎负担降两个数量级；
  - 拉黑总量上限 8192 防失控膨胀（超限拒绝新增并日志告警）；
  - `unblock`/过期清理触发 `syncNow` 即时重建，验证通过的用户尽快恢复；
  - 所有 PowerShell 写操作统一互斥（`netshSem`），避免并发子进程堆积与引擎锁冲突。
  - **产品建议：默认保持关闭（`firewall_block.enabled=false`），不建议启用自动拉黑**——CC 层挑战
    + 灰名单递进已提供应用层拦截；确需内核层封禁时，建议配合高 `offender_limit` 使用，并在
    Windows 服务器上小规模实测性能后再放开。

- **挑战失败灰名单递进（v1.2.0 F8）**：`cc_defense.greylist` 配置块（默认关闭）。
  挑战提交失败的 IP 进入可观测的递进路径，防止「反复试错挑战 + 等冷却稀释」的
  绕过空间，并给管理员提供中间档可视状态：
  - **递进路径**：挑战失败累计 `escalate_after_failures` 次 → **灰名单（限速档）**
    （超 `grey_limit_qps` 弹挑战、未超限放行但不参与可信晋升）→ 灰名单内再失败
    → **顽固灰名单（必弹挑战）** → 顽固内持续失败且满足违规双条件
    （`firewall_offender_limit` + `offender_persist_sec`）→ **防火墙封禁**。
  - **自动恢复**：每级 TTL（`grey_ttl_sec`，顽固档为其 2 倍）到期自动降级
    （顽固→灰名单→正常）；挑战通过（grantTrust）立即解除灰名单。
  - **持久化**：灰名单状态写入 SQLite（`grey_ip` 表，与可信 IP 同库），重启不丢；
    后台新增「灰名单」菜单页（`GET /api/grey_ips` 分页）展示档位/失败次数/
    到期时间/最近挑战档，DB 查询过滤已过期条目，reaper 定期清理。
  - **判定位置**：慢速路径「失败冷却」之后、泛洪检测之前——顽固档必弹挑战，
    灰名单限速档放行（不晋升）；与 F7 的失败冷却（60s）协同：冷却期内重发同档
    挑战，冷却过后进入灰名单限速判定。
  - **平台说明**：违规双条件判定（`ReportOffender` → candidate）全平台生效；
    实际拉黑规则仅 Windows（netsh），Linux/macOS 下 `firewall_block` 为 no-op
    （candidate 仅记日志与内存计数），iptables 集成列入后续规划。
  - **行为变更**：默认关闭（`greylist.enabled=false`），开启不影响既有挑战矩阵。

- **无感验证 + 滑动验证码（三档挑战矩阵，v1.2.0 F7）**：`cc_defense.challenge_by_risk`
  配置把低/中/高风险档映射到验证方式，默认 **低 → silent 无感 / 中 → captcha 点选 /
  高 → slider 滑动**，三档通过后统一走可信会话链路（清违规、解拉黑、签发 24h 会话）。
  - **无感验证（silent）**：透明挑战页，内嵌 JS 在用户无感知下完成轻量 PoW
    （默认 6bit，<10ms）+ 浏览器指纹采集（UA 一致性 / canvas / 语言 / 触屏），
    通过即签发可信会话；主要拦截无 JS 客户端（curl/requests 类纯脚本），
    生成成本趋近于零（实测单次下发 ~6µs）。
  - **滑动拼图（slider）**：自研极简滑动验证，不接任何第三方服务——服务端用
    标准库生成 320×120 渐变噪点背景与 42×42 拼图块（索引色 PNG，复用点选验证码
    的量化优化，实测生成 ~0.7ms、完整下发 ~0.9ms），缺口位置 HMAC 签名绑定
    sid/IP；校验：偏移容差 ≤4px + 拖动时长 ≥300ms + 轨迹点数 ≥6 + 一次性 + TTL 60s
    （防重放、防直连 POST）。生成走 `captcha_gen_max_per_sec` 产能限流。
  - **矩阵可配**：任一档可显式设 `pow`（整页 PoW 挑战，需 `pow.enabled`；
    未启用时该档回退点选）。升级路径可追溯：挑战事件统一记录为
    `CC挑战/silent|captcha|slider|pow`（`attacklog` + 新增
    `silent_*` / `slider_*` 指标），触发原因（bot-like / flooding / per-IP 限速 /
    未信任桶耗尽）保留在事件 Detail 前置判断中。
  - **行为变更**：低风险档（单 IP 限速、未信任桶耗尽）默认由点选验证码改为
    **无感验证**；高风险档默认由点选改为**滑动拼图**。v1.1.0 用户如需保持原
    PoW 语义，请显式配置 `challenge_by_risk`（见 README）。

- **JS 计算挑战 Proof-of-Work（v1.2.0 F6）**：`cc_defense.pow` 配置块（默认关闭）。
  开启后，中/高风险档的验证码挑战改为客户端 SHA-256 前缀碰撞——
  - **无状态签发**：挑战参数（nonce/difficulty/expires）由 `challenge_cookie_key`
    HMAC 签名并绑定 IP，服务端不存表、零内存；挑战页内嵌**纯 JS SHA-256**
    （不依赖 `crypto.subtle`，HTTP 部署同样可用），浏览器自动求解并回传
    `/__cc_pow_verify`。
  - **服务端校验恒定成本**：签名（常数时间比较）→ 时间窗防重放 → 难度范围 →
    一次 SHA-256 前缀零 bit 校验。通过后与验证码同等语义：清违规累计、解防火墙
    拉黑、签发 24h 可信会话 Cookie（或可信 IP），302 跳回原地址。
  - **三档风险映射**：低风险（单 IP 限速）→ `difficulty_min`（默认 12bit，
    浏览器 <100ms 无感）；中风险（行为检测）→ 中间值；高风险（泛洪）→
    `difficulty_max`（默认 16bit，约 1s）。低风险档仍保留点选验证码，
    挑战策略统一走 `serveChallenge(w,r,ip,level)` 接口，为 F7 验证矩阵留位。
  - 指标新增 `pow_challenged` / `pow_passed` / `pow_failed`。
  - 防护细节：错误解只重发挑战页，不触发验证码循环；`<noscript>` 降级提示；
    `url` 回跳参数防开放重定向（仅允许站内相对路径）。

- **规则在线管理 + 热更新（v1.1.0 第三项）**：管理后台新增 `GET/PUT /api/rules`，
  Coraza 规则文本与动态 `waf_rules` 均可在线编辑，保存即热加载生效，**无需重启**。
  - 规则存储迁移至 SQLite `rules` 表（`coraza.conf` / `waf_rules` 两个键），
    **DB 优先**：首次启动自动把 `rules_file` 内容迁移入库，此后以库内内容为准；
    规则持久化与配置表（`config`）同机制。
  - 热更新引擎：`internal/waf` 新增 `Holder`（原子指针持有 Coraza 引擎 + 包装
    handler），请求路径每次 Load，保存规则后原子切换，下一请求即生效、无锁。
  - **安全护栏**：`PUT /api/rules` 保存前先编译验证（`NewFromText`），规则不合法
    返回 400 且不落库、不切换，线上引擎不会被坏规则破坏；`coraza_conf` 不可清空。
  - `waf.New` 重构为 `NewFromText`（规则文本构建，与动态规则共用编译路径）；
    新增 `LoadOrBuildEngine`（DB 优先加载）。启动流程、Docker 部署均自动受益。

- **HTTPS/TLS 内置（v1.1.0 第二项）**：`tls` 配置块支持两种方式——
  - **手动证书**：`cert_file` + `key_file`（PEM），`listen` 改 `:443` 后 `ServeTLS` 直接生效；
  - **ACME 自动证书**：`acme=true` + `acme_domains`，基于 `golang.org/x/crypto/acme/autocert`
    自动申请并续期 Let's Encrypt 证书，证书缓存于 `acme_dir`（默认 `data/acme`，Docker 由
    `data` 卷持久化）；`http_listen`（默认 `:80`）承载 HTTP-01 校验并把其它 HTTP 请求
    302 跳转 HTTPS；`acme_staging=true` 走预演环境（测试用）。
  - TLS 最低版本 TLS 1.2；默认 `enabled=false` 保持纯 HTTP，与既有部署完全兼容。
  - 依赖：`golang.org/x/crypto v0.36.0`（兼容 go1.23 构建链）。

- **Docker 容器部署（v1.1.0 首项）**：新增多阶段 `Dockerfile`（golang:1.23-alpine 构建 →
  alpine:3.20 运行，`CGO_ENABLED=0` 纯 Go 编译、**非 root 用户**、内置 `ca-certificates` /
  `tzdata`）与 `docker-compose.yml`，`docker compose up -d` 一键起防护。
  - 容器默认配置 `docker/config.json`：较根目录配置仅两处差异——`admin.listen` 改
    `0.0.0.0:9090`（容器内可访问）；`trust_local_proxy` 改 `false`（安全默认，不采信
    伪造转发头）。生产部署建议设置 `admin.password`。
  - 四个命名卷持久化：`config.json`（管理后台写回，免重启）、`rules/`、`data/`、`logs/`。
  - 内置 `HEALTHCHECK` 探 `/healthz`；`build.ps1` 新增 `-DockerBuild` / `-DockerPush`
    （buildx 多架构 linux/amd64 + linux/arm64）目标；README 新增「方案 D：Docker 部署」。
  - 服务器验收清单见 `docs/docker-verify.md`。

## [1.0.4] - 2026-10-01

性能与稳定性修复：含**一项崩溃级缺陷**，并修正行为检测误伤真实用户、
把验证码生成成本降到约 1/3。**含三项行为变更**，见「升级注意」。

### 安全 / 稳定性

- **修复 IP 白名单/黑名单的并发写崩溃**（`IPWhitelist.contains`）。
  原实现用普通 map 缓存"IP → 是否命中网段"的结果，而 `contains()` 由每个请求
  并发调用（白名单在 `main.go` 最外层、黑名单在 `access.go` 最外层）——
  普通 map 的并发写是 Go 运行时**致命错误**：
  `fatal error: concurrent map writes`，**直接终止进程且不可 `recover`**
  （普通 defer/recover 拦不住 fatal error）。
  **触发条件**：启用 `ip_whitelist` 或 `ip_blacklist` 且并发请求命中网段；
  默认两者均关闭，因此默认配置不受影响。
- **移除 IP 白名单的解析结果缓存**（连同它的互斥锁）——它正是上述崩溃的来源。
  缓存的收益只在"命中"路径（实测命中约 26ns → 约 8ns，**约 3 倍**），
  而**未命中路径上它毫无帮助**：实测未命中时"无缓存 / sync.Map 缓存"
  约 81ns / 83ns（比值 1.0）。未命中是绝大多数请求的路径，命中只覆盖
  "重复出现的白名单/黑名单 IP"这一窄场景。因此缓存在**真正重要的那条路径上
  收益为零**，换来的却是每请求一个并发原语。删除后 `nets` 构造即只读：
  无锁、无界、无失效逻辑，崩溃类别被整体消除。

### 修复

- **修正 IP 行为检测误伤真实用户**：原判定为「累计 >10 次请求且只访问 ≤2 个不同路径
  即视为脚本」，反复阅读同一篇文章/同一列表页的真实用户会被反复弹验证码。
  阈值改为可配置的 `behavior_path_reqs_min`（默认 100）；
- **修正行为检测的 `lastSeen` 不推进**：原实现在「请求间隔均匀」判定命中时提前
  return，导致该 IP 的 `lastSeen` 永不更新、间隔统计自相矛盾；
- **消除热路径上的三处全局锁内清扫**（都是"持锁遍历全表、且清理条件很少命中"的
  同一模式，在高流量下会退化成每请求 O(n) 并阻塞同锁的其它请求）：
  - `ipBehaviorTracker`：超阈值时改为请求路径只置原子标记，回收交给后台 reaper；
  - `captchaStore`：`generate()` 内的全表过期清扫移除，改由 reaper 定期
    `sweep()`；此路径原先因默认产能低而长期潜伏，一旦调高产能就会每次生成
    都在锁内扫数万条；
  - `captchaStore` 超限处理：由「整体重建」改为**只淘汰最旧的**，避免把用户
    正在作答的在途验证码集体作废（表现为"提交验证码必失败"，比 503 更难排查）。
- **修正空会话 ID 覆盖 `bySID`**：无 cookie 客户端（`sid == ""`）每次生成验证码都会
  覆盖同一个 `bySID[""]`，导致上一条被删除、条目数恒定只有 1 条。
- **修复高频拦截时日志锁成为瓶颈**：`IPRateLimiter` 在每次拦截时无条件
  `log.Printf`，而标准库 logger 内部是一把全局锁。攻击期海量请求同时被限流，
  pprof 实测这一处占**锁争抢延迟的 80%**（17.1s / 21.2s），比任何一把业务锁
  都严重。现按 IP 限频（每 10 秒最多一条）。实测同一压测下锁争抢总延迟
  **21.18s → 6.29s（−70%）**，吞吐 6869 → 7543 req/s（+10%；
  收益未完全转化是因为压测端约 7.5k req/s 触顶）。
  注意限频 key 是 IP，**每个新 IP 的第一条仍会打印**，因此分布式 CC
  （海量不同 IP）下日志量约等于"不同 IP 数"而非请求数。
- **`logThrottler` 的内存边界改为内建**：原设计依赖调用方周期性调用 `gc()`，
  而新增的 `IPRateLimiter.logThrottle` 无人回收（key 是攻击者可控的 IP，
  分布式 CC 可持续换 IP 导致无界增长）。现在 `allow()` 在写入新 key 且达到
  硬上限（65536）时自行回收，清不动则整体重建——**内存边界不再依赖任何外部
  清扫者**。同理，`IPWhitelist` 的"首次命中"日志记录也加上了条数上限。
- **消除重复的 `net.ParseIP`**：`util.ClientIPResolver.ClientIP` 原先对每个候选
  地址做"解析 → 转字符串 → 再解析"的往返，现在每个候选只解析一次。

### 变更

- **验证码改用索引色编码**：这批图只有极少数颜色（实测调色板 7 色），PNG 走索引色
  路径后实测编码耗时降约 2.8 倍、体积降约 70%（2306 B → 681 B），
  且**不损失每次随机性**（区别于"预生成图片池"那种牺牲熵的做法）。
  量化取每通道高 3 位而非 2 位：逐值遍历显示 2 位会让 70 级灰噪点中的 38 级
  与背景同色而消失、数字最坏对比度从 96 掉到 64，而噪点正是这类点阵验证码的
  主要抗 OCR 手段；
- **新增配置项** `captcha_gen_max_per_sec`（验证码每秒生成上限）、
  `behavior_path_reqs_min` / `behavior_path_count_max`（"路径单一"判定阈值）、
  `captcha_gen_max_per_sec` 缺省按 `max(new_ip_qps_max, 200)` 推导；
  条目上限按 `产能 × TTL × 3` 自动联动，并有 40 万条绝对天花板（≈0.7GB）兜底 OOM；
- **启动日志**新增生效的验证码产能与行为判定阈值，便于核对配置。

### 新增

- **诊断用 pprof 端点**（默认关闭）：设置 `WARDEN_PPROF` 后启动，
  **强制只绑回环**（非回环地址会被拒绝，避免把 goroutine 栈与堆快照暴露到对外
  端口）；`WARDEN_PPROF_MUTEX` / `WARDEN_PROF_BLOCK` 可分别打开互斥锁与阻塞
  采样。用法见 `internal/proxy/pprof.go` 的注释。

### 升级注意

> **三项行为变更**，升级后行为与 1.0.3 不同：
>
> 1. `behavior_path_reqs_min` 默认 `100`（原硬编码 `>10`）——"路径单一"的识别延迟
>    约 10 倍，慢速扫描型脚本更难被这一分支单独抓到（仍会被"请求间隔均匀"分支
>    识别）。需要更敏感可下调该值；
> 2. 行为状态的回收窗口由后台 reaper 决定：**常态按 `behavior_idle_reset_sec`
>    （默认 600s）**，只有状态数超过硬上限时才切到 30 秒的激进窗口。
>    此前实现里 30 秒窗口是常态，会把间隔较长的访问者状态反复清空；
> 3. `captcha_gen_max_per_sec` 由硬编码 30/s 变为可配置，缺省
>    `max(new_ip_qps_max, 200)`。调高会按比例增加 CPU 与内存占用
>    （实测单张约 1.5ms、约 1.67KB）。
>
> 另：客户端 IP 解析相关的 `trusted_proxies` / `trust_local_proxy` 语义未变，
> 但**若从 1.0.1 及更早版本升级**，仍需按 1.0.2 的说明配置 `trusted_proxies`。
> 上述白名单并发写崩溃只影响**启用** `ip_whitelist` / `ip_blacklist` 的部署，
> 无需为此改动配置。

### 测试

- `ip_whitelist_test.go`：并发命中白名单不得崩溃。**注意其失效形态是进程
  崩溃（`fatal error`）而非测试 FAIL**，同包其它用例结果会一并丢失。
- `behavior_sweep_test.go`：满容量（20 万条活跃 IP）下热路径必须 O(1)；
  `overCap` 由请求路径自然置位；
- `captcha_evict_test.go`：淘汰算法契约——删除条数恒等于超出量、规模精确回落、
  跨桶时最旧优先、单桶内只保证条数、极端到期时间不越界；
- `sweep_order_test.go`：热路径无清扫；分桶淘汰保留最新条目；
  常态回收用 `idle_reset` 而非短窗口；单 IP 路径集合有界；
- `captcha_quantize_test.go`：量化确实更小、调色板不溢出、噪点消失率与数字
  最坏对比度在阈值内；`config_derive_test.go`：产能推导与条目上限联动（含天花板）；
- `ratelimit_log_test.go` / `ratelimit_throttle_bound_test.go`：拦截日志必须限频；
  限频 map 必须有界（含"完全不调用 `gc()` 也有界"），这是与"限频是否生效"
  不同的失效模式；
- `whitelist_bench_test.go` / `contains_stages_bench_test.go` /
  `contains_scaling_bench_test.go`：固化"不做解析缓存"的决策依据与实测数据，
  并记录两个被否证的诱惑（自写 IPv4 快速解析更慢；并发场景用"墙钟÷总数"
  会低估约 10 倍）。

## [1.0.3] - 2026-09-30

修复 1.0.2 引入的回归：WAF 侧取不到真实客户端 IP。

### 修复

- **修复 Coraza 的 `REMOTE_ADDR` 退化为直连对端地址**（1.0.2 引入的回归）。
  1.0.2 统一客户端 IP 口径时移除了把解析结果写回 `r.RemoteAddr` 的中间件，
  而 Coraza 只认 `http.Request.RemoteAddr`（内部用 `ProcessConnection` 填
  `REMOTE_ADDR`/`REMOTE_PORT`，既不读 `X-Forwarded-For` 也无 realip 配置项），
  于是前置 nginx 同机部署时 WAF 看到的全是 `127.0.0.1`：
  - 规则里的 `REMOTE_ADDR` 判定失真——CRS 的 `@ipMatch`、IP 白/黑名单类规则
    要么恒命中、要么恒不命中；
  - 命中日志 `[client "127.0.0.1"]` 失去取证价值，无法定位攻击者。

  现在由 `util.RealIPMiddleware` 把解析结果写回 `RemoteAddr`，并挂到**整个中间件链
  的最外层**（1.0.1 及以前它挂在 WAF 内层，位置本身也是错的）；端口沿用原始对端的
  真实端口，不再写死 `:0`。

### 说明

- 其余以 IP 为判据的模块（频率限制、CC 防御、IP 归属、白/黑名单、访问日志、
  转发给后端的 `X-Forwarded-For`）在 1.0.2 中不受影响，它们都走 `util.ClientIP`；
  本次仅修复 Coraza 这条旁路。

### 测试

- `internal/util/realip_test.go`：`TestCorazaSeesResolvedClientIP` 用**真实 Coraza
  引擎**跑 `@ipMatch` 规则做双向断言（装了中间件命中、没装则不命中），确保该用例
  确实能抓住这次回归；另有 5 组用例覆盖 `RemoteAddr` 重写契约（取 XFF 链尾、
  端口保留、对端不可信时忽略伪造 XFF、IPv6）。

## [1.0.2] - 2026-09-26

安全修复版。**包含一项行为变更**，升级前请先阅读「升级注意」。

### 安全

- **修复客户端 IP 可被伪造**（原 `internal/util/util.go` 的 `ClientIPFromRequest`）：
  旧实现无条件采信客户端自填的 `X-Forwarded-For` 的**第一段**。而标准 nginx 配置
  （`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`）会保留客户端自带的
  XFF 再追加真实地址，伪造值恰好留在链首。攻击者据此可以：
  - 每次请求更换 XFF，**完全绕过**每 IP / 热点路径 / 子网限流；
  - 自称国内住宅 IP，绕过「拦截国外 IP」「拦截云厂商/IDC」判定；
  - 自称可信 IP，伪造他人 IP 使正常用户被拉黑；
  - `ip_whitelist` 命中 `127.0.0.1` 等条目时**直通全部防护**（含 WAF）。

  现在客户端 IP 的解析遵循「可信代理」模型（与 nginx `set_real_ip_from`、
  Tomcat `RemoteIpValve` 的 `internalProxies` 同源）：仅当直连对端本身可信时才采信转发头，
  并且**从 XFF 链从右往左**跳过可信代理、取第一个不可信地址。转发头中的每一段都会做
  IP 合法性校验，非法值丢弃。

### 新增

- 配置项 `trusted_proxies`：可信反向代理地址（CIDR 或单个 IP）；
- 配置项 `trust_local_proxy`（默认 `true`）：是否额外信任本机回环
  （`127.0.0.0/8`、`::1`）转发的转发头，对应「nginx 与 warden 同机」这一最常见部署，
  开箱即可取到真实客户端 IP；
- 管理后台**「基本设置 → 真实客户端 IP」**页可在线配置上述两项，含前端校验
  （非法条目、`/0`~`/8` 过宽网段会逐条提示）；
- 启动日志会明确打印当前生效的 IP 解析策略（配置了几条 + 是否信任本机回环 /
  仅信任本机回环 / 完全不信任转发头），并在 `trusted_proxies` 覆盖全网段时告警；
- 保存配置时校验 `trusted_proxies`，非法条目或 `0.0.0.0/0`、`::/0` 等全网段会返回
  400 与具体错误信息，不再静默忽略。

### 修复

- **修复管理后台切换菜单后仪表盘图表空白**：图表容器由 `v-if` 卸载重建，而 ECharts
  实例仍绑定在已脱离文档的旧节点上，后续渲染全部画到废弃节点。
  现在每次渲染前校验实例绑定的节点是否仍是当前页面的那个（`web/admin.html`）；
  离开仪表盘时主动 dispose，切回时重建；
- 转发给业务后端的 `X-Forwarded-For` / `X-Real-IP` 改为按解析结果**覆盖**，
  不再把客户端自带的伪造链透传下去（原先会把漏洞传播到后端）；
  反向代理由 `Director` 改为 `Rewrite`——`Director` 路径下
  `httputil.ReverseProxy` 会在回调之后无条件用 `req.RemoteAddr` 覆盖 XFF；
- 管理后台补上 `onBeforeUnmount`：清理状态轮询定时器、窗口 `resize` 监听
  （原为匿名函数，无法解绑）与全部 ECharts 实例。

### 升级注意

> 从 1.0.1 及更早版本升级，**若 nginx / LB 与 warden 不在同一台机器**，
> 需把该代理的地址或网段填入 `trusted_proxies`；否则升级后日志与拦截判定会先看到
> nginx 的 IP（真实 IP 解析结果与升级前不同）。**同机部署无需任何改动。**
>
> 容器部署注意：若端口用 `-p` 发布，docker-proxy 会把远端连接的对端地址改写成
> `127.0.0.1`，请设 `"trust_local_proxy": false` 并显式配置 `trusted_proxies`。

### 测试

- `internal/util/clientip_test.go`：覆盖伪造 XFF/X-Real-IP、多级可信代理、
  链首伪造、非法段、IPv6、单个 IP 与 `/32` 语义、空/畸形 `RemoteAddr`、
  本机回环信任开关等场景；
- `internal/router/xff_test.go`：校验转发到后端的头是解析后的真实 IP，
  伪造值不再出现在转发链中；
- `internal/admin/server_test.go`：校验 `trusted_proxies` 的前置校验（13 组用例）
  与保存接口拒绝全网段且不落库。

## [1.0.1]

1.0.2 之前的版本，变更未逐条记录。

[1.2.0]: https://github.com/xwjiang2003/warden/compare/v1.0.4...v1.2.0
[1.0.4]: https://github.com/xwjiang2003/warden/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/xwjiang2003/warden/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/xwjiang2003/warden/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/xwjiang2003/warden/releases/tag/v1.0.1
