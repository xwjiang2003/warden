# IP归属拦截

<cite>
**本文引用的文件**   
- [ip_check.go](file://internal/proxy/ip_check.go)
- [ip_whitelist.go](file://internal/proxy/ip_whitelist.go)
- [access.go](file://internal/proxy/access.go)
- [config.go](file://internal/config/config.go)
- [diagnostics.go](file://internal/admin/diagnostics.go)
- [README.md](file://README.md)
- [Dockerfile](file://Dockerfile)
- [package.ps1](file://package.ps1)
- [admin.html](file://web/admin.html)
- [ip_check_ipv6_test.go](file://internal/proxy/ip_check_ipv6_test.go)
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
10. [附录：配置项速查](#附录配置项速查)

## 简介
IP 归属拦截用于在请求进入业务前，基于离线 IP 归属库对公网 IPv4 进行地域与 ISP 判断，并按策略拦截“国外 IP”和“云厂商/IDC IP”。同时提供白名单机制，让受信任的 IP 段跳过归属检测、CC 防御、限流与防火墙自动拉黑等链路。该功能通过可独立开关的“国外拦截”和“云厂商拦截”实现精细化控制，并提供诊断告警辅助人工决策。

针对公网 IPv6，由于离线归属库仅覆盖 IPv4，系统新增 `ipv6_policy` 策略，支持放行、挑战或阻断三种处置方式，避免公网 IPv6 地址静默绕过 IP 归属拦截规则。

## 项目结构
IP 归属拦截相关能力分布在以下位置：
- 归属检测与拦截判定：`internal/proxy/ip_check.go`
- 白名单匹配与中间件：`internal/proxy/ip_whitelist.go`
- 黑名单与 URL 规则中间件：`internal/proxy/access.go`
- 配置模型与默认值：`internal/config/config.go`
- 管理端诊断告警（误拦截提示）：`internal/admin/diagnostics.go`
- 离线数据库路径与打包说明：`README.md`、`Dockerfile`、`package.ps1`
- 管理界面说明：`web/admin.html`
- IPv6 策略行为测试：`internal/proxy/ip_check_ipv6_test.go`

```mermaid
graph TB
A["客户端请求"] --> B["WhitelistMiddleware<br/>命中则直接放行到 WAF+代理"]
B --> C["BlocklistMiddleware<br/>黑名单命中即拦截"]
C --> D["IPRegionChecker<br/>IPv6 策略 + 国外/云厂商拦截"]
D --> E["后续防护链<br/>CC/限流/防火墙/WAF"]
D --> F["离线库 data/ip2region.xdb"]
```

**图表来源** 
- [ip_whitelist.go:118-136](file://internal/proxy/ip_whitelist.go#L118-L136)
- [access.go:15-31](file://internal/proxy/access.go#L15-L31)
- [ip_check.go:22-66](file://internal/proxy/ip_check.go#L22-L66)

**章节来源**
- [ip_check.go:1-269](file://internal/proxy/ip_check.go#L1-L269)
- [ip_whitelist.go:1-137](file://internal/proxy/ip_whitelist.go#L1-L137)
- [access.go:1-92](file://internal/proxy/access.go#L1-L92)
- [config.go:228-241](file://internal/config/config.go#L228-L241)

## 核心组件
- IPRegionChecker：加载并查询 `data/ip2region.xdb`，返回国家与 ISP；按开关决定是否拦截“国外”或“云厂商”。
- IPv6 策略处理：对公网 IPv6 地址按 `ipv6_policy` 执行放行、挑战或阻断；非公网 IPv6 与 IPv4 统一走既有逻辑。
- IPWhitelist：解析 CIDR 列表，提供高性能线性匹配；命中后跳过归属检测、CC、限流、防火墙自动拉黑，但仍经过 WAF 与反向代理。
- 配置模型：`IPCheckConfig` 提供 `block_foreign`、`block_cloud` 与 `ipv6_policy`；`IPWhitelistConfig` 提供 `enabled` 与 `cidrs`。

关键职责与交互：
- 归属检测读取离线库，仅对公网 IPv4 生效；私有/回环/组播等地址直接放行。
- 公网 IPv6 不依赖离线库，按策略直接决定动作，确保 IPv6 安全语义在库缺失时仍可生效。
- 云厂商识别采用中文子串匹配 + 英文词元精确匹配，避免通用词误杀。
- 白名单优先于归属检测执行，命中即绕过后续安全链路。

**章节来源**
- [ip_check.go:22-66](file://internal/proxy/ip_check.go#L22-L66)
- [ip_check.go:129-207](file://internal/proxy/ip_check.go#L129-L207)
- [ip_check.go:217-257](file://internal/proxy/ip_check.go#L217-L257)
- [ip_whitelist.go:22-58](file://internal/proxy/ip_whitelist.go#L22-L58)
- [config.go:243-267](file://internal/config/config.go#L243-L267)

## 架构总览
IP 归属拦截的执行顺序与优先级如下：
1. 白名单检查：命中则直接放行到 WAF 与反向代理，跳过 CC、限流、防火墙自动拉黑。
2. 黑名单检查：命中即静默断连并记录攻击日志。
3. IPv6 策略判定：公网 IPv6 按 `ipv6_policy` 放行、挑战或阻断；非公网 IPv6 与 IPv4 继续后续流程。
4. IP 归属检测：根据 `block_foreign` 与 `block_cloud` 决定是否拦截。
5. 后续防护链：CC 防御、限流、防火墙、WAF 等。

```mermaid
sequenceDiagram
participant Client as "客户端"
participant WL as "白名单中间件"
participant BL as "黑名单中间件"
participant IC as "IPRegionChecker"
participant Chain as "后续防护链"
Client->>WL : 请求
WL->>WL : contains(ip)
alt 命中白名单
WL-->>Client : 放行至 WAF+代理
else 未命中
WL->>BL : 继续
BL->>BL : contains(ip)
alt 命中黑名单
BL-->>Client : 403 阻断
else 未命中
BL->>IC : classify(ip)
alt 公网 IPv6 且策略为 challenge/block
IC-->>Client : 下发挑战或 403
else 非公网 IPv6 或 IPv4
IC->>Chain : 继续处理
end
end
end
```

**图表来源**
- [ip_whitelist.go:118-136](file://internal/proxy/ip_whitelist.go#L118-L136)
- [access.go:15-31](file://internal/proxy/access.go#L15-L31)
- [ip_check.go:244-257](file://internal/proxy/ip_check.go#L244-L257)

## 详细组件分析

### IP 归属检测与拦截（IPRegionChecker）
- 离线库加载：从可执行目录下的 `data/ip2region.xdb` 读取二进制数据，校验最小头部长度，记录版本与大小。
- 搜索算法：两级搜索——向量索引定位块，段内二分查找 IPv4 段；段起止 IP 按小端序读取，确保字节非对称 IP 正确匹配。
- 分类逻辑：解析区域字符串为“国家|省份|城市|ISP|国家代码”，提取国家与 ISP；非公网地址直接放行。
- 拦截判定：
  - 国外拦截：国家不为空、非“中国”、非“Reserved”、不含“内网/局域网”时视为国外。
  - 云厂商拦截：中文品牌名子串匹配；英文品牌名按词元精确匹配，避免通用词误判。
  - 开关独立：`block_foreign` 与 `block_cloud` 分别控制，互不影响。
- IPv6 策略：公网 IPv6 按 `ipv6_policy` 执行放行、挑战或阻断；非公网 IPv6 与 IPv4 统一放行，保持语义一致。

```mermaid
flowchart TD
Start(["开始"]) --> Parse["解析 IP"]
Parse --> Public{"是否公网?"}
Public -- "否" --> Allow["放行(不做归属判断)"]
Public -- "是" --> Type{"是否为公网 IPv6?"}
Type -- "是" --> Policy{"按 ipv6_policy"}
Policy -- "pass" --> Pass["放行"]
Policy -- "challenge" --> Challenge["下发挑战"]
Policy -- "block" --> Block["阻断"]
Type -- "否" --> Search["向量索引 + 段内二分"]
Search --> Region{"找到区域?"}
Region -- "否" --> Pass
Region -- "是" --> Classify["提取国家/ISP"]
Classify --> Foreign{"block_foreign 且 国外?"}
Foreign -- "是" --> BlockForeign["拦截: foreign:<国家>"]
Foreign -- "否" --> Cloud{"block_cloud 且 云厂商?"}
Cloud -- "是" --> BlockCloud["拦截: cloud:<ISP>"]
Cloud -- "否" --> Pass
```

**图表来源**
- [ip_check.go:45-66](file://internal/proxy/ip_check.go#L45-L66)
- [ip_check.go:68-127](file://internal/proxy/ip_check.go#L68-L127)
- [ip_check.go:129-207](file://internal/proxy/ip_check.go#L129-L207)
- [ip_check.go:217-257](file://internal/proxy/ip_check.go#L217-L257)

**章节来源**
- [ip_check.go:22-66](file://internal/proxy/ip_check.go#L22-L66)
- [ip_check.go:68-127](file://internal/proxy/ip_check.go#L68-L127)
- [ip_check.go:129-207](file://internal/proxy/ip_check.go#L129-L207)
- [ip_check.go:217-257](file://internal/proxy/ip_check.go#L217-L257)

### IPv6 地理信息处理策略
- 策略常量：`pass`（默认放行）、`challenge`（中风险挑战）、`block`（直接 403）。
- 公网判定：`isPublicIPv6` 区分公网 IPv6 与非公网、IPv4 及非法地址；IPv4-mapped IPv6 按 IPv4 处理。
- 动作语义：公网 IPv6 按策略返回对应动作与原因；非公网 IPv6 与 IPv4 一律放行，与 IPv4 侧“非公网直接放行”保持一致。
- 集成顺序：`regionAction` 先判定 IPv6 策略，再走 IPv4 归属库，确保 IPv6 策略在库缺失时仍生效。

**章节来源**
- [config.go:31-37](file://internal/config/config.go#L31-L37)
- [config.go:243-267](file://internal/config/config.go#L243-L267)
- [ip_check.go:217-257](file://internal/proxy/ip_check.go#L217-L257)
- [ip_check_ipv6_test.go:12-86](file://internal/proxy/ip_check_ipv6_test.go#L12-L86)

### 云厂商 IP 识别方法
- 中文品牌名：包含“阿里云/腾讯云/华为云/百度云/京东云/金山云/青云/优刻得/世纪互联/网宿/数据港/光环新网/数据中心/idc/机房”等关键词即命中。
- 英文品牌名：按词元精确匹配“amazon/aws/azure/microsoft/google/digitalocean/vultr/linode/ovh/hetzner/alibaba/aliyun/tencent/huawei/ucloud/qingcloud”，避免“aws”误判“laws”、“cloud”误判“CloudFiber”。
- 收窄原则：不再使用 host/vps/server/cloud 等通用英文词，降低虚拟主机与企业专线误杀风险。

**章节来源**
- [ip_check.go:28-43](file://internal/proxy/ip_check.go#L28-L43)
- [ip_check.go:163-187](file://internal/proxy/ip_check.go#L163-L187)

### 白名单机制与管理
- 数据结构：维护一组已解析的 `net.IPNet`，构造时支持单个 IP（自动补 /32）与 CIDR。
- 匹配性能：无缓存线性扫描；命中路径极快（首个网段命中即返回），未命中开销随 CIDR 条数线性增长。
- 日志限频：首次命中打印日志，上限 10000 条后静默停止，避免刷屏。
- 行为：命中白名单的请求跳过归属检测、CC、限流、防火墙自动拉黑，但仍经过 WAF 与反向代理。

```mermaid
classDiagram
class IPWhitelist {
-nets []*net.IPNet
-loggedCount int64
-logged sync.Map
+NewIPWhitelist(cidrs)
+contains(ip) bool
+shouldLog(ip) bool
}
class WhitelistMiddleware {
+ServeHTTP(w, r)
}
IPWhitelist --> WhitelistMiddleware : "被调用"
```

**图表来源**
- [ip_whitelist.go:22-58](file://internal/proxy/ip_whitelist.go#L22-L58)
- [ip_whitelist.go:60-82](file://internal/proxy/ip_whitelist.go#L60-L82)
- [ip_whitelist.go:84-136](file://internal/proxy/ip_whitelist.go#L84-L136)

**章节来源**
- [ip_whitelist.go:15-58](file://internal/proxy/ip_whitelist.go#L15-L58)
- [ip_whitelist.go:60-82](file://internal/proxy/ip_whitelist.go#L60-L82)
- [ip_whitelist.go:84-136](file://internal/proxy/ip_whitelist.go#L84-L136)

### 黑名单与 URL 规则
- 黑名单中间件：命中即记录攻击日志、输出 403 阻断页面。
- URL 规则：规范化路径后，黑名单命中阻断；白名单命中跳过限流/CC，但仍经 WAF。

**章节来源**
- [access.go:15-31](file://internal/proxy/access.go#L15-L31)
- [access.go:33-92](file://internal/proxy/access.go#L33-L92)

### 配置选项说明
- IP 归属检测：
  - `ip_check.block_foreign`：是否拦截国外 IP（缺省 true）。
  - `ip_check.block_cloud`：是否拦截云厂商/IDC（缺省 true）。
  - `ip_check.ipv6_policy`：公网 IPv6 处置策略，取值 `pass`（默认）、`challenge`、`block`。
- 白名单：
  - `ip_whitelist.enabled`：是否启用。
  - `ip_whitelist.cidrs`：CIDR 列表，支持单个 IP（自动补 /32）。
- 其他相关：
  - `trusted_proxies`：可信反向代理地址，仅采信其 X-Forwarded-For/X-Real-IP。
  - `trust_local_proxy`：是否额外信任本机回环转发头（容器场景建议关闭）。

**章节来源**
- [config.go:243-267](file://internal/config/config.go#L243-L267)
- [config.go:70-81](file://internal/config/config.go#L70-L81)

### 离线数据库使用方法与更新策略
- 数据库位置：`data/ip2region.xdb`，位于可执行目录下的 `data` 文件夹。
- 启动加载：程序启动时读取该文件，校验头部长度并记录版本与大小；缺失或过小将降级不拦国外 IP。
- 打包与镜像：
  - README 明确列出 `data/ip2region.xdb` 为必需文件。
  - Dockerfile 显式 COPY 该文件进镜像。
  - package.ps1 在构建时复制该文件，若缺失会给出警告并可加 `-SkipIPDB` 排除。
- 更新策略：替换 `data/ip2region.xdb` 后重启服务即可生效；建议在灰度环境验证后再全量替换。

**章节来源**
- [ip_check.go:45-66](file://internal/proxy/ip_check.go#L45-L66)
- [README.md:314](file://README.md#L314)
- [Dockerfile:51](file://Dockerfile#L51)
- [package.ps1:71-75](file://package.ps1#L71-L75)

### 误拦截问题的排查与解决方法
- 诊断告警：当“IP 归属拦截”占比较高（≥50%）时，管理端提示人工评估是否关闭 `block_foreign` 或为真实海外 IP 段添加白名单。
- 常见原因：
  - 海外访问属正常业务但未加入白名单。
  - 云厂商 IP 被误判（可通过调整 `block_cloud` 或扩展白名单缓解）。
  - 离线库缺失导致降级（此时不会拦截国外 IP，但黑盒触发不到“IP 归属”）。
  - 公网 IPv6 未按预期处置（需检查 `ipv6_policy` 配置）。
- 解决步骤：
  1. 确认 `data/ip2region.xdb` 存在且可读。
  2. 在 `ip_whitelist.cidrs` 中添加受信任的海外 IP 段。
  3. 按需关闭 `block_foreign` 或 `block_cloud`。
  4. 调整 `ip_check.ipv6_policy` 以匹配业务需求。
  5. 观察管理端“geo_overblock”告警是否消除。

**章节来源**
- [diagnostics.go:147-171](file://internal/admin/diagnostics.go#L147-L171)
- [admin.html:853](file://web/admin.html#L853)

## 依赖关系分析
- IPRegionChecker 依赖离线库 `data/ip2region.xdb`，并通过 `util.ExecutableDir()` 定位路径。
- IPWhitelist 依赖标准库 `net` 进行 CIDR 解析与匹配，无外部依赖。
- 配置模型集中定义在 `internal/config/config.go`，供各模块消费。
- IPv6 策略常量与归一化逻辑由 `config.IPv6PolicyOrDefault` 提供，确保非法值回退默认放行。

```mermaid
graph LR
Config["config.Config"] --> IPCheck["IPCheckConfig"]
Config --> WLConf["IPWhitelistConfig"]
IPCheck --> Checker["IPRegionChecker"]
WLConf --> WL["IPWhitelist"]
Checker --> DB["data/ip2region.xdb"]
IPCheck --> IPv6["IPv6 策略常量"]
```

**图表来源**
- [config.go:243-267](file://internal/config/config.go#L243-L267)
- [ip_check.go:45-66](file://internal/proxy/ip_check.go#L45-L66)
- [ip_whitelist.go:60-82](file://internal/proxy/ip_whitelist.go#L60-L82)

**章节来源**
- [config.go:243-267](file://internal/config/config.go#L243-L267)
- [ip_check.go:45-66](file://internal/proxy/ip_check.go#L45-L66)
- [ip_whitelist.go:60-82](file://internal/proxy/ip_whitelist.go#L60-L82)

## 性能考量
- 白名单匹配：
  - 命中路径约 26ns，未命中路径约 81ns（8 条 CIDR 实测）。
  - 未命中开销随 CIDR 条数线性增长；超过 100 条需重新评估数据结构（如 trie 或预计算掩码）。
  - 刻意不使用缓存以避免并发写崩溃与全局锁瓶颈。
- 归属检测：
  - 向量索引 + 段内二分，时间复杂度低；仅对公网 IPv4 生效，私有地址直接放行。
  - 离线库内存常驻，读多写少，适合高并发场景。
- IPv6 策略：
  - 公网 IPv6 判定不依赖离线库，仅做地址类型判断与策略分支，开销极低。
  - 策略判定优先于归属检测，确保 IPv6 安全语义在库缺失时仍生效。

[本节为通用性能指导，不直接分析具体文件]

## 故障排查指南
- 离线库缺失：
  - 现象：`ip_check` 降级，不拦截国外 IP；管理端“IP 归属”黑盒触发不到。
  - 处理：确保 `data/ip2region.xdb` 存在且可读；Docker 部署需确保持久卷包含该文件。
- 误拦截率高：
  - 现象：管理端“geo_overblock”告警占比 ≥50%。
  - 处理：评估业务地域分布，必要时关闭 `block_foreign` 或添加白名单。
- 云厂商误判：
  - 现象：正常用户来自云厂商 IP 被拦截。
  - 处理：调整 `block_cloud` 或扩展白名单；注意英文词元精确匹配语义。
- IPv6 策略异常：
  - 现象：公网 IPv6 未按预期放行、挑战或阻断。
  - 处理：检查 `ip_check.ipv6_policy` 配置；确认非公网 IPv6 始终放行；参考测试用例验证行为。

**章节来源**
- [ip_check.go:45-66](file://internal/proxy/ip_check.go#L45-L66)
- [ip_check.go:217-257](file://internal/proxy/ip_check.go#L217-L257)
- [diagnostics.go:147-171](file://internal/admin/diagnostics.go#L147-L171)

## 结论
IP 归属拦截通过离线库与精细化的云厂商识别，结合独立的国外/云厂商拦截开关，提供了灵活且可控的安全策略。新增的 IPv6 策略机制弥补了公网 IPv6 静默绕过的安全缺口，使 IPv4 与 IPv6 在安全语义上保持一致。白名单机制在高吞吐场景下保持极低开销，并有效规避误拦截。配合管理端诊断告警与离线库更新策略，可在保障安全的同时兼顾用户体验与运维可观测性。

[本节为总结性内容，不直接分析具体文件]

## 附录：配置项速查
- IP 归属检测
  - `ip_check.block_foreign`：布尔，缺省 true。
  - `ip_check.block_cloud`：布尔，缺省 true。
  - `ip_check.ipv6_policy`：字符串，取值 `pass`（默认）、`challenge`、`block`。
- 白名单
  - `ip_whitelist.enabled`：布尔。
  - `ip_whitelist.cidrs`：字符串数组，支持 CIDR 与单 IP（自动补 /32）。
- 可信代理
  - `trusted_proxies`：字符串数组，CIDR 或单 IP。
  - `trust_local_proxy`：布尔指针，缺省 true；容器场景建议 false。

**章节来源**
- [config.go:243-267](file://internal/config/config.go#L243-L267)
- [config.go:70-81](file://internal/config/config.go#L70-L81)