# CC攻击防护

<cite>
**本文引用的文件**
- [README.md](file://README.md)
- [config.json](file://config.json)
- [internal/proxy/cc_defense.go](file://internal/proxy/cc_defense.go)
- [internal/proxy/ip_check.go](file://internal/proxy/ip_check.go)
- [internal/proxy/captcha.go](file://internal/proxy/captcha.go)
- [internal/proxy/challenge_kind.go](file://internal/proxy/challenge_kind.go)
- [internal/proxy/challenge_pow.go](file://internal/proxy/challenge_pow.go)
- [internal/proxy/challenge_slider.go](file://internal/proxy/challenge_slider.go)
- [internal/proxy/session.go](file://internal/proxy/session.go)
- [internal/proxy/greylist.go](file://internal/proxy/greylist.go)
- [internal/config/config.go](file://internal/config/config.go)
- [internal/truststore/truststore.go](file://internal/truststore/truststore.go)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [关键组件详解](#关键组件详解)
6. [依赖关系分析](#依赖关系分析)
7. [性能与内存特性](#性能与内存特性)
8. [配置参数说明](#配置参数说明)
9. [部署与调优建议](#部署与调优建议)
10. [故障排查指南](#故障排查指南)
11. [结论](#结论)

## 简介

本文件面向需要理解并运维 CC 攻击防护系统的读者，重点解释沃盾中 CC 防护的核心原理、验证码体系、违规升级策略、会话管理、配置项含义以及实际部署中的调优方法。

CC 防护的目标不是简单"封 IP"，而是：

- 让真实用户尽量无感通过；
- 让脚本化、泛洪式、扫描式流量付出更高成本；
- 在资源受限环境下保持内存有界、CPU 可控；
- 把"可疑"逐步升级为"可信凭证"或"内核层封禁候选"，而不是直接一刀切。

系统默认以"先挑战、后信任"为基本思路：未可信 IP 进入慢速路径，经过新 IP 泛洪检测、行为检测、每 IP 限速、共享令牌桶等判断，最终可能弹验证码、PoW 或滑动拼图；通过后签发可信会话 Cookie 或晋升可信 IP，从而走高配额通道。

**章节来源**
- [README.md:35-51](file://README.md#L35-L51)
- [README.md:65-79](file://README.md#L65-L79)
- [README.md:188-211](file://README.md#L188-L211)

## 项目结构

CC 防护相关代码集中在 `internal/proxy` 包中，由主处理器统一编排判定顺序。

```mermaid
graph TB
A["请求进入<br/>ServeHTTP"] --> B["验证端点限流<br/>verifyBudget + perIP"]
A --> C["IP 归属检测"]
A --> D["静态资源放行"]
A --> E["可信会话快速通道"]
A --> F["可信 IP 快速通道"]
A --> G["未可信慢速路径"]
G --> H["挑战失败冷却"]
G --> I["灰名单递进"]
G --> J["新 IP 泛洪检测"]
G --> K["行为检测"]
G --> L["每 IP 限速"]
G --> M["共享未信任令牌桶"]
G --> N["访问次数晋升可信"]
```

**图表来源**
- [internal/proxy/cc_defense.go:1350-1549](file://internal/proxy/cc_defense.go#L1350-L1549)

整体流程可概括为：

| 阶段 | 作用 | 典型结果 |
|---|---|---|
| 验证端点前置限流 | 防止挑战答案接口成为 CPU 放大器 | 429 |
| IP 归属 | 拦截国外或云厂商 IP，公网 IPv6 按策略处置 | 403 或中风险挑战 |
| 静态资源 | 避免图片/样式/脚本被误判 | 直接放行 |
| 可信会话 | Cookie 内已验证身份 | 走可信通道 |
| 可信 IP | 累计访问达到阈值或通过挑战 | 走可信通道 |
| 未可信路径 | 泛洪、行为、限速、挑战 | 弹挑战或放行 |

**章节来源**
- [internal/proxy/cc_defense.go:866-893](file://internal/proxy/cc_defense.go#L866-L893)
- [internal/proxy/cc_defense.go:1350-1549](file://internal/proxy/cc_defense.go#L1350-L1549)

## 核心组件

### 可信 IP 晋升机制

可信 IP 由两条路径产生：

1. **访问次数晋升**：同一 IP 在统计窗口内累计访问达到 `trust_ip_min_visits`，即晋升为可信 IP。
2. **验证码通过晋升**：点选验证码、PoW 或滑动拼图通过后，按会话或 IP 发放可信凭证。

可信状态保存在内存 `sync.Map` 中，同时持久化到 SQLite 的 `trusted_ip` 表，重启后可恢复。TTL 过期后自动删除，并清理数据库记录。

```mermaid
flowchart TD
Start(["访问"]) --> CheckTrust["是否已可信且未过期"]
CheckTrust --> |是| FastPath["可信通道放行"]
CheckTrust --> |否| RecordVisit["累计访问次数"]
RecordVisit --> Reached{"达到晋升阈值"}
Reached --> |是| Promote["写入可信映射并持久化"]
Reached --> |否| KeepCount["保留计数并在窗口到期后重置"]
Promote --> FastPath
KeepCount --> NextCheck["继续后续判定"]
```

**图表来源**
- [internal/proxy/cc_defense.go:90-182](file://internal/proxy/cc_defense.go#L90-L182)
- [internal/proxy/cc_defense.go:184-230](file://internal/proxy/cc_defense.go#L184-L230)
- [internal/truststore/truststore.go:13-96](file://internal/truststore/truststore.go#L13-L96)

关键点：

- 计数器有硬上限，防止海量新 IP 撑爆内存。
- 泛洪期不会按访问次数晋升，避免"反复请求凑次数绕过验证码"。
- TTL 过期后重新从 1 开始累计。
- 持久化使用 UTC RFC3339 时间，避免时区比较问题。

**章节来源**
- [internal/proxy/cc_defense.go:144-182](file://internal/proxy/cc_defense.go#L144-L182)
- [internal/proxy/cc_defense.go:195-230](file://internal/proxy/cc_defense.go#L195-L230)
- [internal/truststore/truststore.go:26-96](file://internal/truststore/truststore.go#L26-L96)

### 新 IP 泛洪检测算法

新 IP 泛洪检测维护一个滑动窗口内的"最近出现时间"表：

- 若 IP 在 `flood_sliding_window_sec` 内出现过，视为老 IP；
- 否则视为新 IP；
- 在检查窗口 `new_ip_check_sec` 内，若新 IP 占比超过 `new_ip_ratio_block`，且请求数超过 `new_ip_check_min_reqs`，则判定为泛洪。

```mermaid
flowchart TD
Req(["请求进入"]) --> Seen{"seen 表中是否存在<br/>且在 seenTTL 内"}
Seen --> |是| Old["标记为老 IP"]
Seen --> |否| New["标记为新 IP"]
Old --> Window["统计窗口"]
New --> Window
Window --> Enough{"请求数 ≥ 最小样本量"}
Enough --> |否| Normal["不判定泛洪"]
Enough --> |是| Ratio{"新 IP 占比 ≥ 阈值"}
Ratio --> |是| Flood["判定泛洪"]
Ratio --> |否| Normal
```

**图表来源**
- [internal/proxy/cc_defense.go:394-510](file://internal/proxy/cc_defense.go#L394-L510)

防御要点：

- 记录表有硬上限，超限时先清过期项，仍满则整体重建。
- 窗口重置时会惰性清理过期条目。
- 日志打印限频，避免大流量下每条请求都写日志拖垮 CPU。

**章节来源**
- [internal/proxy/cc_defense.go:413-510](file://internal/proxy/cc_defense.go#L413-L510)

### 行为分析模型

行为检测用于识别脚本化 bot，主要依据两个特征：

1. **请求间隔过于均匀**：连续 5 次以上间隔极差小于平均值 20%，且最大间隔小于 2 秒。
2. **路径单一**：累计请求数达到 `behavior_path_reqs_min`，但不同路径数不超过 `behavior_path_count_max`。

```mermaid
flowchart TD
Enter(["请求进入行为检测"]) --> Idle{"空闲超过 idleReset"}
Idle --> |是| DropState["清空该 IP 行为状态"]
Idle --> |否| Interval["计算与上次请求间隔"]
DropState --> UpdateLast["更新 lastSeen"]
Interval --> Uniform{"间隔是否过于均匀"}
Uniform --> |是| BotLike["判定为脚本"]
Uniform --> |否| Path["记录路径集合与累计请求数"]
Path --> SinglePath{"累计请求足够且路径过少"}
SinglePath --> |是| BotLike
SinglePath --> |否| Normal["正常"]
UpdateLast --> Normal
```

**图表来源**
- [internal/proxy/cc_defense.go:512-714](file://internal/proxy/cc_defense.go#L512-L714)

内存保护：

- 单 IP 最多记录 64 个不同路径。
- 行为状态总数硬上限为 20 万。
- 常态按 `behavior_idle_reset_sec` 回收；极端场景才切换到 30 秒激进窗口。
- 回收放在后台 reaper，不在请求热路径做 O(n) 遍历。

**章节来源**
- [internal/proxy/cc_defense.go:512-714](file://internal/proxy/cc_defense.go#L512-L714)
- [internal/proxy/cc_defense.go:1065-1110](file://internal/proxy/cc_defense.go#L1065-L1110)

### 违规升级策略

违规升级采用"次数 + 持续性"双条件闸门：

- 每次泛洪或灰名单顽固档持续失败会调用 `ReportOffender`；
- 当违规次数达到 `firewall_offender_limit`，并且从首次违规至今持续超过 `offender_persist_sec`，才上报防火墙封禁候选；
- 短暂爆发只留在内存计数和验证码挑战，避免一次性 IP 也建立防火墙规则导致规则膨胀。

```mermaid
stateDiagram-v2
[*] --> 正常
正常 --> 记录违规 : "泛洪或顽固灰名单失败"
记录违规 --> 记录违规 : "继续违规"
记录违规 --> 防火墙候选 : "次数达标且持续时长达标"
记录违规 --> 正常 : "挑战通过清除违规"
防火墙候选 --> 正常 : "挑战通过解除拉黑"
```

**图表来源**
- [internal/proxy/cc_defense.go:1044-1063](file://internal/proxy/cc_defense.go#L1044-L1063)
- [internal/proxy/greylist.go:100-152](file://internal/proxy/greylist.go#L100-L152)

**章节来源**
- [internal/proxy/cc_defense.go:1044-1063](file://internal/proxy/cc_defense.go#L1044-L1063)
- [internal/proxy/greylist.go:100-152](file://internal/proxy/greylist.go#L100-L152)

### 会话管理机制

会话管理分为两部分：

1. **浏览器会话 Cookie**：`__cc_sid`，用于区分同一出口 IP 下的多个用户。
2. **可信会话存储**：验证码/PoW/滑动通过后，把 sid 与签发时间存入有界 map，TTL 为 24 小时，上限 20 万条。

```mermaid
sequenceDiagram
participant Client as "浏览器"
participant Warden as "CCDefenseHandler"
participant Store as "可信会话存储"
participant Next as "上游业务"
Client->>Warden : 携带 __cc_sid
Warden->>Store : 查询 sid 是否有效
alt 有效且未过期
Store-->>Warden : 返回签发时间
Warden->>Next : 走可信通道放行
else 无效或过期
Warden->>Client : 进入未可信慢速路径
Client->>Warden : 完成挑战
Warden->>Store : 签发可信会话
Warden->>Client : 下发 __cc_sid
Warden->>Next : 放行
end
```

**图表来源**
- [internal/proxy/session.go:9-38](file://internal/proxy/session.go#L9-L38)
- [internal/proxy/cc_defense.go:901-973](file://internal/proxy/cc_defense.go#L901-L973)
- [internal/proxy/cc_defense.go:1380-1398](file://internal/proxy/cc_defense.go#L1380-L1398)

会话清理：

- 后台每 5 分钟回收超过 24 小时的会话。
- 插入时若已达上限，先删过期项，仍超则淘汰任意条目到 3/4 水位。
- 每个 IP 的多用户互不影响，因为校验基于 sid。

**章节来源**
- [internal/proxy/session.go:9-38](file://internal/proxy/session.go#L9-L38)
- [internal/proxy/cc_defense.go:901-973](file://internal/proxy/cc_defense.go#L901-L973)
- [internal/proxy/cc_defense.go:1065-1110](file://internal/proxy/cc_defense.go#L1065-L1110)

## 架构总览

CC 防护在主处理器中按固定顺序执行，形成"快路径优先、慢路径兜底"的结构。

```mermaid
flowchart TD
In(["HTTP 请求"]) --> Verify["挑战提交端点限流"]
Verify --> Region["IP 归属与 IPv6 策略"]
Region --> Static["静态资源放行"]
Static --> TrustSess["可信会话快速通道"]
TrustSess --> TrustIP["可信 IP 快速通道"]
TrustIP --> Slow["未可信慢速路径"]
Slow --> FailCool["挑战失败冷却"]
FailCool --> Grey["灰名单递进"]
Grey --> Flood["新 IP 泛洪检测"]
Flood --> Behavior["行为检测"]
Behavior --> PerIP["每 IP 限速"]
PerIP --> Shared["共享未信任令牌桶"]
Shared --> Visit["访问次数晋升"]
Visit --> Next["放行到上游"]
```

**图表来源**
- [internal/proxy/cc_defense.go:1350-1549](file://internal/proxy/cc_defense.go#L1350-L1549)

这个顺序体现了几个设计原则：

- 验证端点必须提前限流，否则会成为 CPU 放大器。
- IP 归属检测先于传统 xdb 判定，公网 IPv6 按显式策略处理，IPv4 再走国外与云厂商拦截。
- 静态资源不参与行为检测，避免一篇文章几十个请求被误伤。
- 可信会话和可信 IP 走独立高配额通道。
- 未可信路径依次用泛洪、行为、限速、挑战来分流。
- 挑战通过后统一进入可信链路，而不是继续留在慢速路径。

**章节来源**
- [internal/proxy/cc_defense.go:1350-1549](file://internal/proxy/cc_defense.go#L1350-L1549)

## 关键组件详解

### 地域与 IPv6 处置

IP 归属检测不再只是"国外或云厂商 IP 直接 403"，而是由统一的 `regionAction` 汇总决策：

- 公网 IPv6 地址先按 `ipv6_policy` 决定放行、中风险挑战或直接 403；
- 非公网 IPv6、私有地址、回环、链路本地、组播或未指定地址一律放行；
- IPv4 地址继续走 `ipChecker.isBlockedBy`，根据 `block_foreign` 与 `block_cloud` 决定是否拦截；
- 中风险挑战对应 `ChallengeMid`，由后续 `serveChallenge` 按风险矩阵选择具体挑战方式；
- 直接拦截计入 `metrics.IPCheckBlocked`，并记录攻击日志。

```mermaid
flowchart TD
Req(["请求进入地域判定"]) --> IsV6{"是否为公网 IPv6"}
IsV6 --> |是| Policy{"ipv6_policy"}
Policy --> |pass| Pass["放行"]
Policy --> |challenge| Challenge["中风险挑战"]
Policy --> |block| Block["403 拦截"]
IsV6 --> |否| HasChecker{"ipChecker 可用且<br/>block_foreign 或 block_cloud 启用"}
HasChecker --> |否| Pass
HasChecker --> |是| Blocked{"xdb 命中国外或云厂商"}
Blocked --> |是| Block
Blocked --> |否| Pass
```

**图表来源**
- [internal/proxy/ip_check.go:210-257](file://internal/proxy/ip_check.go#L210-L257)
- [internal/proxy/cc_defense.go:1360-1375](file://internal/proxy/cc_defense.go#L1360-L1375)

**章节来源**
- [internal/proxy/ip_check.go:210-257](file://internal/proxy/ip_check.go#L210-L257)
- [internal/proxy/cc_defense.go:1360-1375](file://internal/proxy/cc_defense.go#L1360-L1375)
- [internal/config/config.go:31-39](file://internal/config/config.go#L31-L39)
- [internal/config/config.go:244-264](file://internal/config/config.go#L244-L264)

### 验证码系统

验证码系统包含三种挑战类型：

| 挑战类型 | 适用风险档 | 特点 |
|---|---|---|
| 点选数字验证码 | 低、中 | 服务端生成 PNG，用户按 1→2→3→4 点击 |
| PoW 整页挑战 | 低、中、高 | 客户端 JS 求 SHA-256 前缀碰撞，服务端一次哈希校验 |
| 滑动拼图 | 高 | 拖动滑块对齐缺口，校验偏移、时长、轨迹点数 |

#### 点选数字验证码

点选验证码由纯标准库生成：

- 四列固定横坐标、随机纵坐标；
- 数字 1~4 随机分配到各列；
- 加入旋转、噪点、干扰线；
- 使用索引色量化降低 PNG 体积；
- 同一会话复用验证码，避免泛洪期反复刷新冲掉用户正在作答的图片。

```mermaid
flowchart TD
Gen(["生成验证码"]) --> Reuse{"同会话已有未过期验证码"}
Reuse --> |是| ReturnOld["复用旧图片"]
Reuse --> |否| Draw["绘制背景、噪点、数字"]
Draw --> Quantize["索引色量化"]
Quantize --> Encode["PNG 编码并 base64"]
Encode --> Store["登记 id、坐标、IP、会话、过期时间"]
Store --> ReturnNew["返回新验证码"]
```

**图表来源**
- [internal/proxy/captcha.go:122-205](file://internal/proxy/captcha.go#L122-L205)
- [internal/proxy/captcha.go:315-343](file://internal/proxy/captcha.go#L315-L343)

安全与容量控制：

- 单次尝试上限为 5 次；
- 过期时间为 5 分钟；
- 每秒生成数受 `captcha_gen_max_per_sec` 限制；
- 条目上限由"产能 × TTL × 余量"推导，并有 40 万条绝对天花板；
- 超限时淘汰最旧的，不做整体重建，避免在途验证码集体失效。

**章节来源**
- [internal/proxy/captcha.go:23-52](file://internal/proxy/captcha.go#L23-L52)
- [internal/proxy/captcha.go:101-120](file://internal/proxy/captcha.go#L101-L120)
- [internal/proxy/captcha.go:122-205](file://internal/proxy/captcha.go#L122-L205)
- [internal/proxy/captcha.go:207-313](file://internal/proxy/captcha.go#L207-L313)

#### PoW 整页挑战

PoW 挑战把计算压力放到客户端：

- 服务端签发 nonce、difficulty、expires、sig；
- 客户端用 JS 计算 SHA-256，找到满足前缀零 bit 的 solution；
- 服务端只做一次哈希校验；
- 防重放：有效期窗口 + HMAC 绑定 IP 和目标地址 + nonce 一次性消费。

```mermaid
sequenceDiagram
participant Client as "浏览器"
participant Server as "PoWChallenge"
participant Verify as "handlePoWVerify"
Client->>Server : 请求 PoW 挑战
Server-->>Client : 返回 nonce、difficulty、expires、sig
Client->>Client : 本地计算 SHA-256
Client->>Verify : POST solution、nonce、sig
Verify->>Server : 校验签名、有效期、难度、解法
Verify->>Verify : 消费 nonce 防重放
Verify-->>Client : 通过则签发可信身份并重定向
```

**图表来源**
- [internal/proxy/challenge_pow.go:104-117](file://internal/proxy/challenge_pow.go#L104-L117)
- [internal/proxy/challenge_pow.go:158-186](file://internal/proxy/challenge_pow.go#L158-L186)
- [internal/proxy/cc_defense.go:1148-1224](file://internal/proxy/cc_defense.go#L1148-L1224)

难度档位：

- 低风险档使用 `difficulty_min`；
- 高风险档使用 `difficulty_max`；
- 中风险档取中间值；
- 无感验证档使用独立的 `silent_difficulty`，通常更低，保证浏览器无感知。

**章节来源**
- [internal/proxy/challenge_pow.go:24-34](file://internal/proxy/challenge_pow.go#L24-L34)
- [internal/proxy/challenge_pow.go:67-89](file://internal/proxy/challenge_pow.go#L67-L89)
- [internal/proxy/challenge_pow.go:142-186](file://internal/proxy/challenge_pow.go#L142-L186)

#### 滑动拼图

滑动拼图用于高风险场景：

- 服务端生成带缺口的背景图和拼图块；
- 目标缺口位置由 HMAC 签名绑定 sid、ip、targetX、expires；
- 前端拖动滑块，上报偏移、拖动时长、轨迹点数；
- 服务端校验偏移容差、时长下限、轨迹点数下限；
- 通过后立即签发可信会话。

```mermaid
flowchart TD
Serve(["下发滑动挑战"]) --> Sign["HMAC 签名目标缺口"]
Sign --> Store["登记 id、targetX、sid、ip、过期时间"]
Store --> Page["返回背景图、拼图块、表单"]
Page --> Submit["前端提交 x、dur、trail"]
Submit --> SigCheck["校验签名与过期"]
SigCheck --> Delta{"偏移是否在容差内"}
Delta --> |否| Fail["失败冷却并重发挑战"]
Delta --> |是| TimeCheck{"时长与轨迹点数是否达标"}
TimeCheck --> |否| Fail
TimeCheck --> |是| Grant["签发可信会话"]
```

**图表来源**
- [internal/proxy/challenge_slider.go:160-208](file://internal/proxy/challenge_slider.go#L160-L208)
- [internal/proxy/challenge_slider.go:210-286](file://internal/proxy/challenge_slider.go#L210-L286)

**章节来源**
- [internal/proxy/challenge_slider.go:29-58](file://internal/proxy/challenge_slider.go#L29-L58)
- [internal/proxy/challenge_slider.go:160-208](file://internal/proxy/challenge_slider.go#L160-L208)
- [internal/proxy/challenge_slider.go:210-286](file://internal/proxy/challenge_slider.go#L210-L286)

### 三档挑战矩阵

挑战方式由风险档决定：

- 低风险档默认对应无感验证；
- 中风险档默认对点点选验证码；
- 高风险档默认对应滑动拼图；
- 任一档可显式配置为 PoW，但 PoW 引擎未启用时回退点选验证码。

```mermaid
flowchart TD
Level["风险档 Low / Mid / High"] --> Map["读取 challenge_by_risk 配置"]
Map --> Kind["得到 ChallengeKind"]
Kind --> Enabled{"该挑战方式是否可用"}
Enabled --> |否| Fallback["回退点选验证码"]
Enabled --> |是| Serve["分发到 silent / pow / slider / captcha"]
```

**图表来源**
- [internal/proxy/challenge_kind.go:7-40](file://internal/proxy/challenge_kind.go#L7-L40)
- [internal/proxy/cc_defense.go:1125-1146](file://internal/proxy/cc_defense.go#L1125-L1146)

**章节来源**
- [internal/proxy/challenge_kind.go:7-40](file://internal/proxy/challenge_kind.go#L7-L40)
- [internal/config/config.go:322-328](file://internal/config/config.go#L322-L328)
- [internal/config/config.go:449-454](file://internal/config/config.go#L449-L454)

### 灰名单递进

灰名单递进是挑战失败后的渐进式处理：

1. 挑战失败累计达到 `escalate_after_failures` 次 → 进入灰名单（限速档）。
2. 灰名单内再次失败 → 进入顽固灰名单（必弹挑战）。
3. 顽固灰名单内持续失败且满足违规双条件 → 上报 `ReportOffender`，可能触发防火墙封禁。
4. 每级 TTL 到期自动降级或恢复。

```mermaid
stateDiagram-v2
[*] --> 正常
正常 --> 灰名单 : "连续失败达到升级次数"
灰名单 --> 顽固灰名单 : "灰名单内再次失败"
顽固灰名单 --> 灰名单 : "顽固 TTL 到期降级"
灰名单 --> 正常 : "灰名单 TTL 到期"
顽固灰名单 --> 正常 : "挑战通过解除"
```

**图表来源**
- [internal/proxy/greylist.go:12-46](file://internal/proxy/greylist.go#L12-L46)
- [internal/proxy/greylist.go:100-152](file://internal/proxy/greylist.go#L100-L152)
- [internal/proxy/greylist.go:154-233](file://internal/proxy/greylist.go#L154-L233)

**章节来源**
- [internal/proxy/greylist.go:12-46](file://internal/proxy/greylist.go#L12-L46)
- [internal/proxy/greylist.go:100-152](file://internal/proxy/greylist.go#L100-L152)
- [internal/proxy/greylist.go:154-233](file://internal/proxy/greylist.go#L154-L233)

## 依赖关系分析

CC 防护处理器依赖多个子模块，形成清晰的职责边界。

```mermaid
classDiagram
class CCDefenseHandler {
+ServeHTTP(w, r)
+serveChallenge(w, r, ip, level)
+blockIfBotLike(w, r, ip) bool
+blockIfSessionAnomaly(w, r, ip) bool
+regionAction(ip) (string, string)
+ReportOffender(ip)
+reaper()
}
class ipTrustTracker {
+isTrusted(ip) bool
+recordVisit(ip) bool
+setTrusted(ip)
+sweepExpired() int
+restore()
}
class newIPFloodDetector {
+isFlooding(ip) bool
+floodActive() bool
+floodRatio() int
}
class ipBehaviorTracker {
+isBotLike(ip, path) bool
+sweep(now)
}
class tokenBucket {
+allow() bool
}
class captchaStore {
+generate(sid, ip) (id, imgB64, err)
+verify(id, sid, ip, clicks) bool
+sweep(now) int
}
class trustedSessionStore {
+Load(k) (time, bool)
+Store(k, t)
+sweep(now) int
}
class greyList {
+recordFail(ip, level)
+status(ip) (state, level)
+allow(ip) bool
+sweepExpired(now)
}
CCDefenseHandler --> ipTrustTracker : "可信 IP"
CCDefenseHandler --> newIPFloodDetector : "泛洪检测"
CCDefenseHandler --> ipBehaviorTracker : "行为检测"
CCDefenseHandler --> tokenBucket : "全局与每 IP 限速"
CCDefenseHandler --> captchaStore : "点选验证码"
CCDefenseHandler --> trustedSessionStore : "可信会话"
CCDefenseHandler --> greyList : "挑战失败递进"
```

**图表来源**
- [internal/proxy/cc_defense.go:866-893](file://internal/proxy/cc_defense.go#L866-L893)
- [internal/proxy/cc_defense.go:90-271](file://internal/proxy/cc_defense.go#L90-L271)
- [internal/proxy/cc_defense.go:273-392](file://internal/proxy/cc_defense.go#L273-L392)
- [internal/proxy/cc_defense.go:394-510](file://internal/proxy/cc_defense.go#L394-L510)
- [internal/proxy/cc_defense.go:512-714](file://internal/proxy/cc_defense.go#L512-L714)
- [internal/proxy/captcha.go:70-120](file://internal/proxy/captcha.go#L70-L120)
- [internal/proxy/cc_defense.go:901-973](file://internal/proxy/cc_defense.go#L901-L973)
- [internal/proxy/greylist.go:32-71](file://internal/proxy/greylist.go#L32-L71)

依赖关系说明：

- `CCDefenseHandler` 是编排者，不重复实现具体判定逻辑。
- 可信 IP、泛洪检测、行为检测各自维护自己的内存结构和回收策略。
- 验证码、PoW、滑动拼图分别有自己的 store、签名、TTL 和淘汰策略。
- 灰名单与违规上报通过回调接入防火墙封禁候选。
- 地域判定由 `regionAction` 统一封装，先评估公网 IPv6 策略，再评估 IPv4 归属。

**章节来源**
- [internal/proxy/cc_defense.go:866-893](file://internal/proxy/cc_defense.go#L866-L893)
- [internal/proxy/cc_defense.go:1007-1042](file://internal/proxy/cc_defense.go#L1007-L1042)
- [internal/proxy/ip_check.go:244-257](file://internal/proxy/ip_check.go#L244-L257)

## 性能与内存特性

CC 防护在设计上特别关注长时间运行的稳定性，主要体现在以下几个方面。

### 令牌桶实现

令牌桶使用互斥锁保护补充与扣减，避免无锁 CAS 并发下丢失更新导致限速失效。

- rate 表示每秒补充令牌数；
- burst 表示最大令牌容量；
- tokens 使用定点数保存，避免浮点误差；
- 系统时钟回拨不外推补充量；
- elapsed 乘以 rate 前先限制在"空桶到满桶"所需时间，防止溢出。

**章节来源**
- [internal/proxy/cc_defense.go:273-329](file://internal/proxy/cc_defense.go#L273-L329)

### 行为状态回收

行为检测的状态如果只在请求路径上按阈值触发清扫，会在攻击期变成 O(n) 全表遍历。因此改为：

- 请求路径只做原子标记；
- 后台 reaper 按 idleReset 回收；
- 极端场景再切换到 30 秒激进窗口；
- 仍超上限则整体重建。

**章节来源**
- [internal/proxy/cc_defense.go:512-714](file://internal/proxy/cc_defense.go#L512-L714)
- [internal/proxy/cc_defense.go:1065-1110](file://internal/proxy/cc_defense.go#L1065-L1110)

### 验证码条目上限

验证码条目上限不是固定常量，而是由配置推导：

- 稳态条目数 ≈ 产能 × TTL；
- 上限取若干倍余量；
- 有 40 万条绝对天花板；
- 超限时淘汰最旧条目，不做整体重建。

**章节来源**
- [internal/proxy/captcha.go:41-52](file://internal/proxy/captcha.go#L41-L52)
- [internal/proxy/captcha.go:101-120](file://internal/proxy/captcha.go#L101-L120)
- [internal/proxy/captcha.go:239-313](file://internal/proxy/captcha.go#L239-L313)

### 滑动拼图内存优化

滑动拼图在泛洪档可能高频触发，因此做了多项优化：

- PNG 缓冲复用；
- 手动构造 IDAT，绕过 deflate 压缩状态分配；
- 索引色量化；
- 失败计数按窗口回收；
- 条目超限时淘汰最旧条目。

**章节来源**
- [internal/proxy/challenge_slider.go:329-353](file://internal/proxy/challenge_slider.go#L329-L353)
- [internal/proxy/challenge_slider.go:355-455](file://internal/proxy/challenge_slider.go#L355-L455)
- [internal/proxy/challenge_slider.go:129-158](file://internal/proxy/challenge_slider.go#L129-L158)

### 日志限频

高频日志会显著拖累 CPU 与磁盘 IO，因此：

- 热点日志按 key 限频；
- logThrottler 有硬上限；
- 达到上限后先回收，仍满则整体重建；
- 验证端点超限拒绝时不再逐条写攻击日志。

**章节来源**
- [internal/proxy/cc_defense.go:799-864](file://internal/proxy/cc_defense.go#L799-L864)
- [internal/proxy/cc_defense.go:1330-1356](file://internal/proxy/cc_defense.go#L1330-L1356)

## 配置参数说明

以下参数主要来自 `config.json` 与 `internal/config/config.go` 中的归一化逻辑。

### CC 防护基础开关

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.enabled` | `true` | CC 防护总开关 |
| `cc_defense.global_qps_max` | `800` | 可信通道每秒令牌数 |
| `cc_defense.global_qps_burst` | `200` | 可信通道突发容量 |
| `cc_defense.new_ip_qps_max` | `50` | 新 IP 令牌桶速率 |
| `cc_defense.new_ip_qps_burst` | `20` | 新 IP 令牌桶突发 |
| `cc_defense.untrusted_ip_qps_max` | `30` | 未可信 IP 每 IP 令牌桶速率 |
| `cc_defense.untrusted_ip_burst` | `40` | 未可信 IP 每 IP 令牌桶突发 |

**章节来源**
- [config.json:27-50](file://config.json#L27-L50)
- [internal/config/config.go:347-422](file://internal/config/config.go#L347-L422)

### 可信 IP 晋升参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.trust_ip_min_visits` | `5` | 多少访问后晋升可信 IP |
| `cc_defense.trust_ip_window_sec` | `600` | 访问计数窗口 |
| `cc_defense.trust_ip_ttl_sec` | `86400` | 可信 IP 有效期 |

**章节来源**
- [config.json:31-33](file://config.json#L31-L33)
- [internal/config/config.go:354-362](file://internal/config/config.go#L354-L362)

### 新 IP 泛洪检测参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.new_ip_ratio_block` | `80` | 新 IP 占比阈值百分比 |
| `cc_defense.new_ip_check_sec` | `30` | 判定窗口秒数 |
| `cc_defense.new_ip_check_min_reqs` `60` | 最小样本请求数 |
| `cc_defense.flood_sliding_window_sec` | `600` | 新 IP 判定滑动窗口 |

**章节来源**
- [config.json:34-39](file://config.json#L34-L39)
- [internal/config/config.go:363-377](file://internal/config/config.go#L363-L377)
- [internal/config/config.go:414-416](file://internal/config/config.go#L414-L416)

### 行为检测参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.behavior_idle_reset_sec` | `600` | 行为状态空闲重置时间 |
| `cc_defense.behavior_path_reqs_min` | `100` | 路径单一判定的累计请求阈值 |
| `cc_defense.behavior_path_count_max` | `2` | 路径单一判定的不同路径上限 |

**章节来源**
- [config.json:43-45](file://config.json#L43-L45)
- [internal/config/config.go:390-398](file://internal/config/config.go#L390-L398)

### 验证码与 PoW 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.captcha_gen_max_per_sec` | 至少 200 | 验证码每秒生成上限 |
| `cc_defense.pow.enabled` | `false` | 是否启用整页 PoW 挑战 |
| `cc_defense.pow.difficulty_min` | `12` | 低风险档 PoW 难度 |
| `cc_defense.pow.difficulty_max` | `16` | 高风险档 PoW 难度 |
| `cc_defense.pow.ttl_sec` | `60` | PoW 挑战有效期 |
| `cc_defense.pow.silent_difficulty` | `6` | 无感验证档 PoW 难度 |
| `cc_defense.challenge_cookie_key` | 自动生成 | 挑战签名密钥 |

**章节来源**
- [config.json:39-46](file://config.json#L39-L46)
- [internal/config/config.go:399-448](file://internal/config/config.go#L399-L448)
- [internal/config/config.go:472-495](file://internal/config/config.go#L472-L495)

### 违规升级与灰名单参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.firewall_offender_limit` | `10` | 违规次数阈值 |
| `cc_defense.offender_ttl_sec` | `86400` | 违规记录内存保留时长 |
| `cc_defense.offender_persist_sec` | `60` | 持续违规时长阈值 |
| `cc_defense.greylist.enabled` | `false` | 挑战失败灰名单递进开关 |
| `cc_defense.greylist.grey_limit_qps` | `5` | 灰名单每 IP 请求速率上限 |
| `cc_defense.greylist.grey_ttl_sec` | `3600` | 灰名单 TTL |
| `cc_defense.greylist.escalate_after_failures` | `3` | 升级所需连续失败次数 |

**章节来源**
- [config.json:40-42](file://config.json#L40-L42)
- [internal/config/config.go:381-389](file://internal/config/config.go#L381-L389)
- [internal/config/config.go:455-464](file://internal/config/config.go#L455-L464)

### 地域与 IPv6 策略参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `ip_check.block_foreign` | `true` | 是否拦截国外 IP |
| `ip_check.block_cloud` | `true` | 是否拦截云厂商/IDC |
| `ip_check.ipv6_policy` | `pass` | 公网 IPv6 处置策略：`pass`、`challenge`、`block` |

`ipv6_policy` 为空或非法值时回退为 `pass`，与历史"IPv6 静默放行"行为兼容。`challenge` 会让公网 IPv6 进入中风险挑战，`block` 直接返回 403。

**章节来源**
- [config.json:114-118](file://config.json#L114-L118)
- [internal/config/config.go:31-39](file://internal/config/config.go#L31-L39)
- [internal/config/config.go:244-264](file://internal/config/config.go#L244-L264)

### 挑战矩阵参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `cc_defense.challenge_by_risk.low` | `silent` | 低风险档挑战方式 |
| `cc_defense.challenge_by_risk.mid` | `captcha` | 中风险档挑战方式 |
| `cc_defense.challenge_by_risk.high` | `slider` | 高风险档挑战方式 |

**章节来源**
- [internal/config/config.go:322-328](file://internal/config/config.go#L322-L328)
- [internal/config/config.go:449-454](file://internal/config/config.go#L449-L454)

## 部署与调优建议

### 上线顺序建议

推荐按以下顺序上线，降低误杀风险：

1. 先把 Coraza 规则设为观察模式，确认没有明显误报。
2. 开启 WAF 拦截规则，观察审计日志。
3. CC 防护先只开验证码挑战，观察真实用户通过率。
4. 逐步收紧阈值，引入行为检测和灰名单递进。
5. 最后再考虑是否启用系统防火墙内核层封禁。

**章节来源**
- [README.md:687-692](file://README.md#L687-L692)

### 常见部署形态

| 部署形态 | 可信代理配置 | 说明 |
|---|---|---|
| nginx 与 warden 同机 | 可不配 | 默认信任本机回环 |
| nginx 在另一台机器 | 需配置 | 把 nginx 地址或网段加入 `trusted_proxies` |
| 前面还有 CDN | 需配置 | 把各层代理出口网段都加入 |
| warden 直接对外 | 建议关闭本机信任 | 完全忽略 XFF/X-Real-IP |

**章节来源**
- [README.md:102-130](file://README.md#L102-L130)
- [README.md:480-554](file://README.md#L480-L554)

### 调优方向

| 现象 | 建议调整 |
|---|---|
| 真实用户频繁弹验证码 | 适当提高 `untrusted_ip_qps_max`、`untrusted_ip_burst`，或降低 `behavior_path_reqs_min` |
| 脚本仍能通过 | 提高 `new_ip_ratio_block` 敏感度，或开启灰名单递进 |
| 验证码生成占用 CPU 过高 | 降低 `captcha_gen_max_per_sec`，或减少滑动拼图比例 |
| 内存增长过快 | 检查 `behavior_idle_reset_sec`、`offender_ttl_sec`、`greylist.grey_ttl_sec` |
| 被封 IP 过多 | 提高 `firewall_offender_limit` 或 `offender_persist_sec` |
| 公网 IPv6 被意外拦截 | 检查 `ip_check.ipv6_policy`，必要时改为 `pass` 或 `challenge` |
| 管理后台轮询开销大 | 仪表盘页面默认 3 秒轮询，非仪表盘页面使用轻量状态接口 |

**章节来源**
- [internal/config/config.go:347-464](file://internal/config/config.go#L347-L464)
- [internal/proxy/cc_defense.go:1065-1110](file://internal/proxy/cc_defense.go#L1065-L1110)
- [README.md:732-755](file://README.md#L732-L755)

## 故障排查指南

### 常见问题与定位方法

| 问题 | 可能原因 | 排查方向 |
|---|---|---|
| 所有请求都被挑战 | 新 IP 泛洪阈值过低，或共享未信任桶过小 | 查看 `new_ip_ratio_block`、`new_ip_check_min_reqs`、`untrusted_ip_qps_max` |
| 验证码一直失败 | 会话 Cookie 缺失、IP 变化、TTL 过期、尝试次数超限 | 检查 `__cc_sid`、验证码 TTL、失败冷却 |
| PoW 一直失败 | 难度档位不匹配、泛洪期低档被拒绝、nonce 已消费 | 检查 `challenge_by_risk`、`pow.ttl_sec`、`pow.difficulty_*` |
| 滑动拼图失败 | 偏移过大、拖动时长太短、轨迹点数不足 | 检查 `sliderTolerance`、`sliderMinDurMs`、`sliderMinTrail` |
| 公网 IPv6 全部 403 | `ipv6_policy` 配置为 `block` | 改为 `pass` 或 `challenge` |
| 公网 IPv6 全部弹中风险挑战 | `ipv6_policy` 配置为 `challenge` | 如希望放行，改为 `pass` |
| 内存持续增长 | 行为状态、验证码、灰名单、违规记录未回收 | 检查 reaper 周期、TTL 配置、硬上限 |
| 被封 IP 无法解封 | 违规双条件未满足，或防火墙规则未清理 | 检查 `firewall_offender_limit`、`offender_persist_sec`、`offender_ttl_sec` |

**章节来源**
- [internal/proxy/captcha.go:315-343](file://internal/proxy/captcha.go#L315-L343)
- [internal/proxy/challenge_pow.go:158-186](file://internal/proxy/challenge_pow.go#L158-L186)
- [internal/proxy/challenge_slider.go:210-286](file://internal/proxy/challenge_slider.go#L210-L286)
- [internal/proxy/cc_defense.go:1044-1063](file://internal/proxy/cc_defense.go#L1044-L1063)
- [internal/proxy/ip_check.go:227-257](file://internal/proxy/ip_check.go#L227-L257)

### 关键日志关键词

| 日志关键词 | 含义 |
|---|---|
| `new-ip flood` | 新 IP 泛洪被检测到 |
| `bot-like behavior` | 行为检测命中 |
| `per-ip rate limited` | 单 IP 限速命中 |
| `untrusted bucket exhausted` | 共享未信任桶耗尽 |
| `captcha passed / failed` | 点选验证码通过或失败 |
| `pow passed / failed` | PoW 挑战通过或失败 |
| `greylist` | 灰名单状态变化 |
| `firewall-block candidate` | 违规双条件满足，上报封禁候选 |
| `IP region action=challenge` | 公网 IPv6 命中 challenge 策略 |
| `IP region action=block` | 公网 IPv6 或 IPv4 命中 block 策略 |

**章节来源**
- [internal/proxy/cc_defense.go:486-491](file://internal/proxy/cc_defense.go#L486-L491)
- [internal/proxy/cc_defense.go:1360-1375](file://internal/proxy/cc_defense.go#L1360-L1375)
- [internal/proxy/cc_defense.go:1193-1224](file://internal/proxy/cc_defense.go#L1193-L1224)
- [internal/proxy/greylist.go:127-149](file://internal/proxy/greylist.go#L127-L149)
- [internal/proxy/cc_defense.go:1057-1062](file://internal/proxy/cc_defense.go#L1057-L1062)

### 指标观测

可通过管理后台 API 或 Prometheus 指标观察 CC 防护效果：

| 指标 | 用途 |
|---|---|
| `total_requests` | 总请求量 |
| `cc_blocked` | CC 硬拦截次数 |
| `cc_challenged` | 验证码挑战次数 |
| `captcha_passed` / `captcha_failed` | 点选验证码通过率 |
| `rate_limit_blocked` | 频率限制命中次数 |
| `conn_limit_dropped` | TCP 连接丢弃次数 |
| `ip_check_blocked` | IP 归属与 IPv6 策略拦截次数 |
| `firewall_blocked` | 防火墙封禁次数 |

**章节来源**
- [README.md:783-799](file://README.md#L783-L799)

## 结论

CC 防护不是一个单一阈值开关，而是一套分层防御体系：

- 可信 IP 和可信会话提供快速通道；
- 新 IP 泛洪检测识别批量新源；
- 行为检测识别脚本化请求；
- 每 IP 限速和共享令牌桶控制未可信流量；
- 验证码、PoW、滑动拼图构成渐进式挑战；
- 灰名单递进把持续失败者推向更严格处理；
- 违规升级用"次数 + 持续时间"双条件避免误伤一次性 IP；
- 地域判定先评估公网 IPv6 策略，再评估 IPv4 归属，使 IPv6 处置从隐式放行变为显式策略；
- 所有内存状态都有 TTL、硬上限或后台回收，保证长时间运行不失控。

实际部署时，建议先以宽松策略观察真实用户通过率，再逐步收紧阈值、引入行为检测和灰名单递进。只有在明确了解业务 QPS、CPU 预算和内存限制后，才应调整验证码产能、PoW 难度、灰名单 TTL、IPv6 处置策略和防火墙封禁策略。