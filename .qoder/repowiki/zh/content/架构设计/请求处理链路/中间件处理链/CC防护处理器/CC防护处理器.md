# CC防护处理器

<cite>
**本文引用的文件**   
- [cc_defense.go](file://internal/proxy/cc_defense.go)
- [captcha.go](file://internal/proxy/captcha.go)
- [challenge_kind.go](file://internal/proxy/challenge_kind.go)
- [challenge_pow.go](file://internal/proxy/challenge_pow.go)
- [challenge_slider.go](file://internal/proxy/challenge_slider.go)
- [challenge_silent.go](file://internal/proxy/challenge_silent.go)
- [greylist.go](file://internal/proxy/greylist.go)
- [conn_limit.go](file://internal/proxy/conn_limit.go)
- [config.go](file://internal/config/config.go)
</cite>

## 目录

1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [关键组件详解](#关键组件详解)
6. [依赖关系分析](#依赖关系分析)
7. [性能与内存特性](#性能与内存特性)
8. [配置调优指南](#配置调优指南)
9. [监控与告警](#监控与告警)
10. [故障排查](#故障排查)
11. [结论](#结论)

## 简介

CC 防护处理器负责在 HTTP 请求进入业务后端之前，识别并拦截针对接口的自动化攻击流量。其核心目标包括：

- 对高频、泛洪、脚本化、会话异常等威胁进行实时检测；
- 通过多档挑战机制区分真实用户与自动化程序；
- 提供可信 IP 晋升、灰名单递进、防火墙封禁的渐进式处置；
- 在 L4 层限制连接速率，避免系统被大量握手拖垮；
- 提供可观测指标、审计日志与告警能力，便于运维调优。

该处理器以 `ServeHTTP` 为统一入口，按“验证端点 → 归属检测 → 静态资源 → 可信会话 → 可信 IP → 慢速路径”的顺序分流，并在慢速路径中依次执行泛洪检测、行为识别、会话异常检测、每 IP 限速、未信任桶限流与可信晋升。

## 项目结构

CC 防护相关代码集中在代理层的 `proxy` 包中，并与配置、灰名单、防火墙、指标等子系统协作。

```mermaid
graph TB
A["CCDefenseHandler<br/>主处理流程"] --> B["双令牌桶<br/>全局 + 新IP"]
A --> C["每IP限速器"]
A --> D["新IP泛洪检测"]
A --> E["IP行为追踪"]
A --> F["Session-IP映射检测"]
A --> G["验证码存储"]
A --> H["PoW挑战引擎"]
A --> I["滑动拼图存储"]
A --> J["无感验证"]
A --> K["灰名单递进"]
A --> L["防火墙拉黑"]
M["ConnLimitListener<br/>L4连接限流"] --> N["tokenBucket"]
O["配置模块<br/>CCDefenseConfig"] --> A
```

**图表来源**
- [cc_defense.go:868-1041](file://internal/proxy/cc_defense.go#L868-L1041)
- [conn_limit.go:26-39](file://internal/proxy/conn_limit.go#L26-L39)
- [config.go:267-309](file://internal/config/config.go#L267-L309)

**本节来源**
- [cc_defense.go:868-1041](file://internal/proxy/cc_defense.go#L868-L1041)
- [config.go:267-309](file://internal/config/config.go#L267-L309)

## 核心组件

### 主处理器

`CCDefenseHandler` 是 CC 防护的核心调度器，持有以下关键状态：

| 组件 | 作用 |
|---|---|
| 双令牌桶 | 分别管理可信通道与未信任通道的 QPS 与突发 |
| 每 IP 限速器 | 未信任 IP 的单 IP 速率控制 |
| 新 IP 泛洪检测 | 统计窗口内新 IP 占比，判断是否处于泛洪期 |
| IP 行为追踪 | 检测请求间隔均匀、路径单一等脚本特征 |
| Session-IP 检测 | 检测一个 session 对应多个 IP，或一个 IP 使用过多 session |
| 验证码存储 | 点选数字验证码的生成、校验与淘汰 |
| PoW 挑战引擎 | JS 计算挑战签发与校验 |
| 滑动拼图存储 | 高风险档滑动验证 |
| 无感验证 | 低风险透明挑战 |
| 灰名单递进 | 挑战失败累计后的限速与升级 |
| 防火墙拉黑 | 将顽固违规 IP 加入系统防火墙 |

**本节来源**
- [cc_defense.go:868-893](file://internal/proxy/cc_defense.go#L868-L893)
- [cc_defense.go:1007-1041](file://internal/proxy/cc_defense.go#L1007-L1041)

### 令牌桶实现

令牌桶用于 QPS 与突发控制。当前实现使用互斥锁保护补充与扣减，避免历史 CAS 版本在高并发下出现令牌退还导致的超发问题。

```mermaid
flowchart TD
Start["allow() 调用"] --> Lock["获取锁"]
Lock --> Now["读取当前时间"]
Now --> ClockCheck{"系统时钟回拨?"}
ClockCheck --> |是| UseLast["使用上次时间"]
ClockCheck --> |否| CalcElapsed["计算经过秒数"]
UseLast --> CalcElapsed
CalcElapsed --> CapElapsed["限制最大补充时长"]
CapElapsed --> AddTokens["补充令牌"]
AddTokens --> CapTokens["令牌不超过容量"]
CapTokens --> CheckToken{"令牌 >= 1秒预算?"}
CheckToken --> |否| Deny["返回拒绝"]
CheckToken --> |是| Deduct["扣除1秒预算"]
Deduct --> Unlock["释放锁"]
Unlock --> Allow["返回允许"]
```

**图表来源**
- [cc_defense.go:284-329](file://internal/proxy/cc_defense.go#L284-L329)

**本节来源**
- [cc_defense.go:273-329](file://internal/proxy/cc_defense.go#L273-L329)

### 双令牌桶与每 IP 限速

双令牌桶同时维护可信与未信任两个通道：

- 可信通道使用全局 QPS 与突发；
- 未信任通道使用新 IP QPS 与突发；
- 每 IP 限速器为每个未信任 IP 分配独立桶，空闲超过阈值后回收。

**本节来源**
- [cc_defense.go:331-392](file://internal/proxy/cc_defense.go#L331-L392)

### 新 IP 泛洪检测

泛洪检测维护一个滑动窗口，记录每个 IP 最近出现时间，并统计窗口内新 IP 与老 IP 数量。当新 IP 占比超过阈值且请求总数达到最小值时，判定为泛洪。

```mermaid
flowchart TD
Entry["isFlooding(ip)"] --> WindowReset{"窗口是否到期?"}
WindowReset --> |是| Reset["重置计数并清理过期seen"]
WindowReset --> |否| CheckSeen["检查IP是否在seenTTL内"]
Reset --> CheckSeen
CheckSeen --> IsOld{"是旧IP?"}
IsOld --> |是| IncOld["老IP计数+1"]
IsOld --> |否| NewIP["新IP计数+1"]
IncOld --> TotalCheck{"总请求>=minReqs?"}
NewIP --> TotalCheck
TotalCheck --> |否| NotFlood["返回非泛洪"]
TotalCheck --> |是| RatioCheck{"新IP占比>=ratioPct?"}
RatioCheck --> |是| Flood["返回泛洪"]
RatioCheck --> |否| NotFlood
```

**图表来源**
- [cc_defense.go:400-510](file://internal/proxy/cc_defense.go#L400-L510)

**本节来源**
- [cc_defense.go:394-510](file://internal/proxy/cc_defense.go#L394-L510)

### IP 行为追踪

行为追踪记录每个 IP 的请求间隔与访问路径集合，用于识别脚本化 bot：

- 请求间隔过于均匀；
- 累计请求数达到阈值但不同路径数很少。

```mermaid
flowchart TD
Start["isBotLike(ip, path)"] --> OverCap{"是否超过硬上限?"}
OverCap --> |是且未知IP| Skip["跳过新建状态"]
OverCap --> |否| IdleCheck{"空闲超过idleReset?"}
Skip --> IdleCheck
IdleCheck --> |是| Drop["丢弃旧状态并返回false"]
IdleCheck --> |否| IntervalCheck["记录间隔并检测均匀性"]
IntervalCheck --> Uniform{"间隔过于均匀?"}
Uniform --> |是| Bot["返回bot-like"]
Uniform --> |否| PathCheck["记录路径集合"]
PathCheck --> PathCount{"累计请求>=阈值且路径<=阈值?"}
PathCount --> |是| Bot
PathCount --> |否| ReturnFalse["返回false"]
```

**图表来源**
- [cc_defense.go:527-714](file://internal/proxy/cc_defense.go#L527-L714)

**本节来源**
- [cc_defense.go:512-714](file://internal/proxy/cc_defense.go#L512-L714)

### Session-IP 映射检测

Session-IP 检测防止 bot 复用 session 或伪造大量 session：

- 一个 session 对应超过 5 个不同 IP；
- 一个 IP 使用超过 30 个不同 session。

**本节来源**
- [cc_defense.go:716-797](file://internal/proxy/cc_defense.go#L716-L797)

### 可信 IP 晋升

可信 IP 通过两种方式晋升：

1. 完成验证码或 PoW 挑战；
2. 在非泛洪期累计访问次数达到阈值。

已晋升 IP 会写入持久化存储，重启后可恢复。

**本节来源**
- [cc_defense.go:86-253](file://internal/proxy/cc_defense.go#L86-L253)
- [cc_defense.go:1516-1531](file://internal/proxy/cc_defense.go#L1516-L1531)

### 灰名单递进

灰名单提供三级递进：

- 正常 → 灰名单（限速档）→ 顽固灰名单（必弹挑战）→ 防火墙封禁；
- 每级 TTL 到期自动降级；
- 顽固档持续失败且满足违规双条件时上报防火墙。

**本节来源**
- [greylist.go:12-286](file://internal/proxy/greylist.go#L12-L286)

### L4 连接限流

`ConnLimitListener` 在 TCP `Accept` 阶段就丢弃过量连接，避免进入 HTTP 处理层。它复用统一的令牌桶实现，并在超限后优雅关闭连接，避免前置代理误判。

**本节来源**
- [conn_limit.go:19-65](file://internal/proxy/conn_limit.go#L19-L65)

## 架构总览

```mermaid
sequenceDiagram
participant Client as "客户端"
participant Listener as "ConnLimitListener"
participant Handler as "CCDefenseHandler"
participant Trust as "可信IP追踪"
participant Flood as "泛洪检测"
participant Behavior as "行为追踪"
participant Challenge as "挑战分发"
participant Backend as "业务后端"
Client->>Listener : TCP连接
Listener->>Listener : 令牌桶放行
Listener-->>Client : 拒绝或接受
Client->>Handler : HTTP请求
Handler->>Handler : 验证端点检查
Handler->>Handler : 静态资源检查
Handler->>Trust : 可信会话/可信IP检查
alt 可信
Handler->>Behavior : 行为检测
Handler->>Backend : 放行
else 未信任
Handler->>Flood : 泛洪检测
alt 泛洪
Handler->>Challenge : 高风险挑战
else 非泛洪
Handler->>Behavior : 行为检测
Handler->>Challenge : 低/中风险挑战
end
end
```

**图表来源**
- [cc_defense.go:1322-1551](file://internal/proxy/cc_defense.go#L1322-L1551)
- [conn_limit.go:41-65](file://internal/proxy/conn_limit.go#L41-L65)

## 关键组件详解

### 验证码挑战系统

验证码挑战包含多种类型：

#### 点选数字验证码

服务端生成一张图片，随机放置数字 1~4，用户按顺序点击。校验逻辑包括：

- 坐标距离判定；
- 顺序正确；
- IP 与会话绑定；
- 一次性使用；
- TTL 与尝试次数限制。

```mermaid
flowchart TD
Gen["generate(sid, ip)"] --> Reuse{"同会话已有有效验证码?"}
Reuse --> |是| ReturnOld["返回旧验证码"]
Reuse --> |否| Throttle{"每秒生成数超限?"}
Throttle --> |是| Deny["返回503"]
Throttle --> |否| Draw["绘制背景、噪点、数字"]
Draw --> Encode["量化并编码PNG"]
Encode --> Store["存入store并登记bySID"]
Store --> ReturnNew["返回id与imgB64"]
```

**图表来源**
- [captcha.go:101-205](file://internal/proxy/captcha.go#L101-L205)

**本节来源**
- [captcha.go:23-549](file://internal/proxy/captcha.go#L23-L549)

#### PoW 计算挑战

PoW 挑战由浏览器执行 SHA-256 前缀碰撞，服务端仅做一次哈希校验。难度按风险档映射，支持无感验证的低难度模式。

```mermaid
sequenceDiagram
participant Browser as "浏览器"
participant Server as "PoWChallenge"
participant Verify as "handlePoWVerify"
Browser->>Server : 请求挑战页
Server->>Server : issue(ip, level, target)
Server-->>Browser : nonce, difficulty, expires, sig
Browser->>Browser : 循环求解solution
Browser->>Verify : POST solution
Verify->>Server : verify(ip, nonce, sig, difficulty, expires, solution, target)
Server-->>Verify : 成功或失败
Verify->>Verify : 通过则grantTrust
```

**图表来源**
- [challenge_pow.go:104-186](file://internal/proxy/challenge_pow.go#L104-L186)
- [cc_defense.go:1161-1224](file://internal/proxy/cc_defense.go#L1161-L1224)

**本节来源**
- [challenge_pow.go:19-370](file://internal/proxy/challenge_pow.go#L19-L370)

#### 滑动拼图验证

滑动拼图用于高风险场景，校验维度包括：

- HMAC 签名；
- 偏移容差；
- 拖动时长下限；
- 轨迹点数下限；
- 一次性与 TTL。

**本节来源**
- [challenge_slider.go:29-537](file://internal/proxy/challenge_slider.go#L29-L537)

#### 无感验证

无感验证在低风险场景下透明执行轻量 PoW 与浏览器指纹采集，不中断用户操作。

**本节来源**
- [challenge_silent.go:17-230](file://internal/proxy/challenge_silent.go#L17-L230)

### 挑战矩阵与分发

挑战方式由风险档决定，默认映射为：

- 低风险：无感验证；
- 中风险：点选验证码；
- 高风险：滑动拼图。

若 PoW 引擎未启用，PoW 档会回退到点选验证码。

**本节来源**
- [challenge_kind.go:1-40](file://internal/proxy/challenge_kind.go#L1-L40)
- [cc_defense.go:1125-1146](file://internal/proxy/cc_defense.go#L1125-L1146)

### 泛洪检测与连接限制

泛洪检测基于新 IP 占比判断，连接限制在 L4 层通过令牌桶丢弃超额连接。两者配合可在握手阶段就缓解攻击压力。

**本节来源**
- [cc_defense.go:394-510](file://internal/proxy/cc_defense.go#L394-L510)
- [conn_limit.go:19-65](file://internal/proxy/conn_limit.go#L19-L65)

### 可信 IP 晋升与灰名单管理

可信 IP 可通过挑战通过或访问次数晋升，灰名单则按挑战失败次数递进。两者都支持持久化与 TTL 自动降级。

**本节来源**
- [cc_defense.go:86-253](file://internal/proxy/cc_defense.go#L86-L253)
- [greylist.go:12-286](file://internal/proxy/greylist.go#L12-L286)

## 依赖关系分析

```mermaid
classDiagram
class CCDefenseHandler {
+ServeHTTP(w, r)
+serveChallenge(w, r, ip, level)
+blockIfBotLike(w, r, ip) bool
+blockIfSessionAnomaly(w, r, ip) bool
+ReportOffender(ip)
}
class TokenBucket {
+allow() bool
}
class DualRateLimiter {
+trusted *TokenBucket
+untrusted *TokenBucket
}
class PerIPLimiter {
+allow(ip) bool
+gc(idleTTL)
}
class NewIPFloodDetector {
+isFlooding(ip) bool
+floodActive() bool
}
class IPBehaviorTracker {
+isBotLike(ip, path) bool
+sweep(now)
}
class SessionTracker {
+record(sessionID, ip) (bool, string)
}
class CaptchaStore {
+generate(sid, ip) (string, string, error)
+verify(id, sid, ip, clicks) bool
+sweep(now) int
}
class PoWChallenge {
+issue(ip, level, target)
+verify(...) bool
+Enabled() bool
}
class SlideStore {
+serveSlider(w, r, ip)
+handleSliderVerify(w, r)
+sweep(now) int
}
class GreyList {
+recordFail(ip, level)
+status(ip) (greyState, ChallengeLevel)
+allow(ip) bool
+sweepExpired(now)
}
class FirewallBlocker {
+block(ip, reason)
+unblock(ip)
+syncRules()
}
CCDefenseHandler --> DualRateLimiter : "使用"
CCDefenseHandler --> PerIPLimiter : "使用"
CCDefenseHandler --> NewIPFloodDetector : "使用"
CCDefenseHandler --> IPBehaviorTracker : "使用"
CCDefenseHandler --> SessionTracker : "使用"
CCDefenseHandler --> CaptchaStore : "使用"
CCDefenseHandler --> PoWChallenge : "使用"
CCDefenseHandler --> SlideStore : "使用"
CCDefenseHandler --> GreyList : "使用"
CCDefenseHandler --> FirewallBlocker : "回调上报"
DualRateLimiter --> TokenBucket : "包含"
```

**图表来源**
- [cc_defense.go:868-1041](file://internal/proxy/cc_defense.go#L868-L1041)
- [captcha.go:80-120](file://internal/proxy/captcha.go#L80-L120)
- [challenge_pow.go:36-62](file://internal/proxy/challenge_pow.go#L36-L62)
- [challenge_slider.go:74-94](file://internal/proxy/challenge_slider.go#L74-L94)
- [greylist.go:32-71](file://internal/proxy/greylist.go#L32-L71)
- [conn_limit.go:94-146](file://internal/proxy/conn_limit.go#L94-L146)

**本节来源**
- [cc_defense.go:868-1041](file://internal/proxy/cc_defense.go#L868-L1041)

## 性能与内存特性

CC 防护在多处做了内存与性能优化：

- 令牌桶使用互斥锁替代 CAS，避免并发超发；
- 行为追踪、验证码存储、滑动拼图存储均设置硬上限与后台清扫；
- 日志限频器防止高流量下逐条写日志拖垮 CPU；
- 滑动拼图使用零压缩 PNG 输出，减少 GC 压力；
- 防火墙规则批量聚合，避免规则数量随 IP 线性增长。

**本节来源**
- [cc_defense.go:273-329](file://internal/proxy/cc_defense.go#L273-L329)
- [cc_defense.go:800-864](file://internal/proxy/cc_defense.go#L800-L864)
- [challenge_slider.go:329-455](file://internal/proxy/challenge_slider.go#L329-L455)
- [conn_limit.go:69-92](file://internal/proxy/conn_limit.go#L69-L92)

## 配置调优指南

### CC 防护核心参数

| 参数 | 说明 | 默认值 |
|---|---|---|
| `enabled` | 是否启用 CC 防护 | false |
| `global_qps_max` | 全局 QPS | 800 |
| `global_qps_burst` | 全局突发 | 200 |
| `trust_ip_min_visits` | 可信 IP 最低访问次数 | 5 |
| `trust_ip_window_sec` | 访问计数窗口 | 600 |
| `trust_ip_ttl_sec` | 可信 IP TTL | 86400 |
| `new_ip_qps_max` | 新 IP QPS | 50 |
| `new_ip_qps_burst` | 新 IP 突发 | 20 |
| `new_ip_ratio_block` | 新 IP 泛洪比例阈值 | 80 |
| `new_ip_check_sec` | 泛洪检测窗口 | 30 |
| `new_ip_check_min_reqs` | 泛洪最小请求数 | 60 |
| `untrusted_ip_qps_max` | 未信任 IP QPS | 30 |
| `untrusted_ip_burst` | 未信任 IP 突发 | 40 |
| `captcha_gen_max_per_sec` | 验证码每秒生成上限 | 跟随 new_ip_qps_max，最低 200 |
| `behavior_idle_reset_sec` | 行为状态空闲重置 | 600 |
| `behavior_path_reqs_min` | 路径单一判定最低请求数 | 100 |
| `behavior_path_count_max` | 路径单一判定最高路径数 | 2 |

### 挑战矩阵配置

| 档位 | 默认挑战 | 说明 |
|---|---|---|
| low | silent | 无感验证 |
| mid | captcha | 点选验证码 |
| high | slider | 滑动拼图 |

PoW 引擎需显式启用，否则 PoW 档回退点选验证码。

### 灰名单配置

| 参数 | 说明 | 默认值 |
|---|---|---|
| `greylist.enabled` | 是否启用灰名单递进 | false |
| `greylist.grey_limit_qps` | 灰名单每 IP 限速 | 5 |
| `greylist.grey_ttl_sec` | 灰名单 TTL | 3600 |
| `greylist.escalate_after_failures` | 升级所需连续失败次数 | 3 |

### 连接限制配置

| 参数 | 说明 | 默认值 |
|---|---|---|
| `conn_limit.max_conns_per_sec` | L4 连接速率 | 500 |
| `conn_limit.burst` | L4 突发 | 100 |

**本节来源**
- [config.go:267-465](file://internal/config/config.go#L267-L465)
- [config.go:197-226](file://internal/config/config.go#L197-L226)

## 监控与告警

CC 防护通过指标与审计日志提供可观测性：

- 指标包括挑战次数、通过率、失败率、拦截数、PoW 挑战与通过、滑动挑战与通过、无感挑战与通过等；
- 审计日志记录防火墙拉黑、解封、挑战、限速等事件；
- 告警模板支持覆盖默认阈值，并支持邮件、Webhook、钉钉、企业微信、飞书等渠道。

**本节来源**
- [cc_defense.go:1134-1135](file://internal/proxy/cc_defense.go#L1134-L1135)
- [cc_defense.go:1194-1210](file://internal/proxy/cc_defense.go#L1194-L1210)
- [cc_defense.go:1247-1273](file://internal/proxy/cc_defense.go#L1247-L1273)
- [config.go:152-188](file://internal/config/config.go#L152-L188)

## 故障排查

### 常见问题

| 现象 | 可能原因 | 排查方向 |
|---|---|---|
| 验证码频繁触发 | 未信任桶耗尽或 per-IP 限速 | 检查 `untrusted_ip_qps_max` 与 `new_ip_qps_max` |
| 泛洪期无法晋升 | 泛洪期禁止按访问次数晋升 | 确认 `new_ip_ratio_block` 与 `new_ip_check_sec` |
| 行为检测误判 | 路径单一阈值过低 | 调整 `behavior_path_reqs_min` 与 `behavior_path_count_max` |
| 验证码 OOM | 生成速率过高 | 降低 `captcha_gen_max_per_sec` |
| 滑动验证失败过多 | 直连 POST 或轨迹过短 | 检查前端提交参数 |
| 灰名单不释放 | TTL 未到期或持久化未清理 | 检查 `grey_ttl_sec` 与持久化层 |
| 防火墙规则膨胀 | 活跃 IP 过多 | 检查 `firewall_max_blocked` 与批量大小 |

### 日志关键字

- `[cc_defense]`：CC 防护主流程日志；
- `[captcha]`：验证码存储清理日志；
- `[greylist]`：灰名单状态变更日志；
- `[firewall]`：防火墙规则同步日志；
- `[conn_limit]`：连接丢弃日志。

**本节来源**
- [cc_defense.go:1034-1039](file://internal/proxy/cc_defense.go#L1034-L1039)
- [captcha.go:310-312](file://internal/proxy/captcha.go#L310-L312)
- [greylist.go:95-98](file://internal/proxy/greylist.go#L95-L98)
- [conn_limit.go:57-59](file://internal/proxy/conn_limit.go#L57-L59)

## 结论

CC 防护处理器通过多层检测与渐进式处置，在保障真实用户体验的同时有效抑制自动化攻击。其设计重点包括：

- 明确的流量分层：可信通道与未信任通道分离；
- 多维威胁识别：泛洪、行为、会话、归属、限速；
- 多档挑战机制：从无感到滑动，兼顾安全与体验；
- 渐进式处置：灰名单递进与防火墙封禁；
- 资源边界控制：所有有界结构均设置上限与后台清扫；
- 可观测性：指标、审计日志与告警模板。

实际部署时建议结合业务 QPS、用户分布与攻击特征调优参数，并通过监控指标持续观察效果。