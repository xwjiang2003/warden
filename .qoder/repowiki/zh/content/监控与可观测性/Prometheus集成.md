# Prometheus集成

<cite>
**本文引用的文件**   
- [internal/metrics/metrics.go](file://internal/metrics/metrics.go)
- [internal/admin/server.go](file://internal/admin/server.go)
- [docs/prometheus-verify.md](file://docs/prometheus-verify.md)
- [internal/alert/templates.go](file://internal/alert/templates.go)
- [internal/alert/alert.go](file://internal/alert/alert.go)
- [web/admin.html](file://web/admin.html)
- [internal/admin/diagnostics_test.go](file://internal/admin/diagnostics_test.go)
- [internal/metrics/metrics_test.go](file://internal/metrics/metrics_test.go)
</cite>

## 目录
1. [简介](#简介)
2. [项目结构](#项目结构)
3. [核心组件](#核心组件)
4. [架构总览](#架构总览)
5. [详细组件分析](#详细组件分析)
6. [依赖关系分析](#依赖关系分析)
7. [性能注意事项](#性能注意事项)
8. [故障排查指南](#故障排查指南)
9. [结论](#结论)
10. [附录](#附录)

## 简介
本文面向沃盾 WAF 与 Prometheus 的监控集成，说明如何通过 /metrics 端点暴露指标、Prometheus 文本格式的规范与解析方式、抓取与服务发现配置要点、Grafana 可视化方案、告警规则策略、指标聚合分析方法（含 PromQL 示例）、以及性能监控最佳实践与容量规划建议。文档基于仓库内实现进行梳理，确保可落地执行。

## 项目结构
与 Prometheus 集成相关的代码主要分布在以下位置：
- 指标定义与文本输出：internal/metrics/metrics.go
- 管理后台 HTTP 服务与 /metrics 路由：internal/admin/server.go
- Prometheus 验收记录与使用说明：docs/prometheus-verify.md
- 告警模板与评估逻辑：internal/alert/templates.go、internal/alert/alert.go
- 管理界面中的拦截分类展示：web/admin.html

```mermaid
graph TB
A["Prometheus 抓取器"] --> B["WAF 管理后台<br/>GET /metrics"]
B --> C["内部指标模块<br/>internal/metrics"]
C --> D["原子计数器<br/>TotalRequests/WAFBlocked/CCBlocked/..."]
B --> E["Basic Auth 中间件"]
F["Grafana"] --> A
G["告警引擎"] --> H["内置告警模板<br/>flood/block_rule/captcha_rate/backend_down/attack_surge"]
```

图表来源
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)

章节来源
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [docs/prometheus-verify.md:1-25](file://docs/prometheus-verify.md#L1-L25)

## 核心组件
- 指标计数器：使用原子计数器维护累计值，包括总请求、WAF 拦截、CC 硬拦截、验证码挑战通过/失败、PoW/无感/滑块挑战下发与通过/失败、频率限制、L4 连接丢弃、IP 归属拦截、防火墙拉黑、白名单放行、后端 5xx 等。
- Prometheus 文本输出：零依赖标准库字符串拼接，按 HELP/TYPE counter/数值三行式输出，可直接被 Prometheus 消费。
- /metrics 端点：挂在管理后台端口，复用 Basic Auth；返回 text/plain; version=0.0.4，并设置 no-store 缓存控制。
- 告警模板：内置 flood、block_rule、captcha_rate、backend_down、attack_surge 五个模板，支持阈值覆盖与启用开关。

章节来源
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [internal/metrics/metrics.go:75-115](file://internal/metrics/metrics.go#L75-L115)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)

## 架构总览
Prometheus 通过管理后台的 /metrics 端点抓取沃盾 WAF 的指标数据。该端点不经过 WAF/CC 挑战链，避免对业务链路产生额外开销。所有指标均为单调递增的 counter，便于计算速率与比例。

```mermaid
sequenceDiagram
participant P as "Prometheus"
participant M as "管理后台 /metrics"
participant I as "内部指标模块"
participant C as "原子计数器"
P->>M : GET /metrics (Basic Auth)
M->>I : 调用 PrometheusText()
I->>C : 读取各计数器当前值
C-->>I : 返回 int64 快照
I-->>M : 生成 HELP/TYPE/数值 文本
M-->>P : text/plain; version=0.0.4
```

图表来源
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [internal/metrics/metrics.go:105-115](file://internal/metrics/metrics.go#L105-L115)

## 详细组件分析

### 指标定义与 Prometheus 文本格式
- 指标类型：全部为 counter，带 TYPE 注释，HELP 描述语义。
- 指标名：以 warden_ 前缀命名，如 warden_total_requests、warden_waf_blocked、warden_cc_challenged 等。
- 输出格式：每指标三行（# HELP ...、# TYPE ... counter、name value），符合 Prometheus 文本格式规范。
- 测试保障：单测断言 HELP/TYPE 齐全、数值正确、字段稳定。

```mermaid
flowchart TD
Start(["开始"]) --> ReadCounters["读取原子计数器快照"]
ReadCounters --> BuildHelp["写入 # HELP 行"]
BuildHelp --> BuildType["写入 # TYPE counter 行"]
BuildType --> WriteValue["写入 name value 行"]
WriteValue --> Next{"还有下一个指标?"}
Next --> |是| ReadCounters
Next --> |否| End(["结束"])
```

图表来源
- [internal/metrics/metrics.go:105-115](file://internal/metrics/metrics.go#L105-L115)
- [internal/metrics/metrics_test.go:8-41](file://internal/metrics/metrics_test.go#L8-L41)

章节来源
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [internal/metrics/metrics.go:75-115](file://internal/metrics/metrics.go#L75-L115)
- [internal/metrics/metrics_test.go:8-41](file://internal/metrics/metrics_test.go#L8-L41)

### /metrics 端点与认证
- 路径：GET /metrics
- 内容类型：text/plain; version=0.0.4; charset=utf-8
- 缓存控制：no-store
- 认证：复用管理后台 Basic Auth（admin.username/password）
- 数据来源：直接调用 metrics.PrometheusText()，零外部依赖

```mermaid
sequenceDiagram
participant U as "Prometheus 抓取器"
participant S as "管理后台服务器"
participant A as "Basic Auth 中间件"
participant H as "handlePrometheus"
participant M as "metrics.PrometheusText()"
U->>S : GET /metrics
S->>A : 校验用户名/密码
A-->>S : 通过
S->>H : 路由到处理器
H->>M : 生成文本
M-->>H : 返回文本
H-->>U : 200 + text/plain
```

图表来源
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)

章节来源
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [docs/prometheus-verify.md:1-25](file://docs/prometheus-verify.md#L1-L25)

### Prometheus 抓取配置与服务发现
- 抓取目标：指向管理后台监听地址（例如 :9091）的 /metrics 路径。
- 认证方式：在 scrape_configs 中使用 basic_auth（username/password）。
- 服务发现：可使用静态 targets 或 Kubernetes ServiceMonitor/Ingress 等机制，将管理后台服务暴露给 Prometheus。
- 注意：/metrics 端点位于管理后台端口，不经过 WAF/CC 挑战链，适合高频抓取。

章节来源
- [docs/prometheus-verify.md:16-25](file://docs/prometheus-verify.md#L16-L25)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)

### Grafana 仪表板与自定义图表
- 数据源：Prometheus
- 关键图表：
  - 总请求 QPS：rate(warden_total_requests[5m])
  - WAF 拦截率：rate(warden_waf_blocked[5m]) / rate(warden_total_requests[5m])
  - CC 防御拦截与挑战下发：rate(warden_cc_blocked[5m])、rate(warden_cc_challenged[5m])
  - 验证码通过率：rate(warden_captcha_passed[5m]) / (rate(warden_captcha_passed[5m]) + rate(warden_captcha_failed[5m]))
  - PoW/无感/滑块挑战：对应 warden_pow_*、warden_silent_*、warden_slider_* 系列
  - 频率限制与 L4 连接丢弃：rate(warden_rate_limit_blocked[5m])、rate(warden_conn_limit_dropped[5m])
  - IP 归属拦截与防火墙拉黑：rate(warden_ip_check_blocked[5m])、rate(warden_firewall_blocked[5m])
  - 白名单放行与后端 5xx：rate(warden_whitelist_pass[5m])、rate(warden_backend_5xx[5m])
- 管理界面参考：web/admin.html 中展示了拦截分类占比与明细，可作为 Grafana 面板布局参考。

章节来源
- [web/admin.html:93-109](file://web/admin.html#L93-L109)

### 告警规则配置
- 内置模板：flood、block_rule、captcha_rate、backend_down、attack_surge
- 阈值覆盖：用户可在管理后台覆盖默认阈值，未设置时回退默认值
- 评估周期：模板按周期差值评估（当前周期 = 上一周期差值 + 本周期差值），支持环比判断
- 通知渠道：SMTP/Webhook/钉钉/企业微信/飞书，支持冷却时间防刷屏

```mermaid
flowchart TD
Tpl["告警模板"] --> Eval["周期差值评估"]
Eval --> Thr{"阈值命中?"}
Thr --> |是| Notify["发送告警冷却时间"]
Thr --> |否| Wait["等待下一周期"]
```

图表来源
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)
- [internal/alert/alert.go:126-160](file://internal/alert/alert.go#L126-L160)

章节来源
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)
- [internal/alert/alert.go:126-160](file://internal/alert/alert.go#L126-L160)

### 指标数据的聚合与分析方法（PromQL 示例）
- 总请求速率：rate(warden_total_requests[5m])
- WAF 拦截速率：rate(warden_waf_blocked[5m])
- CC 硬拦截与挑战下发：rate(warden_cc_blocked[5m])、rate(warden_cc_challenged[5m])
- 验证码通过率：rate(warden_captcha_passed[5m]) / (rate(warden_captcha_passed[5m]) + rate(warden_captcha_failed[5m]))
- 频率限制与连接丢弃：rate(warden_rate_limit_blocked[5m])、rate(warden_conn_limit_dropped[5m])
- IP 归属拦截与防火墙拉黑：rate(warden_ip_check_blocked[5m])、rate(warden_firewall_blocked[5m])
- 后端异常：rate(warden_backend_5xx[5m])

章节来源
- [internal/metrics/metrics.go:81-103](file://internal/metrics/metrics.go#L81-L103)

### 性能监控最佳实践与容量规划建议
- 指标采集成本极低：PrometheusText() 仅字符串拼接，无需缓存；/metrics 端点不经过业务链路。
- 系统资源观测：管理后台提供 CPU/内存/协程数等轻量指标，便于容量规划。
- 采样间隔：Prometheus 抓取间隔建议与业务 QPS 匹配，避免过高频率造成存储压力。
- 告警冷却：合理设置冷却时间，防止告警风暴。
- 诊断辅助：调参向导可根据指标快照给出建议（如拦截占比、CPU 占用等），帮助快速定位问题。

章节来源
- [internal/admin/server.go:945-995](file://internal/admin/server.go#L945-L995)
- [internal/admin/diagnostics_test.go:84-115](file://internal/admin/diagnostics_test.go#L84-L115)

## 依赖关系分析
- internal/admin/server.go 依赖 internal/metrics/metrics.go 获取指标文本。
- internal/alert/templates.go 与 internal/alert/alert.go 提供告警模板与评估逻辑。
- web/admin.html 提供管理界面展示，参考其拦截分类布局用于 Grafana 面板设计。

```mermaid
graph LR
Server["internal/admin/server.go"] --> Metrics["internal/metrics/metrics.go"]
Server --> AlertTpl["internal/alert/templates.go"]
Server --> AlertEval["internal/alert/alert.go"]
UI["web/admin.html"] -.-> Server
```

图表来源
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)
- [internal/alert/alert.go:126-160](file://internal/alert/alert.go#L126-L160)

章节来源
- [internal/admin/server.go:110-136](file://internal/admin/server.go#L110-L136)
- [internal/metrics/metrics.go:16-38](file://internal/metrics/metrics.go#L16-L38)
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)
- [internal/alert/alert.go:126-160](file://internal/alert/alert.go#L126-L160)

## 性能注意事项
- /metrics 端点响应体渲染成本极低，无需缓存；每次请求实时生成。
- 管理后台使用 runtime/metrics 而非 runtime.ReadMemStats，避免 STW 停顿，降低轮询开销。
- 指标计数使用原子操作，高并发下安全且高效。

章节来源
- [internal/admin/server.go:945-995](file://internal/admin/server.go#L945-L995)
- [internal/metrics/metrics.go:10-14](file://internal/metrics/metrics.go#L10-L14)

## 故障排查指南
- /metrics 不可访问：确认管理后台已启用且 admin.password 已配置；检查 Basic Auth 凭据是否正确。
- 指标不增长：确认业务流量确实经过 WAF，且计数器在相应路径被更新；可通过 /api/metrics 对比 JSON 快照。
- 告警未触发：检查模板是否启用、阈值是否覆盖、冷却时间是否过长；使用“测试告警”功能验证通知渠道。
- 指标语义误解：注意 BlockedTotal() 只包含真实拦截（WAF/CC硬拦/限速/IP/连接丢弃），不包含挑战下发与按 IP 累计的拉黑数。

章节来源
- [docs/prometheus-verify.md:1-25](file://docs/prometheus-verify.md#L1-L25)
- [internal/admin/server.go:925-943](file://internal/admin/server.go#L925-L943)
- [internal/metrics/metrics.go:67-73](file://internal/metrics/metrics.go#L67-L73)

## 结论
沃盾 WAF 通过 /metrics 端点暴露标准化的 Prometheus 文本格式指标，零依赖、低开销、易集成。结合内置告警模板与阈值覆盖能力，可实现 CC 攻击检测、WAF 拦截率异常、后端服务异常等告警策略。配合 Grafana 可视化与 PromQL 查询，能够快速掌握防护效果与系统健康状态。建议在容量规划中关注 QPS、CPU/内存占用与告警冷却时间，确保监控体系稳定可靠。

## 附录
- 指标清单（部分）：warden_total_requests、warden_waf_blocked、warden_cc_blocked、warden_cc_challenged、warden_captcha_passed、warden_captcha_failed、warden_pow_challenged、warden_pow_passed、warden_pow_failed、warden_silent_challenged、warden_silent_passed、warden_silent_failed、warden_slider_challenged、warden_slider_passed、warden_slider_failed、warden_rate_limit_blocked、warden_conn_limit_dropped、warden_ip_check_blocked、warden_firewall_blocked、warden_whitelist_pass、warden_backend_5xx
- 告警模板：flood、block_rule、captcha_rate、backend_down、attack_surge

章节来源
- [internal/metrics/metrics.go:81-103](file://internal/metrics/metrics.go#L81-L103)
- [internal/alert/templates.go:13-22](file://internal/alert/templates.go#L13-L22)