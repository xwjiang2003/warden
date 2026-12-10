---
kind: external_dependency
name: Coraza WAF 引擎（OWASP Coraza v3）
slug: coraza
category: external_dependency
category_hints:
    - vendor_identity
    - sdk_real_api
scope:
    - '**'
---

### 身份与角色
- 本项目 WAF 检测内核，基于 OWASP Coraza v3（`github.com/corazawaf/coraza/v3 v3.3.3`），兼容 ModSecurity / OWASP CRS 规则语法。

### 集成点
- `internal/waf/waf.go`：`BuildRules` 动态生成扫描器 UA、扫描器路径、CC 无 Referer 等 SecRule；静态规则来自 `rules/coraza.conf`。
- `internal/waf/holder.go`：通过 `atomic.Pointer` 持有当前引擎实例，实现热替换。

### 使用模型与注意事项
- 规则加载顺序：DB 优先，`rules_file` 仅在首次启动时迁移入库。
- 支持 `DetectionOnly`（观察）与 `On`（拦截）两种引擎模式；可选挂载官方 CRS（v4.0.0）。
- verify exact API/params against official docs