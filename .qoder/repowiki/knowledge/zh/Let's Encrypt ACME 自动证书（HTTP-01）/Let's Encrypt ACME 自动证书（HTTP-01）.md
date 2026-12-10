---
kind: external_dependency
name: Let's Encrypt ACME 自动证书（HTTP-01）
slug: letsencrypt-acme
category: external_dependency
category_hints:
    - auth_protocol
    - client_constraint
scope:
    - '**'
---

### 身份与角色
- 通过 `golang.org/x/crypto v0.36.0` 的 `acme/autocert` 对接 Let's Encrypt，实现 HTTPS 证书自动申请与续期。

### 集成点
- `cmd/warden/main.go`：`tls.acme` 块控制，`http_listen` 端口用于 HTTP-01 校验，其它 HTTP 请求 302 跳转到 HTTPS。

### 约束与注意事项
- 需要 80 端口做 HTTP-01 校验；若被 nginx 占用则改用手动证书或让 nginx 负责 TLS 卸载。
- 证书缓存在 `acme_dir`（Docker 需落入 `data` 卷）；`acme_staging=true` 走预演环境，正式部署务必关闭。
- TLS 最低版本固定为 1.2。