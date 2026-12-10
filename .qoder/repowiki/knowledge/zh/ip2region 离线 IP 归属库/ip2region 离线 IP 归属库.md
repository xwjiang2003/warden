---
kind: external_dependency
name: ip2region 离线 IP 归属库
slug: ip2region
category: external_dependency
category_hints:
    - vendor_identity
    - framework_behavior
scope:
    - '**'
---

### 身份与角色
- 离线 IP 地理与 IDC/云厂商归属判定库，二进制文件 `data/ip2region.xdb`（约 11MB），**无外部网络请求**。

### 集成点
- `internal/proxy/ip_check.go`：自研解析器，读取 256 字节头 + 256×256 向量索引 + 段内二分，段长 14 字节小端读取。

### 使用模型
- 国家/ISP 判定，识别国外 IP 与云厂商 IP（中文子串 + 英文词元匹配），可分别开关 `block_foreign` / `block_cloud`。