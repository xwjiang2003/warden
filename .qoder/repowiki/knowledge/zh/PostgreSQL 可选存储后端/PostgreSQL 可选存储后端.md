---
kind: external_dependency
name: PostgreSQL 可选存储后端
slug: postgresql
category: external_dependency
category_hints:
    - vendor_identity
    - migration_status
scope:
    - '**'
---

### 身份与角色
- 可选多实例/企业部署的远程存储后端，驱动 `github.com/lib/pq v1.12.3`。

### 集成点

### 迁移状态
- 行为与 MySQL 一致：首次启动自动建表并迁移配置/规则；TTL 临时数据不随后端切换迁移。