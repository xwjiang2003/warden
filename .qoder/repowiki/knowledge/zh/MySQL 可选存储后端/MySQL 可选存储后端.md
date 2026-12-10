---
kind: external_dependency
name: MySQL 可选存储后端
slug: mysql
category: external_dependency
category_hints:
    - vendor_identity
    - migration_status
scope:
    - '**'
---

### 身份与角色
- 可选多实例/企业部署的远程存储后端，驱动 `github.com/go-sql-driver/mysql v1.10.1`。

### 集成点

### 迁移状态
- 首次启动自动建表并把 `config.json` 与 `rules_file` 迁移入库；历史 SQLite 中的可信 IP/灰名单/封禁/攻击日志为 TTL 临时数据，切换后端后冷启动即可，无需迁移。