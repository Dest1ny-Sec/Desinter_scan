# Changelog

## 索引

| 版本 | 日期 | 摘要 |
|---|---|---|
| v2.0.1 | 2026-05-30 | 14 bug fixes + mobile v2 + legacy_hunter |
| v1.0.0 | 2026-05-29 | 首次发布 — 22 collector + Claude AI 评分 |

## 模块

- `collectors/` — 22 个信息收集器
- `core/` — 多 agent 并发调度
- `aggregator/` — 结果聚合
- `agents/` — Claude 评分 agent
- `assessor/` — 6 维度评分
- `actions/` — 攻击路线建议

## 评分维度

Critical / High / Medium / Low / Info / Unknown — 共 6 个等级，按攻击优先级排序。
