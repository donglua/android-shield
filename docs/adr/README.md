# 架构决策记录（ADR）

本目录存放 android-shield 的架构决策记录（Architecture Decision Records）：一事一文，定稿后只改状态、不改原文；决策被后续取代时新写一条，并在旧文中标注 Superseded。

2026-12-28 起，仓库文档由 RFC 形式迁移为 ADR：原 `docs/rfc-app-component-factory-shell.md` 与 `docs/rfc-gui.md` 分别迁为 ADR-0001 与 ADR-0002，RFC 原文保留在 git 历史中。

| 编号 | 标题 | 状态 |
| --- | --- | --- |
| [ADR-0001](ADR-0001-app-component-factory-shell.md) | AppComponentFactory 独立壳 DEX 加密架构 | Accepted（核心决策已落地，部分设计点已演进） |
| [ADR-0002](ADR-0002-gui.md) | GUI 桌面端（shield-gui） | Accepted（已实现并随 v0.2.0 发布，实机人工冒烟待完成） |
| [ADR-0003](ADR-0003-hardening-roadmap.md) | 对照 Shellsmith 评估后的加固路线图采纳范围 | Accepted（规划决策，未排期） |
