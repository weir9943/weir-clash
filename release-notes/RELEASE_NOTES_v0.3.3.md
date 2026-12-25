# Weir v0.3.3 Release Notes / 发布说明

## Whole-Package Atomic Updater & Rollback / 整包原子更新与主动回退

**English**

- **Unified Dev rolling track:** the updater consumes one signed Dev feed (`schema=2` / `min_contract=2`) and atomically hands off the whole package, replacing `Weir.exe` and the entire `bin/` directory together.
- **Non-intrusive update experience:** a bottom-right update card defers to higher-priority bottom capsules so it never covers overview controls, while release highlights render in a centered, grouped What's New dialog.
- **15-second Boot Guard and one-click rollback:** startup validates the new package within a 15-second Boot Guard window and automatically rolls back the whole package on failure; users can also trigger a verified rollback manually at any time.
- **Strict front-end/back-end version handshake:** UI, supervisor, and core reject mismatched versions with a clear prompt; users on `v0.3.2` and earlier can overwrite-install once to join the new updater contract seamlessly.

**简体中文**

- **单一 Dev 滚动轨道：** 更新器只消费一份签名 Dev feed（`schema=2` / `min_contract=2`），以整包原子交接方式同时替换 `Weir.exe` 与完整 `bin/` 目录。
- **非打扰更新体验：** 右下角更新卡片按底部提示胶囊优先级自动避让，绝不遮挡概览页控件；版本亮点以居中分组「新功能」弹窗呈现。
- **15 秒 Boot Guard 与一键回退：** 启动时在 15 秒 Boot Guard 窗口内校验新包，失败即自动整包回滚；用户也可随时手动触发可校验的一键回退。
- **前后端版本强握手：** UI、supervisor 与内核版本不一致时会明确提示并拒绝错配；`v0.3.2` 及更早版本用户覆盖安装一次即可无缝接入新的更新契约。

## Port & TUN Stability / 端口与 TUN 稳态修复

**English**

- **TUN mixed-port switching:** fixed mixed-port changes while TUN is active and eliminated the stuck `Applying local proxy port...` state, so port changes converge to a clear success or failure result.
- **Default `17890` migration:** legacy random mixed ports are migrated back to the default `17890`, preserving deterministic fallback and manual pinning behavior.
- **Accurate update checks under TUN:** update checks with TUN enabled no longer report a false `Proxy not ready` error.

**简体中文**

- **TUN 态混合端口切换：** 修复 TUN 开启时切换混合端口与「正在应用本地代理端口...」状态机卡死问题，端口变更会稳定收敛到明确的成功或失败状态。
- **默认 `17890` 迁移：** 旧随机混合端口会迁回默认 `17890`，同时保留确定性顺延与手动固定行为。
- **TUN 态更新检查：** 修复 TUN 开启时检查更新误报「代理未就绪」的问题。

## Delay Calibration & Performance / 测速校准与性能重构

**English**

- **Accurate node delay tests:** `unified-delay` is enabled by default, with explicit `expected=204` validation to reject false results and decoupled concurrency so one slow probe cannot block unrelated measurements.
- **Metadata fast path:** profile metadata reads use a fast path to avoid unnecessary full parsing and file churn.
- **On-demand rendering:** per-page snapshot sharding and on-demand vblank redraw substantially reduce idle CPU usage and disk reads while keeping interactions responsive.

**简体中文**

- **节点测速校准：** 默认启用 `unified-delay`，通过显式 `expected=204` 校验防止结果误判，并解耦并发调度，避免单个慢探测阻塞其他测速。
- **元数据快路径：** 配置元数据读取走快路径，减少不必要的完整解析与文件抖动。
- **按需渲染：** 按页快照分片配合按需 vblank 重绘，大幅降低空闲 CPU 占用与读盘，同时保持交互流畅。

## UI & Layout Polish / 界面细节与全页体检修复

**English**

- **Update card avoidance:** the floating update card yields to the bottom capsule priority and waits for available safe space before appearing, avoiding overlap with navigation and overview controls.
- **Inline subscription feedback:** subscription and validation errors now render inline inside the drawer with full wrapping, and closing the drawer clears any delayed global message.
- **Port input state:** a shorter bilingual placeholder (`e.g. 17890`) stays fully visible at compact widths, and resetting to the default port immediately clears stale input text.
- **Command palette and list polish:** `Ctrl+K` shows a dynamic `Esc clear` / `Esc close` hint based on the query, indexes the full unique node set with accurate counts, and the whitelist input clears after a successful add.

**简体中文**

- **更新卡片避让：** 右下角更新卡片按底部提示胶囊优先级避让，等待安全空间后再平滑出现，不遮挡底部导航与概览核心控件。
- **订阅抽屉内联反馈：** 订阅与校验错误直接在抽屉内完整换行展示，关闭抽屉后不会残留延迟的全局提示。
- **端口输入状态：** 更短的双语占位符（`如 17890`）在紧凑宽度下完整可见，点击重置默认会立即清空旧端口文本。
- **命令面板与列表细节：** `Ctrl+K` 根据查询内容动态显示 `Esc 清空` / `Esc 关闭`；全量唯一节点索引与统计准确；白名单输入在添加成功后自动清空。
