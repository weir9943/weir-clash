# Weir v0.3.3 Release Notes / 发布说明

## Installed Build & TUN Memory / 安装版与 TUN 内存优化

**English**

- **Installed setup and non-portable runtime repair:** the NSIS installers keep the exact root `Weir.exe` + `bin/` layout without shipping the portable marker, set shortcut working directories, launch from the Finish page through the logged-on user shell instead of an elevated token, and resolve TUN core and service binaries from the install root while keeping all runtime state in the user runtime directory even when a stale `runtime/` folder exists beside the installation.
- **Bounded TUN-hosted core memory:** `weir-tun-service` starts its managed `weir-mihomo.exe` with explicit `GOGC=25` and `GOMEMLIMIT=64MiB` in a cleared minimal child environment, giving TUN traffic and large rule sets more headroom while blocking unrelated host environment variables.

**简体中文**

- **安装版与非便携运行目录修复：** NSIS 安装程序保持根目录 `Weir.exe` 与 `bin/` 的精确布局且不写入便携标记，为快捷方式显式设置工作目录，安装末尾通过当前登录用户桌面外壳降权启动而非继承管理员令牌；非便携模式从安装根目录解析 TUN 内核与服务二进制，即使安装目录残留旧 `runtime/` 也始终把运行状态写入用户数据目录，并修复托盘唤出失败后的防抖重试回退。
- **TUN 托管内核内存上限：** `weir-tun-service` 在清空并仅保留最小白名单的受控子进程环境中显式注入 `GOGC=25` 与 `GOMEMLIMIT=64MiB`，为全机 TUN 流量与大规则集保留缓冲，同时避免透传宿主机无关环境变量。

## Whole-Package Atomic Updater & Rollback / 整包原子更新与主动回退

**English**

- **Unified Dev rolling track:** the updater consumes one signed Dev feed (`schema=2` / `min_contract=2`) and atomically hands off the whole package, replacing `Weir.exe` and the entire `bin/` directory together.
- **Non-intrusive update experience:** a bottom-right update card defers to higher-priority bottom capsules so it never covers overview controls, while release highlights render in a centered, grouped What's New dialog.
- **15-second Boot Guard and one-click rollback:** startup validates the new package within a 15-second Boot Guard window and automatically rolls back the whole package on failure; users can also trigger a verified rollback manually at any time.
- **Strict front-end/back-end version handshake:** UI, supervisor, and core reject mismatched versions with a clear prompt so every component stays on the same signed Dev release.
- **ETag-safe checks, downloads, and visible retry:** manual checks and explicit downloads bypass `If-None-Match`; background HTTP 304 responses revalidate against the signed cached manifest instead of masking a newer release, downloads enter a visible progress or `Failed` retry/close state, and `supervisor.log` records redacted update lifecycle events.
- **Weak-network resilient downloads:** updates stay proxy-first with bounded retries, stream the package into a temporary `.part` file with HTTP Range resume after mid-stream disconnects, and automatically fall back to direct transfer with redacted route transitions when the proxy remains unavailable, while safely resetting on a `200 OK` Range fallback.

**简体中文**

- **单一 Dev 滚动轨道：** 更新器只消费一份签名 Dev feed（`schema=2` / `min_contract=2`），以整包原子交接方式同时替换 `Weir.exe` 与完整 `bin/` 目录。
- **非打扰更新体验：** 右下角更新卡片按底部提示胶囊优先级自动避让，绝不遮挡概览页控件；版本亮点以居中分组「新功能」弹窗呈现。
- **15 秒 Boot Guard 与一键回退：** 启动时在 15 秒 Boot Guard 窗口内校验新包，失败即自动整包回滚；用户也可随时手动触发可校验的一键回退。
- **前后端版本强握手：** UI、supervisor 与内核版本不一致时会明确提示并拒绝错配，确保所有组件始终处于同一签名 Dev 发布轨道。
- **ETag 安全拉取、下载与可见重试：** 手动检查与显式下载不再携带 `If-None-Match`；后台 HTTP 304 会结合已验签缓存清单重新比较而非掩盖更高版本，下载进入可见进度或 `Failed` 重试/关闭态，`supervisor.log` 记录脱敏后的更新生命周期事件。
- **弱网下载韧性：** 更新保持代理优先并有界重试，整包流式写入临时 `.part` 文件并在断流后按 HTTP Range 断点续传；代理持续不可用时自动下调直连并记录脱敏路由跃迁，服务端返回 `200 OK` 时安全重置，避免损坏整包。

## Port & TUN Stability / 端口与 TUN 稳态修复

**English**

- **TUN mixed-port switching:** fixed mixed-port changes while TUN is active and eliminated the stuck `Applying local proxy port...` state, so port changes converge to a clear success or failure result.
- **TUN-aware port timeout with late reconciliation:** normal port changes use a 5-second budget and TUN switches use 15 seconds; a late success response or an aligned supervisor snapshot automatically clears a stale timeout capsule, while occupied-port conflicts still fail immediately.
- **Default `17890` migration:** legacy random mixed ports are migrated back to the default `17890`, preserving deterministic fallback and manual pinning behavior.
- **Accurate update checks under TUN:** update checks with TUN enabled no longer report a false `Proxy not ready` error.

**简体中文**

- **TUN 态混合端口切换：** 修复 TUN 开启时切换混合端口与「正在应用本地代理端口...」状态机卡死问题，端口变更会稳定收敛到明确的成功或失败状态。
- **TUN 路径分档超时与晚到成功对账：** 普通模式端口切换预算为 5 秒、TUN 开启态为 15 秒；晚到的成功结果或已对齐的 supervisor 快照会自动清除过期超时胶囊，端口占用冲突仍立即报错。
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
- **Tray double-click and window recovery:** tray open requests are debounced within 600 ms, unchanged tray tooltips and menus are not rewritten at 1 Hz, and single-instance summon waits for a ready main window while restoring collapsed sizes below `800×640`.
- **Settings footer clipping:** the settings scroll content and footer are protected from vertical compression and keep safe bottom padding, so `Advanced & maintenance` and the version status line remain fully visible with any bottom capsule.
- **Drawer update actions and true floating card:** the update channel area exposes inline new-version actions, sheet dismissal preserves the available update card, opening the centered update dialog collapses the drawer, and the compact update card is an absolute root overlay with capsule-avoidance offset and zero flow height.
- **Long-run stability hardening:** the redacted URL registry is a bounded 256-entry LRU, initial windows fit scaled monitor work areas while DPI changes stay dirty and collapse-safe, resume/network-change checks debounce for two seconds and only self-heal confirmed failures, and diagnostics export a redacted 64-entry trajectory with process resource summaries.
- **Widescreen page alignment and table layout:** Overview, Nodes, Traffic, and Settings share one centered max-width container, the traffic table uses weighted flexible text columns with compact right-aligned metrics and a trailing close action, the bottom status capsule floats without consuming flow height, and the startup missing-font warning is removed.
- **Manual update check recovery:** closing a failed update card keeps direct View, Download, Retry, and Restart actions in the drawer, and an explicit Check now clears dismissed markers so a newly available build restores the floating card and download controls.

**简体中文**

- **更新卡片避让：** 右下角更新卡片按底部提示胶囊优先级避让，等待安全空间后再平滑出现，不遮挡底部导航与概览核心控件。
- **订阅抽屉内联反馈：** 订阅与校验错误直接在抽屉内完整换行展示，关闭抽屉后不会残留延迟的全局提示。
- **端口输入状态：** 更短的双语占位符（`如 17890`）在紧凑宽度下完整可见，点击重置默认会立即清空旧端口文本。
- **命令面板与列表细节：** `Ctrl+K` 根据查询内容动态显示 `Esc 清空` / `Esc 关闭`；全量唯一节点索引与统计准确；白名单输入在添加成功后自动清空。
- **托盘双击与窗口恢复：** 托盘打开请求在 600ms 窗口内合并去重，未变化的托盘提示与菜单不再按 1Hz 重复写入；单实例唤出等待主窗口就绪，并自动纠正小于 `800×640` 的塌缩尺寸后强制重绘。
- **设置页底栏防裁切：** 设置滚动内容与底栏避免被垂直压缩并保留底部安全留白，任何底部胶囊状态下「高级与维护」与版本状态行均完整可见。
- **抽屉内更新入口与真悬浮卡片：** 更新通道区域内联展示新版入口与操作，抽屉遮罩关闭保留已存在的更新卡片，打开居中更新弹窗时自动收起抽屉；紧凑更新卡片改为根视口绝对定位浮层，底部胶囊仅抬高偏移且占流高度为零。
- **长稳专项加固：** 脱敏 URL 注册表改为 256 条有界 LRU；首启窗口按缩放显示器工作区适配，DPI 切换保持脏重绘与防塌缩；休眠/网卡变更经两秒防抖后先失效网卡缓存再健康探测，仅在确认异常时触发有界自愈；诊断包导出含进程资源摘要与 64 条脱敏轨迹环形缓冲区。
- **宽屏排版与表格列宽：** 概览、节点、流量与设置共享统一居中最大宽度容器；流量表采用按比例分配的弹性文本列，协议/上传/下载/时长保持紧凑并右对齐、关闭按钮紧贴行尾；底部提示胶囊改为零占流绝对浮层，同时消除启动字体缺失告警。
- **手动检查更新恢复：** 关闭失败更新浮卡后，抽屉仍保留查看/下载/重试/重启等兜底操作；显式点击「检查更新」会清除关闭标记，重新发现新版时立即恢复浮卡与下载入口。

## CLI Console, Audit & Subscription / CLI 控制台、审计与订阅

**English**

- **Theme-native CLI console redesign:** the console now uses the active Paper/Ink palette with a compact command bar, a single three-way sidebar, a wide output pane, result summary pills, All/Issues filtering, copy all, copy issues, per-line copy, Ctrl+C filtered-view copy, command history, and safe bottom padding.
- **Fake-IP-aware audit classification:** under TUN + Fake-IP takeover, domestic direct probes intercepted by the virtual adapter are reported as an explanatory WARN instead of a false FAIL, while real timeouts and connection failures remain FAIL.
- **Latency sorting for nodes:** the Nodes toolbar offers Default and Latency sorting; tested nodes sort by ascending milliseconds, untested, timed-out, failed and informational rows stay stably at the bottom, and sorting composes with region filters and search.
- **Subscription remarks, editing and scheduled refresh:** subscription entries support persistent remarks and validated URL edits, configurable Off/12h/24h/72h auto-update schedules, legacy store compatibility, and last-good rollback protection when fetching or YAML policy validation fails.

**简体中文**

- **主题原生 CLI 控制台重做：** 控制台改用当前 Paper/Ink 配色，采用顶部精简命令栏、左侧三段切换栏与右侧宽输出台，并提供结果统计胶囊、全部/仅异常筛选、复制全部、复制异常、单行复制、Ctrl+C 复制当前过滤视图、命令历史与底部安全内边距。
- **Fake-IP 感知的审计分类：** TUN + Fake-IP 接管下国内直连探测被虚拟网卡拦截时改为带说明的 WARN 而非误报 FAIL，真实超时与连接失败仍保持 FAIL。
- **节点按延迟排序：** 节点页工具栏新增默认/按延迟排序；已测速节点按毫秒升序排列，未测速、超时、失败与信息行稳定垫底，并与地区筛选和关键词搜索叠加生效。
- **订阅备注、编辑与定时更新：** 订阅条目支持持久化备注与受校验的 URL 编辑、关闭/12/24/72 小时自动更新周期、旧订阅存储兼容，并在拉取或 YAML 策略校验失败时保留上一份可用配置与记录脱敏原因。

## Dot-Matrix Micro Loader & Motion Polish / 点阵微加载器与动效抛光

**English**

- **4x4 dot-matrix micro loader with zero idle frames:** update-card download and signature-verification states and the CLI console running indicator use a compact Paper/Ink 4x4 dot-matrix loader with distinct download-ripple and verify-pulse frames; idle, hidden, and reduced-motion states drop the ticker and stop all animation frames.
- **Restrained micro-transitions:** segmented controls and overlay/drawer surfaces use short built-in GPUI transitions that skip animation entirely when Reduce motion is enabled, keeping switches instant and layout stable.

**简体中文**

- **4×4 点阵微加载器与零空闲停帧守卫：** 更新浮卡下载/验签态与 CLI 控制台运行态改用克制的 Paper/Ink 4×4 点阵加载器，分别提供下载波纹与验签脉冲帧；空闲、隐藏或开启减少动效时彻底停止定时器与后台帧。
- **克制动效抛光：** 分段切换控件与浮层/抽屉进出采用短时内置 GPUI 过渡，开启减少动效时跳过动画并瞬时切换，保持布局稳定与低耗帧。
