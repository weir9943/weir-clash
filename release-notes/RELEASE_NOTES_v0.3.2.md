# Weir v0.3.2 Release Notes / 发布说明

## Upgrade Notice / 升级说明

**English**

- **v0.3.0 and v0.3.1 stable users:** open **Settings → Advanced & Maintenance** and check for updates to complete the in-app automatic upgrade.
- **v0.2.0 and earlier preview users:** download v0.3.2 manually (installer or portable package) and overwrite-install once. Those older builds cannot complete the in-app update check reliably, so a one-time manual installation is required; later in-app updates work normally.

**简体中文**

- **v0.3.0 与 v0.3.1 正式版用户：** 打开「设置 → 高级与维护」，检查更新即可完成应用内自动升级。
- **v0.2.0 及更早预览版用户：** 请手动下载 v0.3.2（安装程序或便携包）并覆盖安装一次。这些早期版本无法可靠完成应用内更新检查，因此需要一次性手动安装；之后的版本可正常使用应用内更新。

## Security Hardening (Batch 1) / 安全加固（第一批）

**English**

- **TUN elevation trust anchors:** elevated TUN installation now verifies the service, installer, uninstaller, and pinned `mihomo` core against build-time SHA-256 anchors, with server-side validation of core candidates, owner tokens, and YAML policy before any privileged launch.
- **Service-side YAML policy:** the TUN service parses and sanitizes submitted Clash YAML and runtime assets instead of trusting client-side filtering, blocking dangerous control-plane keys, unsafe provider URLs, and path traversal outside the runtime generation directory.
- **Pipe and handle lifetime hardening:** TUN control pipes use overlapped I/O with owned handles and RAII cleanup so timeouts cannot close a handle still in use or leak worker threads; elevated helper paths and autostart targets are validated before launch.
- **Network and local-binding policy:** probe HTTP hops enforce the same public-address, redirect, and shared-deadline checks as direct requests; AI binding and UWP loopback helpers reuse validated path and account boundaries.

**简体中文**

- **TUN 提权信任锚点：** 提权安装 TUN 服务时，服务、安装器、卸载器与固定版本的 `mihomo` 核心必须匹配编译期 SHA-256 锚点；服务端会在任何特权启动之前校验核心候选、所有者令牌与 YAML 策略。
- **服务端 YAML 策略：** TUN 服务会自行解析并净化提交的 Clash YAML 与运行时资产，不再把客户端过滤当作安全边界，拒绝危险控制面键、不安全 provider URL，以及越出运行时 generation 目录的路径穿越。
- **管道与句柄生命周期加固：** TUN 控制管道改用重叠 I/O、独立所有权句柄与 RAII 清理，超时后不会关闭仍被使用的句柄或泄漏工作线程；提权辅助程序路径与自启目标在启动前均经过校验。
- **网络与本地绑定策略：** 探测请求的 HTTP 跳转执行与直连一致的公网地址、重定向与共享截止时间校验；AI 绑定与 UWP 回环辅助逻辑复用经过校验的路径与账户边界。

## Stability and Experience (Batch 2) / 稳态与体验（第二批）

**English**

- **Stable mixed port with manual override:** the default local mixed port is `17890`, with deterministic fallback across `17891`–`17990` before an ephemeral port. Users can pin `preferred_mixed_port` (1024–65535) from Settings or the CLI for SSH, Git, and terminal tooling; a busy fixed port reports a clear bilingual conflict instead of switching silently, and `auto` restores the default behavior.
- **Proxy ownership receipts and lifecycle cleanup:** system proxy changes persist an `owned_endpoint` receipt that is refreshed atomically on port changes, so restore targets the correct endpoint and never touches external proxy or PAC settings. Exit, TUN disable/recovery failures, and Windows session-end/logoff paths restore only Weir-owned proxy state, stop an owned TUN session within a bounded budget, and flush the Windows DNS resolver cache.
- **First-import experience and standby core:** the first import shows the update notice once, immediately projects nodes, regions, and default selection from the preflighted profile, and starts a standby `mihomo` core in the background with system proxy and TUN strictly off. Core readiness is shown separately from traffic takeover; manually paused cores stay paused, static nodes remain visible when the core is missing or unhealthy, and the notice is not replayed on `/proxies` sync or window reopen.
- **Atomic storage and upgrade compatibility:** critical state files share unique temporary files, `write_all` plus `sync_all`, atomic replacement, and five Windows sharing-violation retries (20/40/80/160/320 ms). Geodata replacement no longer deletes a valid target, failed subscription commits preserve the previous usable state, ACL degradation is surfaced and TUN prechecks require NTFS, and new persisted fields use `serde(default)` so v0.3.0/v0.3.1 settings survive upgrades. UI preference saves patch only UI-owned keys and no longer overwrite CLI or console advanced settings.
- **Profile ecosystem and long-running robustness:** support expanded for Clash YAML, UTF-8/UTF-16 BOM input, relative `./ruleset/*.yaml` providers, `proxy-providers`-only profiles, remote V2Ray Base64 subscriptions (with 4 MiB, SSRF, and redaction limits), and local-file import through one classifier with clear Sing-box/encoding errors. Core `/providers/proxies` fallback is handled; supervisor, tray, panic, and core logs rotate with bounded sizes; probe/diagnostic reports are pruned; automatic refresh backoff escalates from 5 minutes to 15 minutes, 1 hour, and 6 hours.
- **Installer and update rollback resilience:** NSIS installs now use a graceful close sequence, quit marker, RPC shutdown, forced-exit verification, `.prev` backup, rollback on copy failure, and a Boot Guard install marker. Boot Guard fails closed on missing or corrupt `.prev`, blacklists bad versions and stale ETag state (including rejecting 304), cleans update remnants, and surfaces explicit rollback failure. Test HTTP stubs were hardened for Windows resets, timeouts, full request draining, and clean shutdown.

**简体中文**

- **稳定混合端口与手动固定：** 默认本地混合端口为 `17890`，被占用时在 `17891`–`17990` 之间确定性顺延，全部不可用时才使用系统临时端口。可在设置页或 CLI 中固定 `preferred_mixed_port`（1024–65535）以适配 SSH、Git 与终端工具；固定端口被占用时会给出清晰的双语冲突提示，不会静默切换；设为 `auto` 可恢复默认行为。
- **系统代理回执与生命周期清理：** 系统代理改动会持久化 `owned_endpoint` 回执，并在端口变化时原子刷新，确保恢复操作命中正确端点，且绝不触碰外部代理或 PAC 设置。退出、关闭 TUN、TUN 恢复失败以及 Windows 会话结束/注销路径只归还 Weir 自己写入的代理状态，在限定预算内停止已拥有的 TUN 会话，并刷新 Windows DNS 解析器缓存。
- **首次导入体验与待机核心：** 首次导入仅显示一次更新提示，立即根据预检配置呈现节点、地区与默认选择，并在后台拉起待机 `mihomo` 核心，同时严格关闭系统代理与 TUN。核心就绪与流量接管分开提示；手动暂停的核心保持暂停，核心缺失或异常时静态节点仍可见；核心 `/proxies` 同步或重新打开窗口时不会重复播放提示。
- **原子存储与升级兼容：** 关键状态文件统一使用唯一临时文件、`write_all` 与 `sync_all`、原子替换，并在 Windows 共享冲突时进行 5 次重试（20/40/80/160/320 毫秒）。geodata 替换不再误删有效目标，订阅提交失败会保留上一份可用状态，ACL 降级会显式暴露且 TUN 预检要求 NTFS；新增持久化字段使用 `serde(default)`，确保 v0.3.0/v0.3.1 的设置可平滑升级。界面保存偏好时只补丁界面自有的键，不再覆盖 CLI 或控制台的高级设置。
- **配置生态与长稳运行：** 扩展支持 Clash YAML、UTF-8/UTF-16 BOM 输入、相对路径 `./ruleset/*.yaml` 提供者、仅含 `proxy-providers` 的配置、远程 V2Ray Base64 订阅（带 4 MiB、SSRF 与脱敏限制），并通过统一分类器导入本地文件，对 Sing-box 或不支持的编码给出清晰错误。核心 `/providers/proxies` 兜底已接入；supervisor、托盘、panic 与核心日志有界轮转；探测/诊断报告按数量清理；自动刷新失败后按 5 分钟、15 分钟、1 小时、6 小时逐级退避。
- **安装器与更新回滚韧性：** NSIS 安装改为优雅关闭顺序、退出标记、RPC 关闭、强制退出核验、`.prev` 备份、复制失败回滚与 Boot Guard 安装标记。Boot Guard 对缺失或损坏的 `.prev` 采用失败关闭策略，拉黑问题版本与失效 ETag 状态（包含拒绝 304），清理更新残留并明确提示回滚失败。测试用 HTTP 桩针对 Windows 重置、超时、完整请求排空与干净关闭完成加固。

## Verification Checklist / 校验清单

- Bilingual `cargo fmt --all -- --check`, `cargo metadata --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked`: **527 passed under `lang-zh` and 527 passed under `lang-en`**.
- Stable-channel build metadata (`WEIR_BUILD_CHANNEL=stable`): `BASE_VERSION="0.3.2"`, `BUILD_CHANNEL="stable"`, `FEEDBACK_ENABLED=false`.
- English release binaries: 5/5 built with the release scripts and verified by `verify-hygiene.py binary` with `unplanned_cjk={}` and `path_hit_total=0`; elevated TUN binaries contain zero CJK string runs.
- Release mirror checks: `validate-yaml.py`, `verify-hygiene.py pins` (`0.3.2 / stable`), `verify-hygiene.py source`, issue-gatekeeper tests, `cargo fmt --check`, and dual-lock `cargo audit` pass; `maint.ps1 -Mode check` reports **RED=0**.
- Release asset contract unchanged: 16 signed assets (bilingual setup/portable/minisign, manifests, checksums, and third-party notices).
