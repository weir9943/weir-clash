<div align="center">

# Weir

[English](./README.md) | 简体中文

一款轻量、原生的 Windows 桌面端 `mihomo` 客户端，基于 Rust 与 GPUI 构建。
不使用 Electron，不内嵌 WebView。免费开源，零遥测。

[![CI](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml)

[官网](https://weir9943.github.io/weir-clash/) | [下载](#下载) | [功能特性](#功能特性) | [校验](#校验) | [从源码构建](#从源码构建) | [适用范围与安全](#适用范围安全与署名)

</div>

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://weir9943.github.io/weir-clash/03_overview_ink_en.png">
  <img src="https://weir9943.github.io/weir-clash/01_overview_paper_en.png" alt="Weir 原生 Windows 界面">
</picture>

原生纸白与墨黑双主题，提供独立的中文与英文构建版本。

图片仅展示使用模拟数据的原生界面，不含任何真实订阅或节点凭据。

## 功能特性

### 原生 Windows 桌面体验

- **Rust + GPUI 原生外壳**：编译式原生界面，不依赖 Electron、WebView 或随附浏览器运行时。
- **托盘友好的空闲模型**：主窗口隐藏到托盘后，界面外壳会停用快照轮询并暂停渲染（0 Hz），不会维持后台重绘循环。
- **纸白与墨黑双主题**：浅色与深色外观同时覆盖中文和英文构建版本。
- **`Ctrl+K` 命令面板**：以键盘优先的方式完成页面跳转、常用操作和主题切换。
- **内置 CLI 控制台**：按需打开，无需离开应用即可执行 `weir` CLI 命令；控制台关闭时会回收子进程并释放相关状态。
- **便携模式**：便携包在 `Weir.exe` 旁附带 `.portable` 标记，并将 `runtime/` 保留在程序目录内。手动解压的程序目录只需在 `Weir.exe` 旁放置空文件 `.portable`，即可启用同样的自包含行为。

### 可预期的本地代理与所有权守卫

- **稳定的混合端口**：默认本地混合端口为 `17890`。若该端口被占用，Weir 会按确定顺序尝试 `17891` 至 `17990`，全部不可用时才回退到系统临时端口。
- **可选固定端口**：可在设置页或通过 `weir settings set preferred_mixed_port <port>` 设置 `preferred_mixed_port`（1024–65535），便于适配 SSH、Git 和终端工具；使用 `auto` 可恢复默认行为。手动固定的端口被占用时会给出清晰的冲突提示，不会静默切换端口。
- **系统代理所有权守卫**：Weir 会为自身写入的系统代理状态保存回执，退出时只归还自己写入的改动。外部代理设置与 PAC 文件会被识别并保持原样。
- **端口变更刷新回执**：混合端口发生变化时，已拥有的端点回执会原子刷新，确保后续恢复操作始终指向正确端点，不产生配置漂移。
- **退出与 DNS 清理**：退出、Windows 注销和会话结束处理会在限定预算内恢复已拥有的系统代理、停止已拥有的 TUN 会话，并刷新 Windows DNS 解析器缓存。关闭 TUN、启动恢复和退出路径也会按需刷新 DNS 缓存。

### 配置生态与持久化存储

- **Clash 配置与订阅**：支持导入 Clash YAML、UTF-8/UTF-16 BOM 文本、相对路径 `./ruleset/*.yaml` 规则提供者资源、仅含 `proxy-providers` 的配置、远程 V2Ray Base64 订阅内容以及本地文件。Sing-box 配置与不支持的编码会以清晰的双语错误提示拒绝。
- **首次导入即时呈现**：首次导入会立即显示一次订阅更新提示，根据预检配置直接呈现节点、地区和默认选择，并在后台拉起待机 mihomo 核心，同时严格保持系统代理与 TUN 关闭。核心就绪状态与流量接管状态分开显示；手动暂停的核心会保持暂停，核心缺失或异常时静态节点列表仍然可见；核心 `/proxies` 同步或重新打开窗口时不会重复播放提示。
- **统一原子持久化**：关键状态文件统一使用唯一临时文件、`write_all` 与 `sync_all`，并通过原子替换写入，在 Windows 共享冲突时进行 5 次重试（退避 20、40、80、160、320 毫秒）。订阅提交若持久化失败，会保留上一份可用状态。
- **设置项升级兼容**：新增结构字段均使用 `serde(default)`，从 v0.3.0 与 v0.3.1 升级时既有设置不会丢失。界面保存偏好时只更新界面自有的键，不会覆盖 CLI 或控制台维护的高级设置。
- **有界日志轮转与退避**：supervisor、托盘、panic 与核心日志均按有界文件大小和保留数量轮转；自动刷新订阅失败后，重试间隔按 5 分钟、15 分钟、1 小时、6 小时逐级退避。

### 透明交付与安全边界

- **公开可复现构建**：发布二进制由 GitHub Actions 公开构建，记录在 `SHA256SUMS.txt` 中，并使用下方及官网公布的长效 Minisign Ed25519 密钥签名。
- **强化 TUN 权限边界**：日常使用以当前用户权限运行，不触发 UAC。提权安装 TUN 服务时，要求相关二进制与固定版本的 `mihomo` 核心匹配编译期 SHA-256 锚点，由服务端强制执行 YAML 策略校验，并校验命名管道调用方的 SID 归属。
- **统一更新回滚保护**：应用内更新与 NSIS 覆盖安装共用同一套 15 秒启动健康门禁。启动失败时会恢复经校验的 `.prev` 备份、拉黑问题版本并清理失效 ETag 状态、清除更新残留，同时明确提示回滚失败。
- **如实披露签名状态**：官方构建未使用商业 Windows EV 证书签名，因此新版本首次发布时 Microsoft Defender SmartScreen 可能给出警告。运行前请先按下方步骤核验文件。

## 下载

| 安装包 | 中文构建 | 英文构建 |
| --- | --- | --- |
| 安装程序（推荐） | [`Weir-zh-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-Setup.exe) | [`Weir-en-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-Setup.exe) |
| 便携包 | [`Weir-zh-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-portable.zip) | [`Weir-en-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-portable.zip) |

安装程序按当前用户安装，无需 UAC，默认安装到 `%LocalAppData%\Programs\Weir`，升级时保留既有的 `runtime/` 目录。便携包包含根目录 `Weir.exe`、`bin/` 与 `.portable` 标记。全部发布资产可在 [Releases 页面](https://github.com/weir9943/weir-clash/releases/latest) 查看。

便携包适合检查或并行试用；对于已有用户，推荐通过安装程序完成升级。

> [!IMPORTANT]
> **从 v0.3.0 或 v0.3.1 升级：** 打开「设置 -> 高级与维护」，使用应用内检查更新。**从 v0.2.0 或更早预览版升级：** 请先手动安装一次 v0.3.2（或替换便携包文件）。早期版本受 GitHub 发布资产重定向变更影响，无法完成应用内更新检查；从 v0.3.0 起已改用当前的签名清单重定向流程。

> [!NOTE]
> 官方构建未使用商业 Windows EV 证书签名，因此 Microsoft Defender SmartScreen 可能对新发布的版本给出警告。运行前请先按下方步骤核验文件。

## 校验与从源码构建

### 校验

发布签名密钥为与 `weir-release.pub` 对应的长效 Minisign Ed25519 密钥，同时公布在官网与 `release-latest.json` 中：

```
RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9
```

PowerShell 示例（需要 `minisign` 与 `curl.exe` 位于 `PATH` 中）：

```powershell
$b = 'https://github.com/weir9943/weir-clash/releases/latest/download'
curl.exe -fL "$b/SHA256SUMS.txt" -o SHA256SUMS.txt; curl.exe -fL "$b/SHA256SUMS.txt.minisig" -o SHA256SUMS.txt.minisig
minisign -Vm SHA256SUMS.txt -x SHA256SUMS.txt.minisig -P RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9
curl.exe -fL "$b/Weir-zh-Setup.exe" -o Weir-zh-Setup.exe; curl.exe -fL "$b/Weir-zh-Setup.exe.minisig" -o Weir-zh-Setup.exe.minisig
minisign -Vm .\Weir-zh-Setup.exe -x .\Weir-zh-Setup.exe.minisig -P RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9; (Get-FileHash .\Weir-zh-Setup.exe -Algorithm SHA256).Hash -in (Get-Content SHA256SUMS.txt | ForEach-Object { ($_ -split '\s+')[0] })
```

每个稳定版 GitHub Release 都会附带 `SHA256SUMS.txt` 及其 `.minisig`。校验英文安装程序时，将上述命令中的 `Weir-zh-Setup.exe` 替换为 `Weir-en-Setup.exe` 即可。

### 从源码构建

需要 Windows、Rust stable 与 Visual Studio C++ Build Tools。默认构建为中文；英文构建请使用 `lang-en`：

```powershell
cargo build --release --workspace
cargo build --release --workspace --no-default-features --features lang-en
```

如需可复现打包与 TUN 服务二进制，请使用发布脚本：

```powershell
./scripts/build_release.ps1 -Task tun-service
./scripts/build_release.ps1 -Task workspace -Lang zh
./scripts/stage_portable.ps1 -OutDir target\portable\Weir-zh -Clean
```

构建英文包时，将 `-Lang zh` 换成 `-Lang en`。核心版本、运行镜像、上游哈希与发布契约锚点统一维护在 [`release-pins.json`](./release-pins.json) 中。

## 适用范围、安全与署名

- **Issue 范围**：仅接受通过 Issue 模板提交且可复现的客户端缺陷；自动化门禁会校验必填字段。不提供订阅提供商、机场或代理节点配置支持。
- **安全**：请按照 [SECURITY.md](./SECURITY.md) 的说明，通过 GitHub Private Vulnerability Reporting 私下报告漏洞。不要在公开 Issue 中披露尚未修复的漏洞。
- **署名**：打包发布物包含 [`THIRD-PARTY-NOTICES.html`](https://github.com/weir9943/weir-clash/releases/latest/download/THIRD-PARTY-NOTICES.html)，并捆绑上游 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 核心（版本固定于 [`release-pins.json`](./release-pins.json)，当前为 `v1.19.35`），采用 GPL-3.0 许可。
- **许可**：Weir 本身采用 GPL-3.0-only 许可，详见 [LICENSE](./LICENSE)。
