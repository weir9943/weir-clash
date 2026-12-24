<div align="center">

# Weir

English | [Chinese (Simplified)](./README.zh-CN.md)

A lightweight, native Windows desktop client for `mihomo`, built with Rust and GPUI.
No Electron. No WebView. Free and open source, with zero telemetry.

[![CI](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml)

[Website](https://weir9943.github.io/weir-clash/) | [Download](#download) | [Features](#features) | [Verification](#verification) | [Build](#build-from-source) | [Security](#scope-security-and-attribution)

</div>

## Preview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://weir9943.github.io/weir-clash/03_overview_ink_en.png">
  <img src="https://weir9943.github.io/weir-clash/01_overview_paper_en.png" alt="Weir native Windows interface">
</picture>

Native Paper and Ink themes, shipped as separate Chinese and English builds.

Images show the native shell with mock data only; no real subscriptions or node credentials are included.

## Features

### Native Windows Desktop

- **Rust + GPUI shell**: a compiled native interface with no Electron, WebView, or bundled browser runtime.
- **Tray-friendly idle model**: when the main window is hidden in the tray, the shell parks its snapshot poller and suspends rendering at 0 Hz, avoiding a background repaint loop.
- **Paper and Ink themes**: light and dark appearances are available in both Chinese and English builds.
- **`Ctrl+K` command palette**: keyboard-first navigation, actions, and theme switching.
- **Built-in CLI console**: opens on demand and runs `weir` CLI commands without leaving the app; child processes are reaped and console state is released when closed.
- **Portable mode**: portable archives ship a `.portable` marker beside `Weir.exe` and keep `runtime/` alongside the binaries. Placing an empty `.portable` file next to `Weir.exe` opts a manually unpacked layout into the same self-contained behavior.

### Predictable Local Proxy and Ownership

- **Stable mixed port**: the default local mixed port is `17890`. If it is occupied, Weir scans `17891` through `17990` deterministically before falling back to an ephemeral port.
- **Optional fixed port**: set `preferred_mixed_port` (1024–65535) in Settings or with `weir settings set preferred_mixed_port <port>` to integrate with SSH, Git, and terminal tooling; use `auto` to return to the default behavior. A busy fixed port produces a clear conflict prompt instead of silently switching ports.
- **System proxy ownership guard**: Weir records a receipt for the proxy state it writes and restores only its own changes on exit. External proxy settings and PAC files are detected and left untouched.
- **Receipt refresh on port changes**: when the mixed port changes, the owned endpoint receipt is refreshed atomically so later restore operations target the correct endpoint and do not drift.
- **Shutdown and DNS cleanup**: exit, Windows logoff, and session-end handling restore the owned system proxy within a bounded budget, stop an owned TUN session, and flush the Windows DNS resolver cache. TUN disable, bootstrap recovery, and shutdown paths also flush DNS as needed.

### Configuration Ecosystem and Storage

- **Clash profiles and subscriptions**: import Clash YAML, UTF-8/UTF-16 BOM text, relative `./ruleset/*.yaml` rule-provider assets, `proxy-providers`-only profiles, remote V2Ray Base64 subscription payloads, and local files. Sing-box profiles and unsupported encodings are rejected with clear bilingual errors.
- **Instant first import**: the first import immediately shows the subscription notice once, projects nodes, regions, and a default selection from the preflighted profile, and starts a standby mihomo core in the background with system proxy and TUN strictly off. Core readiness is shown separately from traffic takeover; a manually paused core stays paused, static nodes remain visible if the core is missing or unhealthy, and the notice is not replayed on core `/proxies` sync or window reopen.
- **Unified atomic persistence**: critical state files use a unique temporary file, `write_all` plus `sync_all`, and atomic replacement with five Windows sharing-violation retries (20, 40, 80, 160, and 320 ms). Subscription commits preserve the previous usable state when persistence fails.
- **Settings compatibility**: schema additions use `serde(default)` so upgrades from v0.3.0 and v0.3.1 keep existing settings. UI preference saves patch only UI-owned keys and never overwrite advanced CLI or console settings.
- **Bounded rotation and backoff**: supervisor, tray, panic, and core logs rotate with bounded file sizes and retention; automatic subscription refresh failures back off from 5 minutes to 15 minutes, 1 hour, and 6 hours.

### Transparent Delivery and Security

- **Public reproducible builds**: release binaries are built in GitHub Actions, listed in `SHA256SUMS.txt`, and signed with the long-lived Minisign Ed25519 key published below and on the website.
- **Hardened TUN boundary**: daily use runs per-user without UAC. Elevated TUN service installation requires binaries and the pinned `mihomo` core to match compile-time SHA-256 anchors, validates the YAML policy in the service, and checks named-pipe caller SID ownership.
- **Unified update rollback guard**: in-app updates and NSIS overwrite installations arm the same 15-second startup health window. A failed startup restores the verified `.prev` binary, blacklists the bad version and stale ETag state, cleans update remnants, and reports rollback failure explicitly.
- **Honest signing disclosure**: official builds are not signed with a commercial Windows EV certificate, so Microsoft Defender SmartScreen may warn on a newly published version. Verify the files below before running them.

## Download

| Package | Chinese build | English build |
| --- | --- | --- |
| Installer (Recommended) | [`Weir-zh-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-Setup.exe) | [`Weir-en-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-Setup.exe) |
| Portable | [`Weir-zh-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-portable.zip) | [`Weir-en-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-portable.zip) |

Installers run per user without UAC, install to `%LocalAppData%\Programs\Weir`, and preserve the existing `runtime/` folder on upgrade. Portable archives contain the root `Weir.exe`, `bin/`, and the `.portable` marker. Browse every asset on the [Releases page](https://github.com/weir9943/weir-clash/releases/latest).

Portable archives are intended for inspection or side-by-side use; installers are the recommended upgrade path for existing users.

> [!IMPORTANT]
> **Upgrading from v0.3.0 or v0.3.1:** open Settings -> Advanced & Maintenance and use the in-app update check. **Upgrading from v0.2.0 or an earlier preview:** install v0.3.2 manually once (or replace the portable files). An earlier release-asset redirect change on GitHub prevented those older builds from finishing the in-app update check; releases from v0.3.0 onward follow the current signed manifest redirect flow.

> [!NOTE]
> Official builds are not signed with a commercial Windows EV certificate, so Microsoft Defender SmartScreen may show a warning for a newly published version. Verify the files below before running them.

## Verification and Build from Source

### Verification

The release signing key is the long-lived Minisign Ed25519 key matching `weir-release.pub`, also published on the website and in `release-latest.json`:

```
RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9
```

PowerShell example (requires `minisign` and `curl.exe` on `PATH`):

```powershell
$b = 'https://github.com/weir9943/weir-clash/releases/latest/download'
curl.exe -fL "$b/SHA256SUMS.txt" -o SHA256SUMS.txt; curl.exe -fL "$b/SHA256SUMS.txt.minisig" -o SHA256SUMS.txt.minisig
minisign -Vm SHA256SUMS.txt -x SHA256SUMS.txt.minisig -P RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9
curl.exe -fL "$b/Weir-zh-Setup.exe" -o Weir-zh-Setup.exe; curl.exe -fL "$b/Weir-zh-Setup.exe.minisig" -o Weir-zh-Setup.exe.minisig
minisign -Vm .\Weir-zh-Setup.exe -x .\Weir-zh-Setup.exe.minisig -P RWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9; (Get-FileHash .\Weir-zh-Setup.exe -Algorithm SHA256).Hash -in (Get-Content SHA256SUMS.txt | ForEach-Object { ($_ -split '\s+')[0] })
```

`SHA256SUMS.txt` and its `.minisig` are attached to every stable GitHub Release. Use the same commands for the English installer by replacing `Weir-zh-Setup.exe` with `Weir-en-Setup.exe`.

### Build from Source

Requires Windows, Rust stable, and Visual Studio C++ Build Tools. The default build is Chinese; use `lang-en` for English:

```powershell
cargo build --release --workspace
cargo build --release --workspace --no-default-features --features lang-en
```

For reproducible packaging and TUN service binaries, use the release scripts:

```powershell
./scripts/build_release.ps1 -Task tun-service
./scripts/build_release.ps1 -Task workspace -Lang zh
./scripts/stage_portable.ps1 -OutDir target\portable\Weir-zh -Clean
```

Swap `-Lang zh` for `-Lang en` for the English package. Core versions, runner images, upstream hashes, and release contract anchors live in [`release-pins.json`](./release-pins.json).

## Scope, Security, and Attribution

- **Issue scope**: only reproducible client defects submitted through the issue templates are accepted; an automated gatekeeper validates required fields. Subscription provider, airport, and proxy node configuration support is not provided.
- **Security**: report vulnerabilities privately through GitHub Private Vulnerability Reporting as described in [SECURITY.md](./SECURITY.md). Do not disclose unpatched vulnerabilities in public issues.
- **Attribution**: packaged releases include [`THIRD-PARTY-NOTICES.html`](https://github.com/weir9943/weir-clash/releases/latest/download/THIRD-PARTY-NOTICES.html) and bundle the upstream [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) core (version pinned in [`release-pins.json`](./release-pins.json), currently `v1.19.35`), licensed under GPL-3.0.
- **License**: Weir itself is licensed under GPL-3.0-only; see [LICENSE](./LICENSE).
