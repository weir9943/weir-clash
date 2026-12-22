<div align="center">

# Weir

A lightweight, native Windows desktop client for `mihomo`, built with Rust and GPUI.
No Electron. No WebView. Free and open source, with zero telemetry.

[![CI](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/weir9943/weir-clash/actions/workflows/ci.yml)

[Website](https://weir9943.github.io/weir-clash/) | [Download](#download) | [Verification](#verification) | [Build](#build-from-source) | [Security](#scope-security-and-attribution)

</div>

## Preview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://weir9943.github.io/weir-clash/03_overview_ink_en.png">
  <img src="https://weir9943.github.io/weir-clash/01_overview_paper_en.png" alt="Weir native Windows interface">
</picture>

Native paper and ink themes, shipped as separate Chinese and English builds.

Images show the native shell with mock data only; no real subscriptions or node credentials are included.

## Principles and Native Architecture

- **Native Rust + GPUI**: a compiled GPUI shell with native window rendering, low idle overhead, and no Electron or WebView runtime.
- **Free, Open Source, and Zero Telemetry**: GPL-3.0-only source with no account system, no analytics SDKs, and no background reporting.
- **Isolated Control Plane**: an independent supervisor process and loopback control plane keep UI and CLI credentials separate; batch latency probes and slow operations stay off the UI thread.
- **Hardened Privilege Boundary**: daily use runs per-user without UAC; elevated TUN service setup is bound to a pinned SHA-256 core hash and named-pipe SID validation.
- **Verifiable Supply Chain**: public GitHub Actions builds, Minisign Ed25519 signatures for installers and update manifests, and a unified `SHA256SUMS.txt`.

## Download

| Package | Chinese build | English build |
| --- | --- | --- |
| Installer (Recommended) | [`Weir-zh-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-Setup.exe) | [`Weir-en-Setup.exe`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-Setup.exe) |
| Portable | [`Weir-zh-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-zh-portable.zip) | [`Weir-en-portable.zip`](https://github.com/weir9943/weir-clash/releases/latest/download/Weir-en-portable.zip) |

Installers run per user without UAC, install to `%LocalAppData%\Programs\Weir`, and preserve the existing `runtime/` folder on upgrade. Portable archives contain the root `Weir.exe` and `bin/`. Browse every asset on the [Releases page](https://github.com/weir9943/weir-clash/releases/latest).

Portable archives are intended for inspection or side-by-side use; installers are the recommended upgrade path for existing users.

> [!IMPORTANT]
> **Upgrading from v0.2.0 or an earlier v0.3.0 preview:** download v0.3.0 or newer and install it manually once (or replace the portable files). A release-asset redirect change on GitHub prevented those older builds from finishing the in-app update check; releases from v0.3.0 onward follow the current signed manifest redirect flow, so later in-app updates work without manual steps.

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
