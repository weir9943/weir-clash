# Weir

Local-first Windows proxy controller written in Rust with a native GPUI desktop shell, JSON CLI, and MCP stdio server.

## Download

- Website: https://weir9943.github.io/weir-clash/
- Latest release: https://github.com/weir9943/weir-clash/releases/latest
- Installers: `Weir-zh-Setup.exe` (Chinese) and `Weir-en-Setup.exe` (English) install per user without UAC prompts and preserve existing configuration during upgrades.
- Portable packages: `Weir-zh-portable.zip` and `Weir-en-portable.zip` contain the root `Weir.exe` and `bin/`.

## Features

- Native GPUI desktop shell, tray controls, and supervised `mihomo` core.
- Multiple subscriptions, strict config validation, per-app TUN whitelist rules, and redacted diagnostics.
- Local JSON CLI and MCP stdio server with read-only and full-control modes.

## Build from source

Requires Rust stable and Visual Studio C++ Build Tools.

```powershell
./scripts/build_release.ps1 -Task tun-service
./scripts/build_release.ps1 -Task workspace -Lang zh
./scripts/stage_portable.ps1 -OutDir target\portable\Weir-zh -Clean
```

Use `-Lang en` and a matching output directory for the English portable package. Build outputs belong in `target/` and must not be committed.

## Verify before running

Every official release includes `SHA256SUMS.txt` and Minisign signatures. Check hashes with `Get-FileHash -Algorithm SHA256`, then verify `SHA256SUMS.txt` and each artifact with the Minisign Ed25519 public key published in the release verification assets and on the website.

Official builds are not signed with a commercial Windows certificate, so SmartScreen may show a standard warning for a new release. Verify the checksum and signature before running any downloaded file.

## Security

Report vulnerabilities privately through GitHub Private Vulnerability Reporting as described in [SECURITY.md](./SECURITY.md). Do not open public issues for unpatched security problems.

## Support scope

Issues are limited to reproducible client defects submitted through the bug report template; subscription or node configuration support is not provided.

Bundled upstream core: [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo), using the version pinned in [`release-pins.json`](./release-pins.json) and licensed under GPL-3.0.
