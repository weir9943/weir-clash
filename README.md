# Weir

Weir is a local-first Windows desktop proxy controller written in Rust with a GPUI shell.

- **Desktop shell**: native GPUI interface, tray controls, and `mihomo` core supervision.
- **Subscriptions and routing**: multi-subscription management, tolerant YAML cleanup, per-app TUN whitelist rules, and redacted diagnostics.
- **Agent interface**: JSON CLI and MCP stdio server with read-only and full-control modes.

## Build

Requires Rust stable and Visual Studio C++ Build Tools.

Chinese package (default):

```powershell
./scripts/build_release.ps1 -Task tun-service
./scripts/build_release.ps1 -Task workspace -Lang zh
./scripts/stage_portable.ps1 -OutDir target\portable\Weir-zh -Clean
```

English package:

```powershell
./scripts/build_release.ps1 -Task tun-service
./scripts/build_release.ps1 -Task workspace -Lang en
./scripts/stage_portable.ps1 -OutDir target\portable\Weir-en -Clean
```

`build_release.ps1` applies source-path remapping; each portable folder contains `Weir.exe` and `bin/`.

## Verify and license

Verify SHA256 checksums with `Get-FileHash -Algorithm SHA256` and verify each Minisign signature with Minisign before running a release asset.
Local unsigned builds can trigger the standard Windows SmartScreen prompt.
Weir is licensed under GPL-3.0-only; see `LICENSE`.
