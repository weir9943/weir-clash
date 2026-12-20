# Upstream notice

`vendor/weir-tun-service` is a minimal namespace-isolated fork of
[`clash-verge-rev/clash-verge-service-ipc`](https://github.com/clash-verge-rev/clash-verge-service-ipc)
at tag **v2.8.2** (commit `3e06ff153e9cb19ae20e0a61f861b371d3f7b2aa`), licensed under GPL-3.0
(see `LICENSE` in this directory).

Weir-specific changes (reproducible via `scripts/patch_vendor_tun.py` plus the manual edits listed in
`docs/TUN_SERVICE.md` §1.4):

- channel identity `weir` / `weir-tun-service` / Windows service `weir_tun_service`
- named pipes `\\.\pipe\weir-tun-service` and `\\.\pipe\weir-mihomo-weir-<owner_key>`
- service binaries `weir-tun-service{,-install,-uninstall}.exe`, state dir `%ProgramData%\weir-tun-service`
- trusted core name `weir-mihomo.exe`, owner token `.weir-tun-service-owner-token`
- protocol header `X-Weir-Tun-Service-Protocol`, Weir-specific handshake magic, `/magic` reply `WeirTun!`
- package renamed to `weir-tun-service-ipc` and detached from the Weir workspace
- `build.rs` embeds `../../assets/weir.ico` as icon resource ordinal 1 into all
  three Windows binaries (via `embed-resource`); no service/IPC logic touched

No upstream security check was removed or weakened.
