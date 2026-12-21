# Security Policy

Weir is a community-maintained open-source project. Security reports are handled on an
asynchronous, best-effort basis; no service-level agreement or commercial bug bounty is
offered.

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.2.x (latest minor series) | Yes: security fixes are provided for the latest release in this series |
| Earlier versions | No: upgrade to the latest 0.2.x release |
| Unofficial or repackaged builds | No: only official GitHub Releases artifacts are covered |

Only the latest patch release in the 0.2.x series receives security fixes. Historical
releases and unofficial third-party repackages are outside the supported scope; reproduce
the issue on an official release before reporting it.

## Reporting a Vulnerability

Do not disclose unpatched vulnerabilities in public GitHub Issues, discussions, pull
requests, or social media.

Submit reports privately through GitHub Private Vulnerability Reporting (PVR):

https://github.com/weir9943/weir-clash/security/advisories/new

A useful report includes, at minimum:

- Affected Weir version and build language track (`zh` or `en`), plus installer or portable package.
- Clear reproduction steps, expected behavior, and observed behavior.
- An impact assessment describing the affected trust boundary or user data exposure.
- Confirmation that logs, configuration excerpts, and diagnostics have been redacted and contain no personal subscription URLs, node credentials, controller secrets, or tokens.

For artifact-specific reports, state the release tag, download source, and whether the file
matched the published `SHA256SUMS.txt`. Do not attach full configuration files or unredacted
diagnostic bundles.

Maintainers triage and investigate reports on an asynchronous, best-effort basis. Response
times are not guaranteed, and there is no commercial vulnerability bounty program. Please
do not send repeated follow-ups, threats, or extortion-style demands; coordinated disclosure
is expected once a fix or mitigation is available.

## Security Scope and Threat Model

### In Scope

- Bypass of credential separation between the UI, CLI, or agent control surfaces.
- Privilege escalation through local IPC, the `weir-tun-service` named pipe, or bypass of SID and core hash anchor validation.
- Bypass of Minisign or SHA-256 verification in the automatic update or release verification flow.
- Plaintext credential disclosure in diagnostics exports, logs, crash output, or CLI responses.
- NSIS installer path hijacking, DLL search order abuse, or tampering with official installers and bundled binaries.

### Out of Scope

- Vulnerabilities in the upstream `MetaCubeX/mihomo` core itself. Report these directly to the upstream project.
- Security, privacy, or reliability of third-party subscription providers, proxy nodes, or configuration sources.
- Attacks that require the attacker to already have local administrator privileges or physical control of the device.
- Standard Windows SmartScreen warnings caused by unsigned binaries. Verify official artifacts using the release verification instructions instead.

## Release Integrity

Verify every official installer, portable archive, and update artifact against
`SHA256SUMS.txt` from the matching GitHub Release. Verify `SHA256SUMS.txt` and each artifact
signature with Minisign using the Ed25519 public key published with the release verification
assets (the same key distributed as `weir-release.pub`). The checksum and key workflow is
summarized in [README.md](./README.md), and release versions, repository coordinates, and
asset contracts are pinned in [release-pins.json](./release-pins.json).

If verification fails, do not run the artifact. Report the discrepancy through GitHub
Private Vulnerability Reporting and retain the downloaded files and checksum output for
investigation.
