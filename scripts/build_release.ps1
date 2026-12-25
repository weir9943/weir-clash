# Builds release artifacts with deterministic source-path remapping. Every
# published binary must go through this script so local user, workspace, Cargo
# home, and registry paths never reach debug strings or panic locations.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("workspace", "sign-helper", "tun-service", "manifest")]
    [string]$Task,
    [ValidateSet("zh", "en")]
    [string]$Lang = "zh",
    [string]$Version = "",
    [string]$Tag = "",
    [string]$DistDir = "dist",
    [string]$BaseUrl = "",
    [string]$NotesRoot = "release-notes",
    [string]$SignKey = ""
)

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$pinsPath = Join-Path $root "release-pins.json"
if (-not (Test-Path -LiteralPath $pinsPath -PathType Leaf)) {
    throw "release-pins.json is required for release builds"
}
$pins = Get-Content -LiteralPath $pinsPath -Raw -Encoding UTF8 | ConvertFrom-Json
$cargoToml = Get-Content -LiteralPath (Join-Path $root "Cargo.toml") -Raw -Encoding UTF8
$versionMatch = [regex]::Match($cargoToml, '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success -or [string]$pins.version -ne $versionMatch.Groups[1].Value) {
    throw "release-pins.json version must match Cargo.toml [package].version"
}
$pinnedMihomoSha256 = ([string]$pins.mihomo.exe_sha256).ToLowerInvariant()
if ($pinnedMihomoSha256 -notmatch '^[0-9a-f]{64}$') {
    throw "release-pins.json mihomo.exe_sha256 is invalid"
}
$releaseChannel = ([string]$pins.release_channel).Trim().ToLowerInvariant()
if ($releaseChannel -ne "dev") {
    throw "release-pins.json release_channel must be dev"
}
$rollingTag = ([string]$pins.rolling_tag).Trim()
if ($rollingTag -notmatch '^[A-Za-z0-9._-]+$') {
    throw "release-pins.json rolling_tag is invalid"
}
if ($env:WEIR_MIHOMO_SHA256 -and $env:WEIR_MIHOMO_SHA256.ToLowerInvariant() -ne $pinnedMihomoSha256) {
    throw "WEIR_MIHOMO_SHA256 does not match release-pins.json"
}
$userHome = $env:USERPROFILE
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $userHome ".cargo" }

# rustc applies the last matching --remap-path-prefix, so broader prefixes must
# be registered first and more specific prefixes last.
$script:remaps = [System.Collections.Generic.List[string]]::new()
function Add-RemapPrefix([string]$From, [string]$To) {
    if (-not $From) { return }
    $full = [System.IO.Path]::GetFullPath($From).TrimEnd('\', '/')
    if (-not $full) { return }
    $variants = @(
        "--remap-path-prefix=$full=$To",
        "--remap-path-prefix=$full\=$To/",
        "--remap-path-prefix=$($full.Replace('\', '/'))=$To",
        "--remap-path-prefix=$($full.Replace('\', '/'))/=$To/"
    )
    foreach ($item in $variants) {
        if (-not $script:remaps.Contains($item)) { $script:remaps.Add($item) }
    }
}

if ($env:HOME) { Add-RemapPrefix $env:HOME "/home" }
if ($userHome) { Add-RemapPrefix $userHome "/home" }
Add-RemapPrefix $cargoHome "/cargo"
$registrySrc = Join-Path $cargoHome "registry\src"
if (Test-Path $registrySrc) {
    Get-ChildItem -Directory $registrySrc | ForEach-Object { Add-RemapPrefix $_.FullName "/cargo/registry/src" }
}
$gitCheckouts = Join-Path $cargoHome "git\checkouts"
if (Test-Path $gitCheckouts) {
    Get-ChildItem -Directory $gitCheckouts | ForEach-Object { Add-RemapPrefix $_.FullName "/cargo/git/checkouts" }
}
if ($env:TEMP) { Add-RemapPrefix $env:TEMP "/tmp" }
Add-RemapPrefix $root "/build"

$flags = [System.Collections.Generic.List[string]]::new()
$flags.Add("-C")
$flags.Add("link-arg=/DEBUG:NONE")
foreach ($item in $script:remaps) { $flags.Add($item) }
$env:CARGO_ENCODED_RUSTFLAGS = ($flags -join [char]0x1F)
Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue

$targetRoot = if ($env:CARGO_TARGET_DIR) {
    [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR.Trim('"'))
} else {
    Join-Path $root "target"
}
function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

Push-Location $root
try {
    switch ($Task) {
        "workspace" {
            Remove-Item Env:WEIR_BUILD_FEED_STABLE -ErrorAction SilentlyContinue
            Remove-Item Env:WEIR_BUILD_FEED_NIGHTLY -ErrorAction SilentlyContinue
            $env:WEIR_BUILD_CHANNEL = $releaseChannel
            $feedLang = if ($Lang -eq "en") { "en" } else { "zh" }
            $expectedFeed = "https://github.com/$($pins.repo)/releases/download/$rollingTag/update-manifest-$feedLang.json"
            if ($env:WEIR_BUILD_FEED_DEV) {
                if ($env:WEIR_BUILD_FEED_DEV.Trim() -ne $expectedFeed) {
                    throw "WEIR_BUILD_FEED_DEV must match the rolling Dev feed in release-pins.json"
                }
            } else {
                $env:WEIR_BUILD_FEED_DEV = $expectedFeed
            }
            $releaseDir = Join-Path $targetRoot "release"
            $anchorNames = @{
                "WEIR_TUN_SERVICE_SHA256" = "weir-tun-service.exe"
                "WEIR_TUN_INSTALLER_SHA256" = "weir-tun-service-install.exe"
                "WEIR_TUN_UNINSTALLER_SHA256" = "weir-tun-service-uninstall.exe"
            }
            $anchorsReady = $true
            foreach ($name in $anchorNames.Values) {
                if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $name))) { $anchorsReady = $false }
            }
            foreach ($envName in $anchorNames.Keys) {
                if ($anchorsReady) {
                    Set-Item -Path "Env:$envName" -Value (Get-Sha256Hex (Join-Path $releaseDir $anchorNames[$envName]))
                } else {
                    Remove-Item -Path "Env:$envName" -ErrorAction SilentlyContinue
                }
            }
            $env:WEIR_MIHOMO_SHA256 = $pinnedMihomoSha256
            if ($Lang -eq "en") {
                cargo build --release --workspace --no-default-features --features lang-en
            } else {
                cargo build --release --workspace
            }
            if ($LASTEXITCODE -ne 0) { throw "workspace release build failed ($Lang)" }
        }
        "sign-helper" {
            cargo build --release -p weir-updater --example sign_release
            if ($LASTEXITCODE -ne 0) { throw "signing helper build failed" }
        }
        "manifest" {
            if (-not $Version) { throw "manifest task requires -Version" }
            if (-not $Tag) { throw "manifest task requires -Tag" }
            if (-not $SignKey) { throw "manifest task requires -SignKey for Minisign signing" }
            if (-not (Test-Path -LiteralPath $SignKey -PathType Leaf)) {
                throw "manifest signing key is missing"
            }
            $signer = Join-Path $targetRoot "release\examples\sign_release.exe"
            if (-not (Test-Path -LiteralPath $signer -PathType Leaf)) {
                throw "missing $signer (run scripts/build_release.ps1 -Task sign-helper first)"
            }
            $effectiveBase = if ($BaseUrl) { $BaseUrl } else { "https://github.com/$($pins.repo)" }
            $manifestScript = Join-Path $root "scripts\release_manifest.py"
            & python $manifestScript build `
                --version $Version `
                --tag $Tag `
                --channel $releaseChannel `
                --dist-dir $DistDir `
                --base-url $effectiveBase `
                --notes-root $NotesRoot `
                --pins (Join-Path $root "release-pins.json") `
                --out-dir $DistDir
            if ($LASTEXITCODE -ne 0) { throw "update manifest generation failed" }
            foreach ($manifestLang in @("zh", "en")) {
                $manifestPath = Join-Path $DistDir "update-manifest-$manifestLang.json"
                if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
                    throw "missing generated manifest: $manifestPath"
                }
                & $signer sign $SignKey $manifestPath | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "manifest Minisign signing failed ($manifestLang)" }
                $sigPath = "$manifestPath.minisig"
                if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
                    throw "missing manifest signature: $sigPath"
                }
            }
        }
        "tun-service" {
            $vendor = Join-Path $root "vendor\weir-tun-service"
            $tunTarget = Join-Path $targetRoot "tun-release"
            foreach ($envName in @("WEIR_TUN_SERVICE_SHA256", "WEIR_TUN_INSTALLER_SHA256", "WEIR_TUN_UNINSTALLER_SHA256", "WEIR_MIHOMO_SHA256")) {
                Remove-Item -Path "Env:$envName" -ErrorAction SilentlyContinue
            }
            $env:WEIR_MIHOMO_SHA256 = $pinnedMihomoSha256
            Push-Location $vendor
            try {
                cargo build --release --features standalone,client --bin weir-tun-service --target-dir $tunTarget
                if ($LASTEXITCODE -ne 0) { throw "TUN service release build failed" }
                $serviceExe = Join-Path $tunTarget "release\weir-tun-service.exe"
                $env:WEIR_TUN_SERVICE_SHA256 = Get-Sha256Hex $serviceExe
                cargo build --release --features standalone,client --bin weir-tun-service-install --bin weir-tun-service-uninstall --target-dir $tunTarget
                if ($LASTEXITCODE -ne 0) { throw "TUN installer release build failed" }
                $installerExe = Join-Path $tunTarget "release\weir-tun-service-install.exe"
                $uninstallerExe = Join-Path $tunTarget "release\weir-tun-service-uninstall.exe"
                $env:WEIR_TUN_INSTALLER_SHA256 = Get-Sha256Hex $installerExe
                $env:WEIR_TUN_UNINSTALLER_SHA256 = Get-Sha256Hex $uninstallerExe
            } finally {
                Pop-Location
            }
            $releaseDir = Join-Path $targetRoot "release"
            New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
            foreach ($name in @("weir-tun-service.exe", "weir-tun-service-install.exe", "weir-tun-service-uninstall.exe")) {
                Copy-Item -Path (Join-Path $tunTarget "release\$name") -Destination (Join-Path $releaseDir $name) -Force
            }
        }
    }
} finally {
    Pop-Location
}
