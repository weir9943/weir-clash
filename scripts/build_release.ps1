# Builds release artifacts with deterministic source-path remapping. Every
# published binary must go through this script so local user, workspace, Cargo
# home, and registry paths never reach debug strings or panic locations.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("workspace", "sign-helper", "tun-service")]
    [string]$Task,
    [ValidateSet("zh", "en")]
    [string]$Lang = "zh"
)

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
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

$pinnedMihomoSha256 = "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27"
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
            if (-not $env:WEIR_MIHOMO_SHA256) { $env:WEIR_MIHOMO_SHA256 = $pinnedMihomoSha256 }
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
        "tun-service" {
            $vendor = Join-Path $root "vendor\weir-tun-service"
            $tunTarget = Join-Path $targetRoot "tun-release"
            foreach ($envName in @("WEIR_TUN_SERVICE_SHA256", "WEIR_TUN_INSTALLER_SHA256", "WEIR_TUN_UNINSTALLER_SHA256", "WEIR_MIHOMO_SHA256")) {
                Remove-Item -Path "Env:$envName" -ErrorAction SilentlyContinue
            }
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
