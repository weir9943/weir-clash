# Assembles the portable Weir folder in the phase-2 layout:
#   Weir.exe                 single GUI entry (Windows GUI subsystem)
#   bin/weir.exe             CLI, MCP and L1 supervisor (console subsystem)
#   bin/mihomo.exe           shipped core (slot-a fallback)
#   bin/wintun.dll           optional; the official Meta core embeds Wintun
#   bin/weir-tun-service*.exe
#   runtime/                 user data (profile/override/settings) created on first launch
# Incremental runs over an existing portable folder keep runtime configs intact and
# remove legacy root binaries so the root has a single visible entry point.
param(
    [string]$OutDir = "",
    [switch]$Clean,
    [string]$ReleaseDir = ""
)
$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$defaultTarget = if ($env:CARGO_TARGET_DIR) {
    [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR.Trim('"'))
} else {
    Join-Path $root "target"
}
$release = if ($ReleaseDir) { $ReleaseDir } else { Join-Path $defaultTarget "release" }
if (-not $OutDir) { $OutDir = Join-Path $root "target\portable\Weir" }
$OutDir = [System.IO.Path]::GetFullPath($OutDir).TrimEnd('\', '/')
$release = [System.IO.Path]::GetFullPath($release)
if (-not $OutDir) { throw "refusing empty portable output directory" }

function Test-ReparsePointInPath([string]$Path) {
    $cursor = $Path
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $true
            }
        }
        $parent = Split-Path -Parent $cursor
        if (-not $parent -or $parent -eq $cursor) { break }
        $cursor = $parent
    }
    return $false
}

function Assert-SafeOutputDirectory([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $rootOfDrive = [System.IO.Path]::GetPathRoot($full).TrimEnd('\', '/')
    if ($full -ieq $rootOfDrive) {
        throw "refusing to use a drive root as the portable output directory: $full"
    }
    $repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..")).TrimEnd('\', '/')
    if ($full -ieq $repo) {
        throw "refusing to use the repository root as the portable output directory"
    }
    if ($repo.StartsWith($full + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "refusing an output directory that contains the repository: $full"
    }
    $systemPaths = @(
        "WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE", "HOME"
    ) | ForEach-Object { [Environment]::GetEnvironmentVariable($_) } | Where-Object { $_ }
    foreach ($candidate in $systemPaths) {
        $protected = [System.IO.Path]::GetFullPath($candidate).TrimEnd('\', '/')
        if ($full -ieq $protected) {
            throw "refusing to use a protected system or user directory as the portable output directory"
        }
        if ($full.StartsWith($protected + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -and $protected -ine $repo) {
            if ($protected -match '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\)|ProgramData)$') {
                throw "refusing to write inside a protected system directory: $full"
            }
        }
    }
    if (Test-ReparsePointInPath $full) {
        throw "refusing a portable output directory that traverses a reparse point: $full"
    }
}

Assert-SafeOutputDirectory $OutDir

$uiSource = Join-Path $release "weir-prototype.exe"
if (-not (Test-Path -LiteralPath $uiSource)) {
    throw "missing $uiSource (run cargo build --release --workspace first)"
}

$binaries = @(
    @{ Src = (Join-Path $release "weir.exe"); Dst = "weir.exe" },
    @{ Src = (Join-Path $release "weir-tun-service.exe"); Dst = "weir-tun-service.exe" },
    @{ Src = (Join-Path $release "weir-tun-service-install.exe"); Dst = "weir-tun-service-install.exe" },
    @{ Src = (Join-Path $release "weir-tun-service-uninstall.exe"); Dst = "weir-tun-service-uninstall.exe" }
)
foreach ($item in $binaries) {
    if (-not (Test-Path -LiteralPath $item.Src)) {
        throw "missing $($item.Src) (run scripts/build_release.ps1 -Task workspace and scripts/build_release.ps1 -Task tun-service first)"
    }
}

$coreCandidates = @(
    (Join-Path $root "runtime\cores\slot-a\mihomo.exe"),
    (Join-Path $root "runtime\cores\slot-b\mihomo.exe"),
    (Join-Path $root "runtime\backup\slot-b-mihomo.exe")
)
$core = $coreCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $core) { throw "missing official mihomo core under runtime\cores" }

$wintunCandidates = @(
    (Join-Path (Split-Path -Parent $core) "wintun.dll"),
    (Join-Path $release "wintun.dll"),
    (Join-Path $root "runtime\wintun.dll")
)
$wintun = $wintunCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if ($Clean -and (Test-Path -LiteralPath $OutDir)) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force
}

$binDir = Join-Path $OutDir "bin"
New-Item -ItemType Directory -Force -Path $OutDir, $binDir | Out-Null
# A fixed marker makes portable trees self-contained: resolve_home keeps all
# runtime writes beside Weir.exe and ignores inherited environment overrides.
Set-Content -LiteralPath (Join-Path $OutDir ".portable") -Value "weir-portable-v1" -Encoding ASCII -NoNewline

# Retire the legacy flat layout before copying the new root Weir.exe. Windows
# paths are case-insensitive, so this must happen first: removing "weir.exe"
# after copying would also delete "Weir.exe".
$legacyRoot = @(
    "weir-prototype.exe",
    "weir.exe",
    "weir-tun-service.exe",
    "weir-tun-service-install.exe",
    "weir-tun-service-uninstall.exe",
    "wintun.dll"
)
foreach ($name in $legacyRoot) {
    $path = Join-Path $OutDir $name
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}

Copy-Item -LiteralPath $uiSource -Destination (Join-Path $OutDir "Weir.exe") -Force

foreach ($item in $binaries) {
    Copy-Item -LiteralPath $item.Src -Destination (Join-Path $binDir $item.Dst) -Force
}

Copy-Item -LiteralPath $core -Destination (Join-Path $binDir "mihomo.exe") -Force

if ($wintun) {
    Copy-Item -LiteralPath $wintun -Destination (Join-Path $binDir "wintun.dll") -Force
}

# A stale runtime\cores\slot-a copy would shadow bin\mihomo.exe. Keep slot-b
# (an A/B update candidate) untouched, but drop the duplicated shipped slot-a.
$staleSlotA = Join-Path $OutDir "runtime\cores\slot-a\mihomo.exe"
if (Test-Path -LiteralPath $staleSlotA) {
    $activeSlot = "slot-a"
    $manifestPath = Join-Path $OutDir "runtime\manifest.json"
    if (Test-Path -LiteralPath $manifestPath) {
        try {
            $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
            if ($manifest.active_slot) { $activeSlot = [string]$manifest.active_slot }
        } catch { }
    }
    if ($activeSlot -ne "slot-b") {
        Remove-Item -LiteralPath $staleSlotA -Force
        $slotDir = Split-Path -Parent $staleSlotA
        if ((Get-ChildItem -LiteralPath $slotDir -Force | Measure-Object).Count -eq 0) {
            Remove-Item -LiteralPath $slotDir -Force
        }
    }
}

Write-Output ("portable folder: " + $OutDir)
Get-ChildItem -LiteralPath $OutDir -Recurse -File | Where-Object { $_.FullName -notmatch '\\runtime\\' } | ForEach-Object {
    Write-Output ("  {0,10:N0} B  {1}" -f $_.Length, $_.FullName.Substring($OutDir.Length + 1))
}
