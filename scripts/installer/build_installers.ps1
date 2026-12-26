# Builds the per-user Weir NSIS setup executable for one language track.
# The repository source stays ASCII/English-only; Simplified Chinese wizard
# strings are generated from Unicode code points into a temporary include file.
# The installer test hook /SKIP_PROCESS_CLOSE=1 is honored only when this
# script is invoked with -EnableTestHooks (which defines WEIR_TEST_HOOKS=1).

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("zh", "en")]
    [string]$Lang,

    [Parameter(Mandatory = $true)]
    [string]$StageDir,

    [Parameter(Mandatory = $true)]
    [string]$OutFile,

    [string]$Version = "",

    [string]$NsisExe = "",

    [string]$IconPath = "",

    [switch]$EnableTestHooks
)

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))

if (-not $Version) { $Version = $env:WEIR_MANIFEST_VERSION }
if (-not $Version) { throw "Version is required (use -Version or WEIR_MANIFEST_VERSION)." }
if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z.+-]*$') {
    throw "Version contains unsupported characters."
}

# DisplayVersion keeps the SemVer string (for example 0.3.3-dev.1) while
# Windows PE/NSIS VIProductVersion requires four plain numeric fields; derive
# the quad from the numeric X.Y.Z core and validate the 16-bit field range.
$versionMatch = [regex]::Match($Version, '^(\d+)\.(\d+)\.(\d+)')
if (-not $versionMatch.Success) {
    throw "Version must start with a numeric X.Y.Z core: $Version"
}
foreach ($group in 1..3) {
    $part = [int]$versionMatch.Groups[$group].Value
    if ($part -lt 0 -or $part -gt 65535) {
        throw "Version numeric field out of range for VIProductVersion: $Version"
    }
}
$versionQuad = "{0}.{1}.{2}.0" -f $versionMatch.Groups[1].Value, $versionMatch.Groups[2].Value, $versionMatch.Groups[3].Value

function Resolve-Makensis([string]$Explicit) {
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($Explicit) { $candidates.Add($Explicit) }
    if ($env:MAKENSIS) { $candidates.Add($env:MAKENSIS) }
    $command = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($command) { $candidates.Add($command.Source) }
    $candidates.Add("C:\Program Files (x86)\NSIS\makensis.exe")
    $candidates.Add("C:\Program Files\NSIS\makensis.exe")
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "tauri\NSIS\makensis.exe"))
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return [System.IO.Path]::GetFullPath($candidate)
        }
    }
    throw "makensis.exe was not found. Install NSIS or pass -NsisExe."
}

function ConvertFrom-CodePoints([int[]]$Points) {
    $chars = New-Object System.Char[] $Points.Length
    for ($index = 0; $index -lt $Points.Length; $index++) {
        $chars[$index] = [char]$Points[$index]
    }
    return (-join $chars)
}

function Format-NsisDefine([string]$Name, [string]$Value) {
    if ($Name -notmatch '^[A-Z0-9_]+$') {
        throw "Unsupported NSIS define name: $Name"
    }
    if ($Value -match '[\r\n"]') {
        throw "NSIS define contains unsupported characters: $Name"
    }
    if ($Value -match '\s') {
        $escaped = $Value -replace '(\\+)$', '$1$1'
        return ('/D{0}="{1}"' -f $Name, $escaped)
    }
    return ('/D{0}={1}' -f $Name, $Value)
}

function Format-NsisArgument([string]$Value) {
    if ($Value -match '[\r\n"]') {
        throw "NSIS argument contains unsupported characters."
    }
    if ($Value -match '\s') {
        $escaped = $Value -replace '(\\+)$', '$1$1'
        return ('"' + $escaped + '"')
    }
    return $Value
}

$nsisAbs = Resolve-Makensis $NsisExe
$stageAbs = [System.IO.Path]::GetFullPath($StageDir)
$outAbs = [System.IO.Path]::GetFullPath($OutFile)
if (-not $IconPath) { $IconPath = Join-Path $root "assets\weir.ico" }
$iconAbs = [System.IO.Path]::GetFullPath($IconPath)
$template = Join-Path $PSScriptRoot "weir-installer.nsi"

if (-not (Test-Path -LiteralPath $stageAbs -PathType Container)) {
    throw "Stage directory not found: $StageDir"
}
if (-not (Test-Path -LiteralPath $template -PathType Leaf)) {
    throw "Installer template not found: $template"
}
if (-not (Test-Path -LiteralPath $iconAbs -PathType Leaf)) {
    throw "Installer icon not found: $IconPath"
}
$templateText = [System.IO.File]::ReadAllText($template, [System.Text.Encoding]::UTF8)
if ($templateText -match '[^\x00-\x7F]') {
    throw "Installer template must be ASCII-only."
}

$requiredFiles = @(
    "Weir.exe",
    "bin\weir.exe",
    "bin\mihomo.exe",
    "bin\weir-tun-service.exe",
    "bin\weir-tun-service-install.exe",
    "bin\weir-tun-service-uninstall.exe"
)
foreach ($relative in $requiredFiles) {
    $candidate = Join-Path $stageAbs $relative
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Missing installer payload file: $relative"
    }
}

$payloadFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
$payloadFiles.Add((Get-Item -LiteralPath (Join-Path $stageAbs "Weir.exe")))
Get-ChildItem -LiteralPath (Join-Path $stageAbs "bin") -File -Recurse | ForEach-Object {
    $payloadFiles.Add($_)
}
$totalBytes = [int64]0
foreach ($file in $payloadFiles) { $totalBytes += $file.Length }
$payloadKb = [int][Math]::Ceiling($totalBytes / 1024.0)
if ($payloadKb -lt 1) { $payloadKb = 1 }

$strings = [ordered]@{}
if ($Lang -eq "zh") {
    $strings["WEIR_STR_OPTIONS_TITLE"] = ConvertFrom-CodePoints @(0x5B89, 0x88C5, 0x9009, 0x9879)
    $strings["WEIR_STR_OPTIONS_SUBTITLE"] = ConvertFrom-CodePoints @(0x9009, 0x62E9, 0x53EF, 0x9009, 0x7684, 0x5FEB, 0x6377, 0x65B9, 0x5F0F, 0x3002)
    $strings["WEIR_STR_STARTMENU_NOTE"] = ConvertFrom-CodePoints @(0x5C06, 0x81EA, 0x52A8, 0x521B, 0x5EFA, 0x5F00, 0x59CB, 0x83DC, 0x5355, 0x5FEB, 0x6377, 0x65B9, 0x5F0F, 0x3002)
    $strings["WEIR_STR_DESKTOP_LABEL"] = ConvertFrom-CodePoints @(0x521B, 0x5EFA, 0x684C, 0x9762, 0x5FEB, 0x6377, 0x65B9, 0x5F0F)
    $strings["WEIR_STR_UNINSTALL_OPTIONS_TITLE"] = ConvertFrom-CodePoints @(0x5378, 0x8F7D, 0x9009, 0x9879)
    $strings["WEIR_STR_UNINSTALL_OPTIONS_SUBTITLE"] = ConvertFrom-CodePoints @(0x9009, 0x62E9, 0x662F, 0x5426, 0x4FDD, 0x7559, 0x7528, 0x6237, 0x914D, 0x7F6E, 0x3002)
    $strings["WEIR_STR_KEEP_RUNTIME_NOTE"] = ConvertFrom-CodePoints @(0x9ED8, 0x8BA4, 0x4FDD, 0x7559, 0x0020, 0x0072, 0x0075, 0x006E, 0x0074, 0x0069, 0x006D, 0x0065, 0x0020, 0x6587, 0x4EF6, 0x5939, 0x53CA, 0x5176, 0x4E2D, 0x7684, 0x8BA2, 0x9605, 0x3001, 0x914D, 0x7F6E, 0x4E0E, 0x89C4, 0x5219, 0x3002)
    $strings["WEIR_STR_PURGE_RUNTIME_LABEL"] = ConvertFrom-CodePoints @(0x540C, 0x65F6, 0x5220, 0x9664, 0x0020, 0x0072, 0x0075, 0x006E, 0x0074, 0x0069, 0x006D, 0x0065, 0x0020, 0x6587, 0x4EF6, 0x5939, 0xFF08, 0x8BA2, 0x9605, 0x3001, 0x914D, 0x7F6E, 0x4E0E, 0x89C4, 0x5219, 0xFF09)
    $strings["WEIR_STR_CLOSE_WEIR"] = ConvertFrom-CodePoints @(0x0057, 0x0065, 0x0069, 0x0072, 0x0020, 0x4ECD, 0x5728, 0x8FD0, 0x884C, 0x3002, 0x8BF7, 0x5148, 0x5173, 0x95ED, 0x0020, 0x0057, 0x0065, 0x0069, 0x0072, 0x3001, 0x0077, 0x0065, 0x0069, 0x0072, 0x0020, 0x547D, 0x4EE4, 0x884C, 0x4E0E, 0x0020, 0x006D, 0x0069, 0x0068, 0x006F, 0x006D, 0x006F, 0x0020, 0x8FDB, 0x7A0B, 0xFF0C, 0x7136, 0x540E, 0x70B9, 0x51FB, 0x91CD, 0x8BD5, 0xFF0C, 0x6216, 0x70B9, 0x51FB, 0x53D6, 0x6D88, 0x9000, 0x51FA, 0x3002)
    $strings["WEIR_STR_TASK_CLEANUP_MANUAL"] = ConvertFrom-CodePoints @(0x68C0,0x6D4B,0x5230,0x6781,0x901F,0x81EA,0x542F,0x8BA1,0x5212,0x4EFB,0x52A1,0x0020,0x0057,0x0065,0x0069,0x0072,0x0041,0x0075,0x0074,0x006F,0x0053,0x0074,0x0061,0x0072,0x0074,0x0020,0x4ECD,0x5B58,0x5728,0xFF0C,0x4F46,0x5378,0x8F7D,0x7A0B,0x5E8F,0x6743,0x9650,0x4E0D,0x8DB3,0x65E0,0x6CD5,0x79FB,0x9664,0x3002,0x8BF7,0x5728,0x0020,0x0057,0x0065,0x0069,0x0072,0x0020,0x8BBE,0x7F6E,0x4E2D,0x5173,0x95ED,0x81EA,0x52A8,0x542F,0x52A8,0xFF0C,0x6216,0x4EE5,0x7BA1,0x7406,0x5458,0x8EAB,0x4EFD,0x8FD0,0x884C,0x201C,0x4EFB,0x52A1,0x8BA1,0x5212,0x7A0B,0x5E8F,0x201D,0x5220,0x9664,0x0020,0x0057,0x0065,0x0069,0x0072,0x0041,0x0075,0x0074,0x006F,0x0053,0x0074,0x0061,0x0072,0x0074,0x3002)
    $strings["WEIR_STR_INSTALL_FAILED"] = ConvertFrom-CodePoints @(0x5B89,0x88C5,0x5931,0x8D25,0xFF1A,0x65E0,0x6CD5,0x66F4,0x65B0,0x0020,0x0057,0x0065,0x0069,0x0072,0x0020,0x7A0B,0x5E8F,0x6587,0x4EF6,0x3002,0x8BF7,0x5173,0x95ED,0x6B63,0x5728,0x8FD0,0x884C,0x7684,0x0020,0x0057,0x0065,0x0069,0x0072,0x0020,0x8FDB,0x7A0B,0x5E76,0x68C0,0x67E5,0x76EE,0x5F55,0x6743,0x9650,0x540E,0x91CD,0x8BD5,0x3002)
    $strings["WEIR_STR_BOOTGUARD_FAILED"] = ConvertFrom-CodePoints @(0x5B89,0x88C5,0x5931,0x8D25,0xFF1A,0x65E0,0x6CD5,0x5199,0x5165,0x66F4,0x65B0,0x56DE,0x6EDA,0x4FDD,0x62A4,0x6807,0x8BB0,0x3002,0x8BF7,0x68C0,0x67E5,0x76EE,0x5F55,0x6743,0x9650,0x540E,0x91CD,0x8BD5,0x3002)
    $strings["WEIR_STR_RUN_WEIR"] = ConvertFrom-CodePoints @(0x7ACB,0x5373,0x8FD0,0x884C,0x0020,0x0057,0x0065,0x0069,0x0072)
} else {
    $strings["WEIR_STR_OPTIONS_TITLE"] = "Install options"
    $strings["WEIR_STR_OPTIONS_SUBTITLE"] = "Choose optional shortcuts."
    $strings["WEIR_STR_STARTMENU_NOTE"] = "A Start Menu shortcut will be created automatically."
    $strings["WEIR_STR_DESKTOP_LABEL"] = "Create a desktop shortcut"
    $strings["WEIR_STR_UNINSTALL_OPTIONS_TITLE"] = "Uninstall options"
    $strings["WEIR_STR_UNINSTALL_OPTIONS_SUBTITLE"] = "Choose whether to keep your settings."
    $strings["WEIR_STR_KEEP_RUNTIME_NOTE"] = "The runtime folder with subscriptions, settings, and rules is kept by default."
    $strings["WEIR_STR_PURGE_RUNTIME_LABEL"] = "Also remove the runtime folder (subscriptions, settings, and rules)"
    $strings["WEIR_STR_CLOSE_WEIR"] = "Weir is still running. Close Weir, the weir CLI, and mihomo processes, then click Retry, or click Cancel to exit."
    $strings["WEIR_STR_TASK_CLEANUP_MANUAL"] = "The WeirAutoStart scheduled task is still registered but could not be removed without administrator rights. Turn off fast autostart in Weir Settings, or delete WeirAutoStart in Task Scheduler as administrator."
    $strings["WEIR_STR_INSTALL_FAILED"] = "Installation failed: could not update the Weir program files. Close any running Weir processes, check folder permissions, and try again."
    $strings["WEIR_STR_BOOTGUARD_FAILED"] = "Installation failed: could not write the update rollback protection marker. Check folder permissions and try again."
    $strings["WEIR_STR_RUN_WEIR"] = "Run Weir now"
}

$stringLines = New-Object System.Collections.Generic.List[string]
foreach ($key in $strings.Keys) {
    $value = [string]$strings[$key]
    if ($value.Contains('"')) {
        throw "Installer string contains an unsupported quote: $key"
    }
    if ($Lang -eq "en" -and ($value -match '[^\x00-\x7F]')) {
        throw "English installer string must be ASCII-only: $key"
    }
    $stringLines.Add(('!define {0} "{1}"' -f $key, $value))
}

$buildDir = Join-Path ([System.IO.Path]::GetTempPath()) ("weir-installer-build-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
try {
    Copy-Item -LiteralPath $template -Destination (Join-Path $buildDir "weir-installer.nsi") -Force
    $stringsPath = Join-Path $buildDir "weir-strings.nsh"
    if ($Lang -eq "zh") {
        $encoding = New-Object System.Text.UTF8Encoding($true)
    } else {
        $encoding = New-Object System.Text.UTF8Encoding($false)
    }
    [System.IO.File]::WriteAllText($stringsPath, (($stringLines -join "`n") + "`n"), $encoding)

    $outDir = Split-Path -Parent $outAbs
    if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    if (Test-Path -LiteralPath $outAbs) { Remove-Item -LiteralPath $outAbs -Force }

    $nsisArgs = New-Object System.Collections.Generic.List[string]
    $nsisArgs.Add((Format-NsisDefine "WEIR_LANG" $Lang))
    $nsisArgs.Add((Format-NsisDefine "WEIR_VERSION" $Version))
    $nsisArgs.Add((Format-NsisDefine "WEIR_VERSION_QUAD" $versionQuad))
    $nsisArgs.Add((Format-NsisDefine "WEIR_PAYLOAD_KB" ([string]$payloadKb)))
    $nsisArgs.Add((Format-NsisDefine "STAGE_DIR" $stageAbs))
    $nsisArgs.Add((Format-NsisDefine "OUTFILE" $outAbs))
    $nsisArgs.Add((Format-NsisDefine "ICON_FILE" $iconAbs))
    if ($EnableTestHooks) {
        $nsisArgs.Add((Format-NsisDefine "WEIR_TEST_HOOKS" "1"))
    }
    $nsisArgs.Add((Format-NsisArgument (Join-Path $buildDir "weir-installer.nsi")))

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = $nsisAbs
    $startInfo.Arguments = ($nsisArgs.ToArray() -join " ")
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw "Failed to start makensis."
    }
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $stdout = $process.StandardOutput.ReadToEnd()
    $process.WaitForExit()
    $stderr = $stderrTask.Result
    if ($stdout) { Write-Output $stdout.TrimEnd() }
    if ($stderr) { [Console]::Error.WriteLine($stderr.TrimEnd()) }
    if ($process.ExitCode -ne 0) {
        throw "NSIS compilation failed with exit code $($process.ExitCode)."
    }
    if (-not (Test-Path -LiteralPath $outAbs -PathType Leaf)) {
        throw "NSIS did not produce the expected installer."
    }
    $size = (Get-Item -LiteralPath $outAbs).Length
    Write-Output ("Built installer: {0} ({1} bytes, payload {2} KB)" -f (Split-Path -Leaf $outAbs), $size, $payloadKb)
} finally {
    if (Test-Path -LiteralPath $buildDir) {
        Remove-Item -LiteralPath $buildDir -Recurse -Force
    }
}
