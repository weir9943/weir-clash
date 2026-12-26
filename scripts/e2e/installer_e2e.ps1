# Real NSIS install/uninstall and read-only boundary verification for Weir.
# The script runs only on a clean Windows E2E runner and refuses to touch an
# existing Weir installation, running host processes, or an occupied path.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerPath,

    [string]$InstallDir = 'C:\Program Files\Weir E2E',

    [string]$ShortcutName = 'Weir.lnk'
)

$ErrorActionPreference = 'Stop'

$InstallerPath = [System.IO.Path]::GetFullPath($InstallerPath)
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/')
$UninstallRegKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Weir'
$InstallStateRegKey = 'HKCU:\Software\Weir'

function Invoke-ProcessWait {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutMs = 120000,
        [hashtable]$Environment = $null,
        [switch]$CaptureOutput
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    if ($CaptureOutput) {
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
    }
    if ($null -ne $Environment) {
        foreach ($key in $Environment.Keys) {
            $psi.EnvironmentVariables[[string]$key] = [string]$Environment[$key]
        }
    }
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    if (-not $process.Start()) {
        throw "Failed to start process: $FilePath"
    }
    $stdoutTask = $null
    $stderrTask = $null
    if ($CaptureOutput) {
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
    }
    if (-not $process.WaitForExit($TimeoutMs)) {
        try { $process.Kill() } catch { }
        throw "Process timed out after ${TimeoutMs}ms: $FilePath"
    }
    $stdout = ''
    $stderr = ''
    if ($CaptureOutput) {
        $stdout = $stdoutTask.Result
        $stderr = $stderrTask.Result
    }
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        StdOut = $stdout
        StdErr = $stderr
    }
}

function Get-TreeSnapshot {
    param([string]$Root)
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return @()
    }
    $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $items = New-Object System.Collections.Generic.List[string]
    foreach ($dir in @(Get-ChildItem -LiteralPath $rootFull -Recurse -Force -Directory | Sort-Object FullName)) {
        $rel = $dir.FullName.Substring($rootFull.Length + 1).Replace('\', '/')
        [void]$items.Add('D|' + $rel)
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $rootFull -Recurse -Force -File | Sort-Object FullName)) {
        $rel = $file.FullName.Substring($rootFull.Length + 1).Replace('\', '/')
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        [void]$items.Add("F|$rel|$($file.Length)|$hash|$($file.LastWriteTimeUtc.Ticks)")
    }
    return @($items)
}

function Set-ReadOnlyAcl {
    param([string]$Path, [string]$Sid)
    & icacls.exe $Path /deny ("*" + $Sid + ":(OI)(CI)(W,D,DC,WD,AD)") /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls deny failed with exit code $LASTEXITCODE"
    }
}

function Restore-Acl {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Container) {
        & icacls.exe $Path /reset /T /C /Q | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "icacls reset failed with exit code $LASTEXITCODE"
        }
    }
}

if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
    throw "Installer not found: $InstallerPath"
}
$rootOfDrive = [System.IO.Path]::GetPathRoot($InstallDir).TrimEnd('\', '/')
if ($InstallDir -ieq $rootOfDrive) {
    throw "Refusing to use a drive root as the install directory: $InstallDir"
}
if (Test-Path -LiteralPath $InstallDir) {
    throw "Refusing installer E2E: install directory already exists: $InstallDir"
}
if (Test-Path -LiteralPath $UninstallRegKey) {
    throw "Refusing installer E2E: an existing Weir uninstall registration is present"
}
if (Test-Path -LiteralPath $InstallStateRegKey) {
    throw "Refusing installer E2E: an existing Weir install state key is present"
}
$running = @(Get-Process -Name Weir, weir, mihomo -ErrorAction SilentlyContinue)
if ($running.Count -gt 0) {
    throw 'Refusing installer E2E while Weir, weir or mihomo processes are running'
}

$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$programsDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)
$shortcutPath = Join-Path $programsDir $ShortcutName
if (Test-Path -LiteralPath $shortcutPath) {
    throw "Refusing installer E2E: shortcut already exists: $shortcutPath"
}
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$userHome = Join-Path $tempRoot ('weir-e2e-runtime-' + [Guid]::NewGuid().ToString('N'))
$installed = $false
$aclApplied = $false

try {
    Write-Output ("INSTALLER_E2E installed_dir=" + $InstallDir)
    $installResult = Invoke-ProcessWait -FilePath $InstallerPath -Arguments ("/S /D=" + $InstallDir) -TimeoutMs 180000
    if ($installResult.ExitCode -ne 0) {
        throw "Silent installer failed with exit code $($installResult.ExitCode)"
    }
    $installed = $true

    $required = @(
        'Weir.exe',
        'bin\weir.exe',
        'bin\mihomo.exe',
        'bin\weir-tun-service.exe'
    )
    foreach ($relative in $required) {
        $candidate = Join-Path $InstallDir $relative
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Installed payload is missing required file: $relative"
        }
    }
    $portableMarkers = @(Get-ChildItem -LiteralPath $InstallDir -Recurse -Force -Filter '.portable' -ErrorAction SilentlyContinue)
    if ($portableMarkers.Count -ne 0) {
        throw 'Installed non-portable layout must not contain a .portable marker'
    }

    if (-not (Test-Path -LiteralPath $shortcutPath -PathType Leaf)) {
        throw "Start Menu shortcut not found: $shortcutPath"
    }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($shortcutPath)
    $expectedDir = [System.IO.Path]::GetFullPath($InstallDir).TrimEnd('\', '/')
    $actualWorkDir = [System.IO.Path]::GetFullPath($shortcut.WorkingDirectory).TrimEnd('\', '/')
    if (-not $actualWorkDir.Equals($expectedDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Shortcut WorkingDirectory mismatch: got '$($shortcut.WorkingDirectory)' expected '$expectedDir'"
    }
    $rawTarget = [string]$shortcut.TargetPath
    if ($rawTarget -notmatch '^[A-Za-z]:\\') {
        throw "Shortcut TargetPath is not an absolute drive path: $rawTarget"
    }
    $expectedTarget = [System.IO.Path]::GetFullPath((Join-Path $expectedDir 'Weir.exe'))
    $actualTarget = [System.IO.Path]::GetFullPath($rawTarget)
    if (-not $actualTarget.Equals($expectedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Shortcut TargetPath mismatch: got '$actualTarget' expected '$expectedTarget'"
    }
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)

    New-Item -ItemType Directory -Force -Path $userHome | Out-Null
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $userHome 'override.json'), "{`n}`n", $utf8)
    $before = @(Get-TreeSnapshot -Root $InstallDir)

    Set-ReadOnlyAcl -Path $InstallDir -Sid $sid
    $aclApplied = $true
    $probeDenied = $false
    try {
        [System.IO.File]::WriteAllText((Join-Path $InstallDir 'weir-readonly-probe.tmp'), 'probe', $utf8)
    } catch {
        $probeDenied = $true
    }
    if (-not $probeDenied) {
        throw 'icacls did not enforce a read-only install directory'
    }

    $cli = Join-Path $InstallDir 'bin\weir.exe'
    $validate = Invoke-ProcessWait -FilePath $cli -Arguments 'override validate --json' -TimeoutMs 45000 -Environment @{ WEIR_HOME = $userHome } -CaptureOutput
    if ($validate.ExitCode -ne 0) {
        throw "Installed CLI validation failed (exit $($validate.ExitCode)): stdout=$($validate.StdOut) stderr=$($validate.StdErr)"
    }
    $parsed = $validate.StdOut | ConvertFrom-Json
    $valid = $false
    if ($null -ne $parsed -and $parsed.ok -eq $true) {
        if ($parsed.data.valid -eq $true) {
            $valid = $true
        } elseif ($null -ne $parsed.data.preflight -and $parsed.data.preflight.valid -eq $true) {
            $valid = $true
        }
    }
    if (-not $valid) {
        throw "Installed CLI preflight did not report a valid result: $($validate.StdOut)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $userHome 'run\tmp') -PathType Container)) {
        throw 'Non-portable runtime override did not resolve writes to WEIR_HOME'
    }
    if (Test-Path -LiteralPath (Join-Path $InstallDir 'runtime')) {
        throw 'Read-only CLI run created a runtime directory inside the install directory'
    }
    $after = @(Get-TreeSnapshot -Root $InstallDir)
    $diff = @(Compare-Object -ReferenceObject $before -DifferenceObject $after)
    if ($diff.Count -ne 0) {
        $sample = ($diff | Select-Object -First 6 | ForEach-Object { $_.ToString() }) -join '; '
        throw "Read-only install directory changed during non-portable CLI run: $sample"
    }

    Restore-Acl -Path $InstallDir
    $aclApplied = $false
    $uninstaller = Join-Path $InstallDir 'bin\weir-uninstall.exe'
    if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
        throw 'Uninstaller was not installed at bin\weir-uninstall.exe'
    }
    $uninstallResult = Invoke-ProcessWait -FilePath $uninstaller -Arguments '/S' -TimeoutMs 90000
    if ($uninstallResult.ExitCode -ne 0) {
        throw "Silent uninstall failed with exit code $($uninstallResult.ExitCode)"
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ((-not (Test-Path -LiteralPath $InstallDir)) -and (-not (Test-Path -LiteralPath $shortcutPath))) {
            break
        }
        Start-Sleep -Milliseconds 150
    }
    if (Test-Path -LiteralPath $InstallDir) {
        $left = @(Get-ChildItem -LiteralPath $InstallDir -Force -Recurse -ErrorAction SilentlyContinue | Select-Object -First 8 | ForEach-Object { $_.FullName })
        throw ("Install directory still has residue after silent uninstall: " + ($left -join ', '))
    }
    if (Test-Path -LiteralPath $shortcutPath) {
        throw "Start Menu shortcut still exists after silent uninstall: $shortcutPath"
    }
    if (Test-Path -LiteralPath $UninstallRegKey) {
        throw 'Uninstall registry key still exists after silent uninstall'
    }
    Write-Output 'INSTALLER_E2E=PASS readonly_verified=true zero_install_writes=true uninstall_clean=true shortcut_workdir=true'
} finally {
    if ($aclApplied) {
        try { Restore-Acl -Path $InstallDir } catch { }
    }
    $uninstallerPath = Join-Path $InstallDir 'bin\weir-uninstall.exe'
    if ($installed -and (Test-Path -LiteralPath $uninstallerPath -PathType Leaf)) {
        try {
            $cleanup = Invoke-ProcessWait -FilePath $uninstallerPath -Arguments '/S' -TimeoutMs 60000
            Start-Sleep -Milliseconds 800
        } catch { }
    }
    if ($installed) {
        if (Test-Path -LiteralPath $InstallDir) {
            Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $shortcutPath) {
            Remove-Item -LiteralPath $shortcutPath -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $UninstallRegKey) {
            Remove-Item -LiteralPath $UninstallRegKey -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $InstallStateRegKey) {
            Remove-Item -LiteralPath $InstallStateRegKey -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $userHome) {
        Remove-Item -LiteralPath $userHome -Recurse -Force -ErrorAction SilentlyContinue
    }
}
