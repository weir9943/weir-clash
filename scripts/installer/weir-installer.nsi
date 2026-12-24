; Weir per-user NSIS installer template.
; The source is ASCII-only; localized custom strings are generated at build
; time by scripts/installer/build_installers.ps1 and included as defines.

Unicode true

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"
!include "weir-strings.nsh"

!ifndef WEIR_LANG
  !define WEIR_LANG "en"
!endif
!ifndef WEIR_VERSION
  !define WEIR_VERSION "0.2.0"
!endif
!ifndef WEIR_VERSION_QUAD
  !define WEIR_VERSION_QUAD "0.2.0.0"
!endif
!ifndef WEIR_PAYLOAD_KB
  !define WEIR_PAYLOAD_KB 1
!endif
!ifndef WEIR_TEST_HOOKS
  !define WEIR_TEST_HOOKS 0
!endif
!if "${WEIR_LANG}" == "zh"
  !define WEIR_INSTALL_LANG "zh"
!else
  !define WEIR_INSTALL_LANG "en"
!endif
!ifndef STAGE_DIR
  !error "STAGE_DIR define is required"
!endif
!ifndef OUTFILE
  !error "OUTFILE define is required"
!endif
!ifndef ICON_FILE
  !error "ICON_FILE define is required"
!endif

Name "Weir ${WEIR_VERSION}"
Caption "Weir ${WEIR_VERSION}"
BrandingText "Weir"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\Weir"
InstallDirRegKey HKCU "Software\Weir" "InstallDir"
RequestExecutionLevel user
ShowInstDetails show
ShowUninstDetails show
SetCompressor /SOLID lzma

VIProductVersion "${WEIR_VERSION_QUAD}"
VIAddVersionKey /LANG=1033 "ProductName" "Weir"
VIAddVersionKey /LANG=1033 "ProductVersion" "${WEIR_VERSION}"
VIAddVersionKey /LANG=1033 "CompanyName" "Weir"
VIAddVersionKey /LANG=1033 "FileDescription" "Weir Installer"
VIAddVersionKey /LANG=1033 "FileVersion" "${WEIR_VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "Weir contributors"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom OptionsPageCreate OptionsPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

UninstPage custom un.OptionsPageCreate un.OptionsPageLeave
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!if "${WEIR_LANG}" == "zh"
  !insertmacro MUI_LANGUAGE "SimpChinese"
!else
  !insertmacro MUI_LANGUAGE "English"
!endif

Var SandboxRoot
Var AutostartRunKey
Var ShortcutStartMenuDir
Var ShortcutDesktopDir
Var UninstallRegKey
Var InstallStateKey
Var CreateDesktopShortcut
Var PrevDesktopShortcut
Var PurgeRuntime
Var DesktopCheck
Var PurgeCheck
Var Dialog
Var OptValue
Var CloseAttempt
Var SkipProcessClose
Var WeirRunning
Var CoreRunning
Var ProcRc
Var ProcOut
Var ScriptHandle
Var QuitHandle
Var HadPrev
Var OldVersion
Var PrevHash
Var HashTarget
Var MarkerPath

!macro CheckRunningProcess IMAGE RESULT
  nsExec::ExecToStack '"$SYSDIR\cmd.exe" /C "$SYSDIR\tasklist.exe" /FI "IMAGENAME eq ${IMAGE}" /NH | "$SYSDIR\find.exe" /I "${IMAGE}" >NUL'
  Pop $ProcRc
  Pop $ProcOut
  ${If} $ProcRc == "0"
    StrCpy ${RESULT} "1"
  ${Else}
    StrCpy ${RESULT} "0"
  ${EndIf}
!macroend

!macro CloseWeirProcessesBody PREFIX
  ${If} $SkipProcessClose != "1"
    ; Write the shell quit marker first so the bridge suppresses supervisor
    ; auto-respawn when the control file disappears.
    ${If} ${FileExists} "$INSTDIR\runtime\run\*.*"
      ClearErrors
      FileOpen $QuitHandle "$INSTDIR\runtime\run\shell-quit-intent" w
      ${If} ${Errors}
        StrCpy $QuitHandle ""
      ${Else}
        FileWrite $QuitHandle "installer"
        FileClose $QuitHandle
      ${EndIf}
    ${EndIf}
    ; Ask the UI shell to close before stopping the L1 supervisor.
    nsExec::Exec '"$SYSDIR\taskkill.exe" /IM Weir.exe'
    Pop $ProcRc
    Sleep 600
    ${If} ${FileExists} "$INSTDIR\bin\weir.exe"
      nsExec::ExecToStack '"$INSTDIR\bin\weir.exe" rpc shutdown'
      Pop $ProcRc
      Pop $ProcOut
    ${EndIf}
    Sleep 800
    ; Force fallback for any remaining shell, supervisor, or core process.
    nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM Weir.exe'
    Pop $ProcRc
    nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM weir.exe'
    Pop $ProcRc
    nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM mihomo.exe'
    Pop $ProcRc
    Sleep 1200
    StrCpy $CloseAttempt "0"
    ${Do}
      !insertmacro CheckRunningProcess "Weir.exe" $WeirRunning
      !insertmacro CheckRunningProcess "mihomo.exe" $CoreRunning
      ${If} $WeirRunning == "0"
      ${AndIf} $CoreRunning == "0"
        ${ExitDo}
      ${EndIf}
      ${If} $CloseAttempt >= 3
        MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_CLOSE_WEIR}"
        Abort "Weir is still running"
      ${EndIf}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "${WEIR_STR_CLOSE_WEIR}" /SD IDCANCEL IDRETRY ${PREFIX}_retry
      Abort "Weir is still running"
      ${PREFIX}_retry:
      IntOp $CloseAttempt $CloseAttempt + 1
      nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM Weir.exe'
      Pop $ProcRc
      nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM weir.exe'
      Pop $ProcRc
      nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM mihomo.exe'
      Pop $ProcRc
      Sleep 1000
    ${Loop}
    Delete "$INSTDIR\runtime\run\shell-quit-intent"
  ${EndIf}
!macroend

Function CloseWeirProcesses
  !insertmacro CloseWeirProcessesBody inst
FunctionEnd

Function un.CloseWeirProcesses
  !insertmacro CloseWeirProcessesBody uninst
FunctionEnd

!macro RestorePrevExe
  ${If} $HadPrev == "1"
    ${If} ${FileExists} "$INSTDIR\Weir.exe.prev"
      Delete "$INSTDIR\Weir.exe"
      Rename "$INSTDIR\Weir.exe.prev" "$INSTDIR\Weir.exe"
      StrCpy $HadPrev "0"
    ${EndIf}
  ${EndIf}
!macroend

!macro CleanupFailedInstall
  ${If} $HadPrev == "1"
    Delete "$INSTDIR\runtime\boot_guard-install.json"
    Delete "$INSTDIR\runtime\boot_guard-install.json.tmp"
    !insertmacro RestorePrevExe
  ${Else}
    Delete "$INSTDIR\Weir.exe"
  ${EndIf}
!macroend

; Computes the SHA-256 hash of $HashTarget into $PrevHash using the built-in
; Windows PowerShell Get-FileHash cmdlet. Leaves $PrevHash empty on failure.
Function HashFileSha256
  StrCpy $PrevHash ""
  ClearErrors
  FileOpen $ScriptHandle "$PLUGINSDIR\weir-hash.ps1" w
  ${If} ${Errors}
    Return
  ${EndIf}
  FileWrite $ScriptHandle "param([string]$$HashTarget, [string]$$HashOutput)$\r$\n"
  FileWrite $ScriptHandle "$$ErrorActionPreference = 'Stop'$\r$\n"
  FileWrite $ScriptHandle "$$hash = (Get-FileHash -LiteralPath $$HashTarget -Algorithm SHA256).Hash.ToLowerInvariant()$\r$\n"
  FileWrite $ScriptHandle "if ($$hash -notmatch '^[0-9a-f]{64}$$') { exit 1 }$\r$\n"
  FileWrite $ScriptHandle "[System.IO.File]::WriteAllText($$HashOutput, $$hash, (New-Object System.Text.UTF8Encoding($$false)))$\r$\n"
  FileClose $ScriptHandle
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\weir-hash.ps1" "$HashTarget" "$PLUGINSDIR\weir-hash.txt"'
  Pop $ProcRc
  Pop $ProcOut
  ${If} $ProcRc == "0"
    ClearErrors
    FileOpen $ScriptHandle "$PLUGINSDIR\weir-hash.txt" r
    ${If} ${Errors}
      StrCpy $PrevHash ""
    ${Else}
      StrCpy $PrevHash ""
      FileRead $ScriptHandle $PrevHash 65
      FileClose $ScriptHandle
      StrCpy $PrevHash $PrevHash 64
      StrLen $0 $PrevHash
      ${If} $0 != 64
        StrCpy $PrevHash ""
      ${EndIf}
    ${EndIf}
  ${EndIf}
FunctionEnd

; Writes runtime\boot_guard-install.json atomically through PowerShell so
; versions are JSON escaped. The updater consumes and removes the marker on
; the first launch of the target version.
Function ArmBootGuardMarker
  StrCpy $ProcRc "1"
  ClearErrors
  FileOpen $ScriptHandle "$PLUGINSDIR\weir-arm-bootguard.ps1" w
  ${If} ${Errors}
    Return
  ${EndIf}
  FileWrite $ScriptHandle "param([string]$$MarkerPath, [string]$$FromVersion, [string]$$ToVersion, [string]$$PrevSha256, [string]$$Lang)$\r$\n"
  FileWrite $ScriptHandle "$$ErrorActionPreference = 'Stop'$\r$\n"
  FileWrite $ScriptHandle "$$payload = [ordered]@{ schema = 1; from_version = $$FromVersion; to_version = $$ToVersion; prev_sha256 = $$PrevSha256; lang = $$Lang }$\r$\n"
  FileWrite $ScriptHandle "$$json = $$payload | ConvertTo-Json -Compress$\r$\n"
  FileWrite $ScriptHandle "$$dir = [System.IO.Path]::GetDirectoryName($$MarkerPath)$\r$\n"
  FileWrite $ScriptHandle "if ($$dir) { [System.IO.Directory]::CreateDirectory($$dir) | Out-Null }$\r$\n"
  FileWrite $ScriptHandle "$$tmp = $$MarkerPath + '.tmp'$\r$\n"
  FileWrite $ScriptHandle "[System.IO.File]::WriteAllText($$tmp, $$json, (New-Object System.Text.UTF8Encoding($$false)))$\r$\n"
  FileWrite $ScriptHandle "Move-Item -LiteralPath $$tmp -Destination $$MarkerPath -Force$\r$\n"
  FileClose $ScriptHandle
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\weir-arm-bootguard.ps1" "$MarkerPath" "$OldVersion" "${WEIR_VERSION}" "$PrevHash" "${WEIR_INSTALL_LANG}"'
  Pop $ProcRc
  Pop $ProcOut
FunctionEnd

Function .onInit
  SetShellVarContext current
  InitPluginsDir
  StrCpy $HadPrev "0"
  StrCpy $OldVersion ""
  StrCpy $PrevHash ""
  StrCpy $HashTarget ""
  StrCpy $MarkerPath ""
  StrCpy $SandboxRoot ""
  ${GetOptions} $CMDLINE "/SANDBOX=" $SandboxRoot
  ${If} $SandboxRoot != ""
    StrCpy $ShortcutStartMenuDir "$SandboxRoot\shell\start-menu"
    StrCpy $ShortcutDesktopDir "$SandboxRoot\shell\desktop"
    StrCpy $UninstallRegKey "Software\WeirInstallerSandbox\Uninstall\Weir"
    StrCpy $InstallStateKey "Software\WeirInstallerSandbox"
    StrCpy $AutostartRunKey "Software\WeirInstallerSandbox\Run"
  ${Else}
    StrCpy $ShortcutStartMenuDir "$SMPROGRAMS"
    StrCpy $ShortcutDesktopDir "$DESKTOP"
    StrCpy $UninstallRegKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\Weir"
    StrCpy $InstallStateKey "Software\Weir"
    StrCpy $AutostartRunKey "Software\Microsoft\Windows\CurrentVersion\Run"
  ${EndIf}
  StrCpy $PrevDesktopShortcut "0"
  ReadRegDWORD $0 HKCU "$UninstallRegKey" "DesktopShortcut"
  ${If} $0 == "1"
    StrCpy $PrevDesktopShortcut "1"
  ${EndIf}
  StrCpy $CreateDesktopShortcut $PrevDesktopShortcut
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/DESKTOP=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $CreateDesktopShortcut "1"
  ${ElseIf} $OptValue == "0"
    StrCpy $CreateDesktopShortcut "0"
  ${EndIf}
  StrCpy $PurgeRuntime "0"
  StrCpy $SkipProcessClose "0"
!if "${WEIR_TEST_HOOKS}" == "1"
  ; /SKIP_PROCESS_CLOSE=1 is only honored by explicit test builds compiled with
  ; -EnableTestHooks so release installers always stop running processes.
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/SKIP_PROCESS_CLOSE=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $SkipProcessClose "1"
  ${EndIf}
!endif
FunctionEnd

Function un.onInit
  SetShellVarContext current
  StrCpy $SandboxRoot ""
  ${GetOptions} $CMDLINE "/SANDBOX=" $SandboxRoot
  ${If} $SandboxRoot != ""
    StrCpy $ShortcutStartMenuDir "$SandboxRoot\shell\start-menu"
    StrCpy $ShortcutDesktopDir "$SandboxRoot\shell\desktop"
    StrCpy $UninstallRegKey "Software\WeirInstallerSandbox\Uninstall\Weir"
    StrCpy $InstallStateKey "Software\WeirInstallerSandbox"
    StrCpy $AutostartRunKey "Software\WeirInstallerSandbox\Run"
  ${Else}
    StrCpy $ShortcutStartMenuDir "$SMPROGRAMS"
    StrCpy $ShortcutDesktopDir "$DESKTOP"
    StrCpy $UninstallRegKey "Software\Microsoft\Windows\CurrentVersion\Uninstall\Weir"
    StrCpy $InstallStateKey "Software\Weir"
    StrCpy $AutostartRunKey "Software\Microsoft\Windows\CurrentVersion\Run"
  ${EndIf}
  ReadRegStr $0 HKCU "$UninstallRegKey" "InstallLocation"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
  StrCpy $PurgeRuntime "0"
  StrCpy $SkipProcessClose "0"
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/PURGE_RUNTIME=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $PurgeRuntime "1"
  ${EndIf}
!if "${WEIR_TEST_HOOKS}" == "1"
  ; Test-only build switch; see .onInit above.
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/SKIP_PROCESS_CLOSE=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $SkipProcessClose "1"
  ${EndIf}
!endif
FunctionEnd

Function OptionsPageCreate
  !insertmacro MUI_HEADER_TEXT "${WEIR_STR_OPTIONS_TITLE}" "${WEIR_STR_OPTIONS_SUBTITLE}"
  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 24u "${WEIR_STR_STARTMENU_NOTE}"
  Pop $0
  ${NSD_CreateCheckbox} 0 30u 100% 12u "${WEIR_STR_DESKTOP_LABEL}"
  Pop $DesktopCheck
  ${If} $CreateDesktopShortcut == "1"
    ${NSD_Check} $DesktopCheck
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function OptionsPageLeave
  ${NSD_GetState} $DesktopCheck $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $CreateDesktopShortcut "1"
  ${Else}
    StrCpy $CreateDesktopShortcut "0"
  ${EndIf}
FunctionEnd

Function un.OptionsPageCreate
  !insertmacro MUI_HEADER_TEXT "${WEIR_STR_UNINSTALL_OPTIONS_TITLE}" "${WEIR_STR_UNINSTALL_OPTIONS_SUBTITLE}"
  nsDialogs::Create 1018
  Pop $Dialog
  ${If} $Dialog == error
    Abort
  ${EndIf}
  ${NSD_CreateLabel} 0 0 100% 28u "${WEIR_STR_KEEP_RUNTIME_NOTE}"
  Pop $0
  ${NSD_CreateCheckbox} 0 34u 100% 12u "${WEIR_STR_PURGE_RUNTIME_LABEL}"
  Pop $PurgeCheck
  ${If} $PurgeRuntime == "1"
    ${NSD_Check} $PurgeCheck
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function un.OptionsPageLeave
  ${NSD_GetState} $PurgeCheck $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $PurgeRuntime "1"
  ${Else}
    StrCpy $PurgeRuntime "0"
  ${EndIf}
FunctionEnd

Section "Install"
  SetShellVarContext current
  Call CloseWeirProcesses
  StrCpy $HadPrev "0"
  StrCpy $OldVersion ""
  StrCpy $PrevHash ""

  ReadRegStr $OldVersion HKCU "$UninstallRegKey" "DisplayVersion"
  ${If} ${FileExists} "$INSTDIR\Weir.exe"
    StrCpy $HadPrev "1"
  ${EndIf}

  ; Remove update remnants before touching the program files. Missing files
  ; are ignored; the error flag is cleared before the overwrite checks below.
  Delete "$INSTDIR\*.download"
  Delete "$INSTDIR\bin\*.download"
  Delete "$INSTDIR\restore-*.exe"
  Delete "$INSTDIR\runtime\boot_guard-install.json"
  Delete "$INSTDIR\runtime\boot_guard-install.json.tmp"
  ${If} $HadPrev == "0"
    ; A fresh install has no restorable .prev and must not inherit stale
    ; pending or validator state from an earlier installation.
    Delete "$INSTDIR\Weir.exe.prev"
    Delete "$INSTDIR\runtime\boot_guard.json"
    Delete "$INSTDIR\runtime\updater\etag-*.txt"
  ${EndIf}
  ClearErrors

  ${If} $HadPrev == "1"
    ; Hash the running binary before moving it aside so Boot Guard can verify
    ; the Weir.exe.prev backup during rollback.
    StrCpy $HashTarget "$INSTDIR\Weir.exe"
    Call HashFileSha256
    ${If} $PrevHash == ""
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
      Abort "cannot hash existing Weir.exe for rollback protection"
    ${EndIf}

    ${If} ${FileExists} "$INSTDIR\Weir.exe.prev"
      ClearErrors
      Delete "$INSTDIR\Weir.exe.prev"
      ${If} ${Errors}
        MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
        Abort "cannot remove old Weir.exe.prev backup"
      ${EndIf}
    ${EndIf}

    ClearErrors
    Rename "$INSTDIR\Weir.exe" "$INSTDIR\Weir.exe.prev"
    ${If} ${Errors}
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
      Abort "cannot move existing Weir.exe to Weir.exe.prev"
    ${EndIf}

    SetOutPath "$INSTDIR"
    ClearErrors
    File "${STAGE_DIR}\Weir.exe"
    ${If} ${Errors}
      !insertmacro CleanupFailedInstall
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
      Abort "cannot install Weir.exe"
    ${EndIf}

    ; Arm Boot Guard right after the executable overwrite; a later failure
    ; removes the marker and restores the previous executable.
    StrCpy $MarkerPath "$INSTDIR\runtime\boot_guard-install.json"
    Call ArmBootGuardMarker
    ${If} $ProcRc != "0"
      !insertmacro CleanupFailedInstall
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_BOOTGUARD_FAILED}"
      Abort "cannot arm boot guard rollback marker"
    ${EndIf}
  ${Else}
    SetOutPath "$INSTDIR"
    ClearErrors
    File "${STAGE_DIR}\Weir.exe"
    ${If} ${Errors}
      !insertmacro CleanupFailedInstall
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
      Abort "cannot install Weir.exe"
    ${EndIf}
  ${EndIf}

  ${If} ${FileExists} "$INSTDIR\bin\*.*"
    ClearErrors
    RMDir /r "$INSTDIR\bin"
    ${If} ${Errors}
      !insertmacro CleanupFailedInstall
      MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
      Abort "cannot remove old bin directory"
    ${EndIf}
  ${EndIf}

  SetOutPath "$INSTDIR\bin"
  ClearErrors
  File "${STAGE_DIR}\bin\*"
  ${If} ${Errors}
    !insertmacro CleanupFailedInstall
    MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
    Abort "cannot install bin payload"
  ${EndIf}

  ClearErrors
  WriteUninstaller "$INSTDIR\bin\weir-uninstall.exe"
  ${If} ${Errors}
    !insertmacro CleanupFailedInstall
    MessageBox MB_OK|MB_ICONSTOP "${WEIR_STR_INSTALL_FAILED}"
    Abort "cannot write uninstaller"
  ${EndIf}

  WriteRegStr HKCU "$InstallStateKey" "InstallDir" "$INSTDIR"

  CreateDirectory "$ShortcutStartMenuDir"
  CreateShortcut "$ShortcutStartMenuDir\Weir.lnk" "$INSTDIR\Weir.exe" "" "$INSTDIR\Weir.exe" 0
  WriteRegDWORD HKCU "$UninstallRegKey" "StartMenuShortcut" 1
  ${If} $CreateDesktopShortcut == "1"
    CreateDirectory "$ShortcutDesktopDir"
    CreateShortcut "$ShortcutDesktopDir\Weir.lnk" "$INSTDIR\Weir.exe" "" "$INSTDIR\Weir.exe" 0
    WriteRegDWORD HKCU "$UninstallRegKey" "DesktopShortcut" 1
  ${Else}
    ${If} $PrevDesktopShortcut == "1"
      Delete "$ShortcutDesktopDir\Weir.lnk"
    ${EndIf}
    WriteRegDWORD HKCU "$UninstallRegKey" "DesktopShortcut" 0
  ${EndIf}

  WriteRegStr HKCU "$UninstallRegKey" "DisplayName" "Weir"
  WriteRegStr HKCU "$UninstallRegKey" "DisplayVersion" "${WEIR_VERSION}"
  WriteRegStr HKCU "$UninstallRegKey" "Publisher" "Weir"
  WriteRegStr HKCU "$UninstallRegKey" "DisplayIcon" "$INSTDIR\Weir.exe,0"
  WriteRegStr HKCU "$UninstallRegKey" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "$UninstallRegKey" "UninstallString" '"$INSTDIR\bin\weir-uninstall.exe"'
  WriteRegStr HKCU "$UninstallRegKey" "QuietUninstallString" '"$INSTDIR\bin\weir-uninstall.exe" /S'
  WriteRegDWORD HKCU "$UninstallRegKey" "NoModify" 1
  WriteRegDWORD HKCU "$UninstallRegKey" "NoRepair" 1
  WriteRegDWORD HKCU "$UninstallRegKey" "EstimatedSize" ${WEIR_PAYLOAD_KB}
  WriteRegStr HKCU "$UninstallRegKey" "URLInfoAbout" "https://github.com/weir9943/weir-clash"
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Call un.CloseWeirProcesses

  ReadRegDWORD $0 HKCU "$UninstallRegKey" "StartMenuShortcut"
  ReadRegDWORD $1 HKCU "$UninstallRegKey" "DesktopShortcut"
  ${If} $0 == "1"
    Delete "$ShortcutStartMenuDir\Weir.lnk"
  ${EndIf}
  ${If} $1 == "1"
    Delete "$ShortcutDesktopDir\Weir.lnk"
  ${EndIf}

  ; Remove installer/update artifacts while preserving user runtime by default.
  Delete "$INSTDIR\Weir.exe.prev"
  Delete "$INSTDIR\*.download"
  Delete "$INSTDIR\bin\*.download"
  Delete "$INSTDIR\restore-*.exe"
  Delete "$INSTDIR\runtime\boot_guard-install.json"
  Delete "$INSTDIR\runtime\boot_guard-install.json.tmp"
  Delete "$INSTDIR\runtime\boot_guard.json"
  Delete "$INSTDIR\runtime\run\shell-quit-intent"
  Delete "$INSTDIR\runtime\updater\etag-*.txt"

  Delete "$INSTDIR\Weir.exe"
  RMDir /r "$INSTDIR\bin"
  ${If} $PurgeRuntime == "1"
    RMDir /r "$INSTDIR\runtime"
  ${EndIf}

  ; Standard no-UAC autostart lives in HKCU Run as value "Weir".
  DeleteRegValue HKCU "$AutostartRunKey" "Weir"
  ${If} $SandboxRoot != ""
    DeleteRegKey /ifempty HKCU "Software\WeirInstallerSandbox\Run"
  ${Else}
    ; Fast (elevated) autostart is the WeirAutoStart scheduled task. Try a
    ; gentle non-elevated cleanup and explain manual removal when UAC denies it.
    nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Query /TN WeirAutoStart'
    Pop $ProcRc
    Pop $ProcOut
    ${If} $ProcRc == "0"
      nsExec::ExecToStack '"$SYSDIR\schtasks.exe" /Delete /TN WeirAutoStart /F'
      Pop $ProcRc
      Pop $ProcOut
      ${If} $ProcRc != "0"
        MessageBox MB_OK|MB_ICONINFORMATION "${WEIR_STR_TASK_CLEANUP_MANUAL}"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  DeleteRegValue HKCU "$InstallStateKey" "InstallDir"
  DeleteRegKey HKCU "$UninstallRegKey"
  ${If} $SandboxRoot != ""
    DeleteRegKey /ifempty HKCU "Software\WeirInstallerSandbox\Uninstall"
    DeleteRegKey /ifempty HKCU "Software\WeirInstallerSandbox"
  ${Else}
    DeleteRegKey /ifempty HKCU "$InstallStateKey"
  ${EndIf}

  ${If} $PurgeRuntime == "1"
    RMDir /r "$INSTDIR"
  ${Else}
    RMDir "$INSTDIR"
  ${EndIf}
SectionEnd
