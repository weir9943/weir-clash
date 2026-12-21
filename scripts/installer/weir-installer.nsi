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
    ${If} ${FileExists} "$INSTDIR\bin\weir.exe"
      nsExec::ExecToStack '"$INSTDIR\bin\weir.exe" rpc shutdown'
      Pop $ProcRc
      Pop $ProcOut
    ${EndIf}
    nsExec::Exec '"$SYSDIR\taskkill.exe" /IM Weir.exe'
    Pop $ProcRc
    nsExec::Exec '"$SYSDIR\taskkill.exe" /IM mihomo.exe'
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
      nsExec::Exec '"$SYSDIR\taskkill.exe" /IM Weir.exe'
      Pop $ProcRc
      nsExec::Exec '"$SYSDIR\taskkill.exe" /IM mihomo.exe'
      Pop $ProcRc
      Sleep 1000
    ${Loop}
  ${EndIf}
!macroend

Function CloseWeirProcesses
  !insertmacro CloseWeirProcessesBody inst
FunctionEnd

Function un.CloseWeirProcesses
  !insertmacro CloseWeirProcessesBody uninst
FunctionEnd

Function .onInit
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
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/SKIP_PROCESS_CLOSE=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $SkipProcessClose "1"
  ${EndIf}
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
  StrCpy $OptValue ""
  ${GetOptions} $CMDLINE "/SKIP_PROCESS_CLOSE=" $OptValue
  ${If} $OptValue == "1"
    StrCpy $SkipProcessClose "1"
  ${EndIf}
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
  Delete "$INSTDIR\Weir.exe"
  RMDir /r "$INSTDIR\bin"
  SetOutPath "$INSTDIR"
  File "${STAGE_DIR}\Weir.exe"
  SetOutPath "$INSTDIR\bin"
  File "${STAGE_DIR}\bin\*"
  WriteUninstaller "$INSTDIR\bin\weir-uninstall.exe"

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
