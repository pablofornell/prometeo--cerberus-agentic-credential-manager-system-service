; Installer hooks (tauri.bundle.conf.json). The work is in programs.ps1: NSIS cuts strings at 1024 characters, so it must
; never read and write back a PATH itself.

!define CERBERUS_HOOKS "${__FILEDIR__}"

!macro CERBERUS_PROGRAMS ACTION
  InitPluginsDir
  File "/oname=$PLUGINSDIR\programs.ps1" "${CERBERUS_HOOKS}\programs.ps1"
  ; The installer is a 32-bit program. Sysnative is the way to the 64-bit PowerShell: the 32-bit one cannot see the path of a
  ; 64-bit process.
  StrCpy $0 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $0 +2
  StrCpy $0 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  nsExec::ExecToLog '"$0" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\programs.ps1" ${ACTION} "$INSTDIR"'
  Pop $0
!macroend

; An agent host keeps cerberus-mcp.exe open, and Windows does not replace a program that runs.
!macro NSIS_HOOK_PREINSTALL
  !insertmacro CERBERUS_PROGRAMS stop
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro CERBERUS_PROGRAMS add
  ; A policy of the computer can refuse the script. The app works without it, so the install goes on.
  StrCmp $0 "0" +2
  MessageBox MB_OK|MB_ICONINFORMATION "Cerberus could not add its folder to your PATH. To use cerberus and cerberus-mcp by name, add this folder: $INSTDIR" /SD IDOK
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CERBERUS_PROGRAMS stop
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  !insertmacro CERBERUS_PROGRAMS remove
!macroend
