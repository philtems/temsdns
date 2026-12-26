; Template d'installateur NSIS pour projet de développement.
; Cible par défaut : x86-unicode (distribution dist/nsis-linux-x64).
; Compatible aussi avec une distribution amd64-unicode.
;
; Exemple de compilation :
;   dist/nsis-linux-x64/bin/makensis -WX -V2 \
;     -DAPP_NAME="Mon Outil" -DAPP_ID="MonOutil" \
;     -DAPP_VERSION="1.2.3" -DAPP_VERSION_QUAD="1.2.3.0" \
;     -DAPP_PUBLISHER="Mon Entreprise" -DAPP_EXE="mytool.exe" \
;     -DPAYLOAD_DIR="/chemin/absolu/payload" \
;     -DOUTFILE="/chemin/absolu/MonOutil-Setup-1.2.3.exe" \
;     packaging/installer.nsi
;
; Le template installe par utilisateur dans $LOCALAPPDATA\Programs\<APP_ID>.
; Pour une installation machine, voir les commentaires plus bas.

!ifndef APP_NAME
  !define APP_NAME "Mon Outil"
!endif
!ifndef APP_ID
  !define APP_ID "MonOutil"
!endif
!ifndef APP_VERSION
  !define APP_VERSION "1.0.0"
!endif
!ifndef APP_VERSION_QUAD
  !define APP_VERSION_QUAD "1.0.0.0"
!endif
!ifndef APP_PUBLISHER
  !define APP_PUBLISHER "Mon Entreprise"
!endif
!ifndef APP_COPYRIGHT
  !define APP_COPYRIGHT "${APP_PUBLISHER}"
!endif
!ifndef APP_EXE
  !define APP_EXE "mytool.exe"
!endif
!ifndef PAYLOAD_DIR
  !define PAYLOAD_DIR "payload"
!endif
!ifndef OUTFILE
  !define OUTFILE "Setup-${APP_ID}-${APP_VERSION}.exe"
!endif
!ifndef APP_LANGUAGE
  !define APP_LANGUAGE "English"
!endif

; Pour une installation machine, remplacer les chemins utilisateur ci-dessous
; et adapter RequestExecutionLevel / HKCU -> HKLM / SetShellVarContext.
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"

!include "MUI2.nsh"
!include "LogicLib.nsh"

Name "${APP_NAME}"
Caption "${APP_NAME} ${APP_VERSION}"
BrandingText "${APP_NAME} ${APP_VERSION}"
OutFile "${OUTFILE}"
Unicode True
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\${APP_ID}"
InstallDirRegKey HKCU "${UNINST_KEY}" "InstallLocation"
ShowInstDetails show
ShowUnInstDetails show

VIProductVersion "${APP_VERSION_QUAD}"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME} installer"
VIAddVersionKey "FileVersion" "${APP_VERSION_QUAD}"
VIAddVersionKey "LegalCopyright" "${APP_COPYRIGHT}"

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!ifdef LICENSE_FILE
  !insertmacro MUI_PAGE_LICENSE "${LICENSE_FILE}"
!endif
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "${APP_LANGUAGE}"

Function .onInit
  SetShellVarContext current
FunctionEnd

Function un.onInit
  SetShellVarContext current
FunctionEnd

Section "Application files" SEC_APP
  SectionIn RO
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Copie le contenu du dossier payload en conservant les sous-dossiers.
  File /r "${PAYLOAD_DIR}/*"

  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

!ifndef APP_NO_STARTMENU
  Section "Start Menu shortcut" SEC_STARTMENU
    CreateShortcut "$SMPROGRAMS\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
  SectionEnd
!endif

Section "Uninstall"
  SetShellVarContext current

  !ifndef APP_NO_STARTMENU
    Delete "$SMPROGRAMS\${APP_NAME}.lnk"
  !endif

  DeleteRegKey HKCU "${UNINST_KEY}"
  RMDir /r "$INSTDIR"
SectionEnd
