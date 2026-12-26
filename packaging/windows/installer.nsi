; ============================================================================
; Installateur NSIS de temsdns pour Windows
;
; Installation machine (admin) :
;   - binaires et icône dans C:\Program Files\temsdns
;   - configuration, logs et données dans C:\ProgramData\temsdns
;   - enregistrement et démarrage du service Windows natif temsdns
;   - page optionnelle pour passer les DNS de la machine à 127.0.0.1
; ============================================================================

Unicode True

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinMessages.nsh"
!include "x64.nsh"
!include "nsDialogs.nsh"

!ifndef APP_NAME
  !define APP_NAME "temsdns"
!endif
!ifndef APP_ID
  !define APP_ID "temsdns"
!endif
!ifndef APP_VERSION
  !define APP_VERSION "2.0.0"
!endif
!ifndef APP_VERSION_QUAD
  !define APP_VERSION_QUAD "2.0.0.0"
!endif
!ifndef APP_PUBLISHER
  !define APP_PUBLISHER "Philippe TEMESI"
!endif
!ifndef APP_COPYRIGHT
  !define APP_COPYRIGHT "GPL - Philippe TEMESI"
!endif
!ifndef APP_URL
  !define APP_URL "https://www.tems.be"
!endif
!ifndef PAYLOAD_DIR
  !error "PAYLOAD_DIR doit être défini (dossier payload préparé par le script de build)."
!endif
!ifndef ICON_FILE
  !error "ICON_FILE doit être défini (fichier .ico généré depuis icons/temsdns.png)."
!endif
!ifndef DNS_SCRIPT
  !error "DNS_SCRIPT doit être défini (script PowerShell de configuration DNS)."
!endif
!ifndef RESTORE_DNS_SCRIPT
  !error "RESTORE_DNS_SCRIPT doit être défini (script PowerShell de restauration DNS)."
!endif
!ifndef OUTFILE
  !define OUTFILE "temsdns-Setup-${APP_VERSION}.exe"
!endif

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"
!define SERVICE_CONFIG "$COMMONPROGRAMDATA\temsdns\temsdns.conf"

Name "${APP_NAME} ${APP_VERSION}"
Caption "${APP_NAME} ${APP_VERSION} - Installateur"
BrandingText "${APP_NAME} ${APP_VERSION}"
OutFile "${OUTFILE}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\${APP_ID}"
ShowInstDetails show
ShowUnInstDetails show

VIProductVersion "${APP_VERSION_QUAD}"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME} installer"
VIAddVersionKey "FileVersion" "${APP_VERSION_QUAD}"
VIAddVersionKey "LegalCopyright" "${APP_COPYRIGHT}"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom DnsPageCreate DnsPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "French"

Var DnsPageDialog
Var DnsCheckbox
Var UpdateDns

Function .onInit
  SetShellVarContext all
  ${If} ${RunningX64}
    SetRegView 64
    StrCpy $INSTDIR "$PROGRAMFILES64\${APP_ID}"
  ${Else}
    StrCpy $INSTDIR "$PROGRAMFILES\${APP_ID}"
  ${EndIf}
  StrCpy $UpdateDns ${BST_CHECKED}
FunctionEnd

Function un.onInit
  SetShellVarContext all
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}
FunctionEnd

Function DnsPageCreate
  !insertmacro MUI_HEADER_TEXT "Configuration DNS locale" "Choisissez si temsdns doit devenir le résolveur DNS de cette machine."
  nsDialogs::Create 1018
  Pop $DnsPageDialog
  ${If} $DnsPageDialog == error
    Abort
  ${EndIf}

  ${NSD_CreateLabel} 0 0 100% 42u "temsdns sera installé et démarré comme service Windows.$\r$\n$\r$\nL'option ci-dessous configure les interfaces réseau actives de cette machine pour utiliser 127.0.0.1 comme serveur DNS (IPv4). Vous pourrez rétablir les réglages DNS automatiques ultérieurement si nécessaire."
  Pop $0

  ${NSD_CreateCheckbox} 0 52u 100% 14u "Mettre à jour les DNS de la machine locale vers 127.0.0.1"
  Pop $DnsCheckbox
  ${If} $UpdateDns == ${BST_CHECKED}
    ${NSD_Check} $DnsCheckbox
  ${EndIf}

  nsDialogs::Show
FunctionEnd

Function DnsPageLeave
  ${NSD_GetState} $DnsCheckbox $UpdateDns
FunctionEnd

Section "Service et fichiers temsdns" SEC_MAIN
  SectionIn RO

  ; Remplace proprement une installation existante avant d'écraser les binaires.
  ${If} ${FileExists} "$INSTDIR\temsdns.exe"
    DetailPrint "Arrêt et désinstallation du service temsdns existant..."
    nsExec::ExecToLog '"$INSTDIR\temsdns.exe" service stop'
    Pop $0
    nsExec::ExecToLog '"$INSTDIR\temsdns.exe" service uninstall'
    Pop $0
  ${EndIf}

  SetOutPath "$INSTDIR"
  File "${PAYLOAD_DIR}/bin/temsdns.exe"
  File "${PAYLOAD_DIR}/bin/temsdns-query.exe"
  File "${PAYLOAD_DIR}/bin/temsdns-keygen.exe"
  File "/oname=temsdns.ico" "${PAYLOAD_DIR}/assets/temsdns.ico"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Crée les dossiers de données et installe la configuration initiale
  ; uniquement si elle n'existe pas déjà (mise à jour non destructive).
  CreateDirectory "$COMMONPROGRAMDATA\temsdns"
  CreateDirectory "$COMMONPROGRAMDATA\temsdns\logs"
  CreateDirectory "$COMMONPROGRAMDATA\temsdns\data"
  ${IfNot} ${FileExists} "${SERVICE_CONFIG}"
    SetOutPath "$COMMONPROGRAMDATA\temsdns"
    File "/oname=temsdns.conf" "${PAYLOAD_DIR}/config/temsdns.conf"
    SetOutPath "$INSTDIR"
  ${EndIf}

  DetailPrint "Enregistrement du service Windows temsdns..."
  nsExec::ExecToLog '"$INSTDIR\temsdns.exe" service install --config "${SERVICE_CONFIG}" --start-type auto --start'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Échec de l'enregistrement ou du démarrage du service temsdns (code $0).$\r$\nVérifiez que le port 53 est disponible et consultez les journaux Windows."
    Abort "Installation du service temsdns impossible (code $0)."
  ${EndIf}

  ${If} $UpdateDns == ${BST_CHECKED}
    DetailPrint "Configuration des DNS locaux vers 127.0.0.1..."
    InitPluginsDir
    File "/oname=$PLUGINSDIR\set-dns.ps1" "${DNS_SCRIPT}"
    nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\set-dns.ps1"'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "Le service temsdns est installé, mais la configuration DNS vers 127.0.0.1 a échoué (code $0).$\r$\nConfigurez les DNS manuellement si nécessaire."
    ${EndIf}
  ${EndIf}

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\temsdns.ico,0"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}

  ${If} ${FileExists} "$INSTDIR\temsdns.exe"
    DetailPrint "Désinstallation du service temsdns..."
    nsExec::ExecToLog '"$INSTDIR\temsdns.exe" service uninstall'
    Pop $0
  ${EndIf}

  ; Si les DNS de la machine pointent encore vers 127.0.0.1, les remet en DHCP.
  InitPluginsDir
  File "/oname=$PLUGINSDIR\restore-dns.ps1" "${RESTORE_DNS_SCRIPT}"
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\restore-dns.ps1"'
  Pop $0

  DeleteRegKey HKLM "${UNINST_KEY}"
  Delete "$INSTDIR\temsdns.exe"
  Delete "$INSTDIR\temsdns-query.exe"
  Delete "$INSTDIR\temsdns-keygen.exe"
  Delete "$INSTDIR\temsdns.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  ; La configuration, les journaux et les données sous ProgramData sont conservés.
SectionEnd
