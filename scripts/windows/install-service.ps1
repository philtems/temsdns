#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installe temsdns comme service Windows natif.

.DESCRIPTION
    Prépare les dossiers %ProgramData%\temsdns (configuration, logs, données),
    copie le cas échéant le binaire dans C:\Program Files\temsdns, crée un
    temsdns.conf initial si nécessaire, puis exécute `temsdns service install`.
    Le service utilise le compte LocalSystem par défaut, dépend de Tcpip et
    redémarre automatiquement en cas d'échec (5 s, 30 s, 60 s).

.PARAMETER BinaryPath
    Chemin de temsdns.exe. Par défaut : à côté du script, puis dans
    C:\Program Files\temsdns.

.PARAMETER ConfigPath
    Chemin du fichier de configuration. Défaut :
    %ProgramData%\temsdns\temsdns.conf.

.PARAMETER Account
    Compte du service : LocalSystem (défaut), LocalService, NetworkService ou
    un compte personnalisé (nécessite -Password).

.PARAMETER Password
    Mot de passe du compte personnalisé.

.PARAMETER StartType
    auto (défaut), demand ou disabled.

.PARAMETER Start
    Démarre le service après l'installation.

.PARAMETER Force
    Désinstalle un service existant avant de le réinstaller.

.EXAMPLE
    .\install-service.ps1 -BinaryPath C:\Temp\temsdns.exe -Start
#>
[CmdletBinding()]
param(
    [string]$BinaryPath,
    [string]$ConfigPath = (Join-Path $env:ProgramData 'temsdns\temsdns.conf'),
    [ValidateSet('auto', 'demand', 'disabled')]
    [string]$StartType = 'auto',
    [string]$Account,
    [string]$Password,
    [switch]$Start,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

if (-not $BinaryPath) {
    $candidates = @(
        (Join-Path $PSScriptRoot 'temsdns.exe'),
        (Join-Path $env:ProgramFiles 'temsdns\temsdns.exe')
    )
    $BinaryPath = $candidates | Where-Object { Test-Path -Path $_ -PathType Leaf } | Select-Object -First 1
    if (-not $BinaryPath) {
        throw "temsdns.exe introuvable. Utilisez -BinaryPath pour indiquer son emplacement."
    }
}

$sourceBinary = (Resolve-Path -Path $BinaryPath).Path
$installDir = Join-Path $env:ProgramFiles 'temsdns'
$dataDir = Join-Path $env:ProgramData 'temsdns'
$logsDir = Join-Path $dataDir 'logs'
$dataSubDir = Join-Path $dataDir 'data'

New-Item -ItemType Directory -Force -Path $installDir, $dataDir, $logsDir, $dataSubDir | Out-Null

$targetBinary = Join-Path $installDir 'temsdns.exe'
if ($sourceBinary -ne $targetBinary) {
    Copy-Item -Path $sourceBinary -Destination $targetBinary -Force
    $BinaryPath = $targetBinary
} else {
    $BinaryPath = $targetBinary
}

if (-not (Test-Path -Path $ConfigPath -PathType Leaf)) {
    $example = Join-Path $PSScriptRoot 'temsdns.conf.example'
    if (-not (Test-Path -Path $example -PathType Leaf)) {
        throw "Fichier de configuration introuvable : $ConfigPath (exemple absent : $example)"
    }
    Copy-Item -Path $example -Destination $ConfigPath -Force
    Write-Host "Configuration initiale créée : $ConfigPath"
}

if ($Force) {
    & $BinaryPath service uninstall 2>$null | Out-Null
}

$serviceArgs = @('service', 'install', '--config', $ConfigPath, '--start-type', $StartType)
if ($Account) {
    $serviceArgs += @('--account', $Account)
}
if ($Password) {
    $serviceArgs += @('--password', $Password)
}
if ($Start) {
    $serviceArgs += '--start'
}

Write-Host "Installation du service temsdns..."
& $BinaryPath @serviceArgs
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Service temsdns installé. Configuration : $ConfigPath"
Write-Host "Pensez à adapter les chemins et sources dans ce fichier, puis :"
Write-Host "  & '$BinaryPath' service restart"
Write-Host "  & '$BinaryPath' service status"
