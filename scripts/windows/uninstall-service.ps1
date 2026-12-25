#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Désinstalle le service Windows temsdns.

.DESCRIPTION
    Arrête le service si nécessaire, le supprime du SCM et retire la source
    d'événements temsdns. Les fichiers de %ProgramData%\temsdns sont conservés
    sauf avec -RemoveData.

.PARAMETER BinaryPath
    Chemin de temsdns.exe. Par défaut : C:\Program Files\temsdns\temsdns.exe,
    puis à côté du script.

.PARAMETER RemoveData
    Supprime également %ProgramData%\temsdns (configuration, logs et données).

.EXAMPLE
    .\uninstall-service.ps1
#>
[CmdletBinding()]
param(
    [string]$BinaryPath,
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'

if (-not $BinaryPath) {
    $candidates = @(
        (Join-Path $env:ProgramFiles 'temsdns\temsdns.exe'),
        (Join-Path $PSScriptRoot 'temsdns.exe')
    )
    $BinaryPath = $candidates | Where-Object { Test-Path -Path $_ -PathType Leaf } | Select-Object -First 1
    if (-not $BinaryPath) {
        throw "temsdns.exe introuvable. Utilisez -BinaryPath pour indiquer son emplacement."
    }
}

& $BinaryPath service uninstall
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if ($RemoveData) {
    $dataDir = Join-Path $env:ProgramData 'temsdns'
    if (Test-Path -Path $dataDir) {
        Remove-Item -Path $dataDir -Recurse -Force
        Write-Host "Données supprimées : $dataDir"
    }
}
