$ErrorActionPreference = 'Stop'

# Configure les DNS des interfaces actives ayant une adresse IPv4 vers 127.0.0.1.
# Les interfaces loopback sont ignorées.
$updated = 0
$adapters = Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback'
}

foreach ($adapter in $adapters) {
    $ipConfig = Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue
    if ($ipConfig -and $ipConfig.IPv4Address) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @('127.0.0.1')
        $updated++
    }
}

if ($updated -eq 0) {
    Write-Error "Aucune interface active avec IPv4 n'a été trouvée."
    exit 1
}

Clear-DnsClientCache
Write-Host "$updated interface(s) configurée(s) avec le DNS 127.0.0.1."
exit 0
