$ErrorActionPreference = 'Stop'

# Restaure les DNS automatiques (DHCP) uniquement sur les interfaces dont le
# serveur DNS configuré est 127.0.0.1 (posé par l'installateur temsdns).
$restored = 0
$adapters = Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback'
}

foreach ($adapter in $adapters) {
    $dns = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($dns -and ($dns.ServerAddresses -contains '127.0.0.1')) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
        $restored++
    }
}

if ($restored -gt 0) {
    Clear-DnsClientCache
}
exit 0
