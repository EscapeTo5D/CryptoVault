# The manifest was made from the upstream 2.7.9 signed source archive.
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'keepassxc-2.7.9'
foreach ($line in Get-Content -LiteralPath "$src.sha256") {
    $hash, $relative = $line -split '  ', 2
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $src $relative)).Hash
    if ($hash -ne $actual) { throw "KeePassXC 2.7.9 source mismatch: $relative" }
}
Write-Host 'KeePassXC 2.7.9 vendored source checksums match.'
& "$PSScriptRoot\prepare-botan.ps1"
& "$PSScriptRoot\prepare-qt.ps1"
