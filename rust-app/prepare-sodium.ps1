# Prepare the signed artifacts expected by libsodium-sys-stable 1.25.0.
# Cargo verifies both Minisign signatures before using the archives.
$ErrorActionPreference = 'Stop'
$dist = Join-Path $PSScriptRoot 'target\sodium-dist-1.0.23'
$null = [IO.Directory]::CreateDirectory($dist)
$package = 'libsodium-1.0.23-stable-msvc.zip'
$target = ((rustc -vV | Select-String '^host: ').Line -split ' ')[1]
$arch = @{ 'x86_64-pc-windows-msvc'='x64'; 'i686-pc-windows-msvc'='Win32'; 'aarch64-pc-windows-msvc'='ARM64' }[$target]
if (!$arch) { throw "Expected a Windows MSVC toolchain, got $target" }

if (!(Test-Path -LiteralPath "$dist\LATEST.tar.gz") -or !(Test-Path -LiteralPath "$dist\LATEST.tar.gz.minisig2")) {
    $meta = cargo metadata --locked --format-version 1 --filter-platform $target --manifest-path "$PSScriptRoot\Cargo.toml" | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot resolve locked dependencies' }
    $binding = $meta.packages | Where-Object { $_.name -eq 'libsodium-sys-stable' -and $_.version -eq '1.25.0' }
    $source = Split-Path -Parent $binding.manifest_path
    foreach ($file in 'LATEST.tar.gz', 'LATEST.tar.gz.minisig2') {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $dist
    }
}
foreach ($file in $package, "$package.minisig2") {
    if (!(Test-Path -LiteralPath "$dist\$file")) {
        curl.exe --proto '=https' --fail --location --retry 2 --output "$dist\$file.part" "https://download.libsodium.org/libsodium/releases/$file"
        if ($LASTEXITCODE) { throw "Download failed for $file" }
        Move-Item -LiteralPath "$dist\$file.part" -Destination "$dist\$file"
    }
}
$hash = (Get-FileHash -LiteralPath "$dist\$package" -Algorithm SHA256).Hash
if ($hash -ne '85D2307ED3683E72D2314469E7DE627E03C44BA966D126089EC9AB2A34A553AA') {
    throw "Unexpected libsodium build ($hash). Verify the signed release before updating the pinned hash."
}

# MSVC looks for the PDB beside the bundled .rlib instead of in the ZIP.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$deps = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot 'target\release\deps'))
$zip = [IO.Compression.ZipFile]::OpenRead("$dist\$package")
try {
    $pdb = $zip.GetEntry("libsodium/$arch/Release/v143/static/libsodium.pdb")
    [IO.Compression.ZipFileExtensions]::ExtractToFile($pdb, (Join-Path $deps.FullName 'libsodium.pdb'), $true)
} finally {
    $zip.Dispose()
}
