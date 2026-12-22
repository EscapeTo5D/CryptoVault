# Build the small subset of Botan used by KeePassXC's CryptoHash on MSVC x64.
# The archive digest below was taken after verifying the detached .asc signature
# with https://botan.randombit.net/pgpkey.txt (Botan Distribution Key,
# 621DAF6411E1851C4CF9A2E16211EBF1EFBADFBC). Recheck the signature before updates.
param([switch]$Rebuild)
$ErrorActionPreference = 'Stop'
$version = '3.14.1'
$digest = '5B85CBA0F014D344EB8E9919AEE0A3BDC31E16ACB05816410025BE9BEE1E0930'
$root = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '..\target\kpxc\botan')).FullName
$archive = Join-Path $root "Botan-$version.tar.xz"
$library = Join-Path $root 'lib\botan-3.lib'
$stamp = Join-Path $root 'build.stamp'
$scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash

if (!$Rebuild -and (Test-Path -LiteralPath $stamp) -and
    ((Get-Content -LiteralPath $stamp -Raw).Trim() -eq $scriptHash) -and
    (Test-Path -LiteralPath $library) -and (Test-Path -LiteralPath "$root\license.txt") -and
    (Test-Path -LiteralPath "$root\include\botan\build.h")) {
    Write-Host "Using Botan $version (static x64 /MT)"
    return
}

if (!(Test-Path -LiteralPath $archive)) {
    $url = "https://botan.randombit.net/releases/Botan-$version.tar.xz"
    curl.exe --proto '=https' --fail --location --retry 2 --output "$archive.part" $url
    if ($LASTEXITCODE) { throw "Download failed: $url" }
    if ((Get-FileHash -LiteralPath "$archive.part" -Algorithm SHA256).Hash -ne $digest) {
        throw "Botan $version download failed SHA256 verification"
    }
    Move-Item -LiteralPath "$archive.part" -Destination $archive
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $digest) {
    throw "Unverified Botan archive: $archive"
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -prerelease -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio with MSVC x64 tools is required' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$ninja = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe'
if (!(Test-Path -LiteralPath $ninja)) { $ninja = (Get-Command ninja.exe).Source }

tar.exe -xJf $archive -C $root
if ($LASTEXITCODE) { throw 'Cannot unpack Botan' }
Push-Location -LiteralPath "$root\Botan-$version"
try {
    $options = '--os=windows --cpu=x86_64 --cc=msvc --msvc-runtime=MT --build-targets=static ' +
               '--build-tool=ninja --link-method=copy --minimized-build --enable-modules=sha2_32,sha2_64,hmac'
    # Run vcvars only in a child shell. Keep localized MSVC /showIncludes output in the log.
    $log = Join-Path $root 'botan-build.log'
    & cmd.exe /d /c "call `"$vcvars`" >nul && python -X utf8 -B configure.py $options && `"$ninja`" -j 6 libs" > $log
    if ($LASTEXITCODE) {
        Get-Content -LiteralPath $log -Tail 25
        throw "Botan build failed. See $log"
    }
    $null = [IO.Directory]::CreateDirectory("$root\lib")
    $null = [IO.Directory]::CreateDirectory("$root\include")
    Copy-Item -LiteralPath 'build\include\public\botan' -Destination "$root\include" -Recurse -Force
    Copy-Item -LiteralPath 'license.txt' -Destination "$root\license.txt" -Force
    Copy-Item -LiteralPath 'botan-3.lib' -Destination $library -Force
    Set-Content -LiteralPath $stamp -Value $scriptHash -Encoding Ascii
    Write-Host "Built Botan $version (static x64 /MT) at $library"
} finally {
    Pop-Location
}
