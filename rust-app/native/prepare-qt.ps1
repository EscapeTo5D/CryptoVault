# Build QtCore and its prerequisites only. No system Qt or GUI modules are installed.
[CmdletBinding()]
param([ValidateRange(1, 128)][int] $Jobs = [Math]::Min(18, [Environment]::ProcessorCount))

$ErrorActionPreference = 'Stop'
$qt = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\target\kpxc\qt'))
$build = Join-Path $qt 'build'
$src = Join-Path $qt 'src'
$version = '5.15.19'
$archive = "qtbase-everywhere-opensource-src-$version.tar.xz"
$jomArchive = 'jom_1_1_7.zip'

# SHA-256 values published alongside the archives at download.qt.io.
# Keep both original files here to rebuild without a network connection.
function Get-QtArchive([string] $RelativeUrl, [string] $Sha256) {
    $path = Join-Path $qt ([IO.Path]::GetFileName($RelativeUrl))
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        $partial = "$path.part"
        Write-Host "Downloading $RelativeUrl"
        & curl.exe -fsSL --proto '=https' --retry 3 --connect-timeout 30 --max-time 900 -o $partial "https://download.qt.io/$RelativeUrl"
        if ($LASTEXITCODE -ne 0) { throw "Qt download failed ($LASTEXITCODE)" }
        if ((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash -ne $Sha256) {
            throw "SHA-256 mismatch for $partial"
        }
        Move-Item -LiteralPath $partial -Destination $path
    } elseif ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $Sha256) {
        throw "SHA-256 mismatch for $path"
    }
}

New-Item -ItemType Directory -Path $build, $src -Force | Out-Null
Get-QtArchive "archive/qt/5.15/$version/submodules/$archive" '51e91c73abacab81e64efd01bf95794e79c0e605ad80947a024769f0dd620a32'
Get-QtArchive "official_releases/jom/$jomArchive" '4c8af345586a9a08fbfd2f613fcac748226d91a75627aa3581b297dd513046fe'

if (!(Test-Path -LiteralPath "$src\.unpacked-$version")) {
    & tar.exe -xf "$qt\$archive" -C $src --strip-components=1
    if ($LASTEXITCODE -ne 0) { throw 'Could not extract qtbase' }
    New-Item -ItemType File -Path "$src\.unpacked-$version" -Force | Out-Null
}
Expand-Archive -LiteralPath "$qt\$jomArchive" -DestinationPath "$qt\jom" -Force

# Keep compiler settings and PATH changes local to the child process.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -prerelease -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Install the Visual Studio C++ x64 build tools and Windows SDK.' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
$git = Get-Command git.exe -ErrorAction SilentlyContinue
$perlPath = ''
if ($git) {
    $gitPerl = Join-Path (Split-Path (Split-Path $git.Source)) 'usr\bin'
    if (Test-Path -LiteralPath "$gitPerl\perl.exe") { $perlPath = ";$gitPerl" }
}
$init = "set ""PATH=$qt\jom;%PATH%$perlPath"" && call ""$vcvars"" >nul && set ""MAKEFLAGS=-j$Jobs"""
function Invoke-QtBuildStep([string] $Stage, [string] $Command) {
    $log = Join-Path $qt "$Stage.log"
    Write-Host "Qt $version $Stage ($log)"
    & cmd.exe /d /c "$init && $Command >""$log"" 2>&1"
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 20 | Write-Host }
        throw "Qt $Stage failed. See $log"
    }
}
Push-Location -LiteralPath $build
try {
    if (!(Test-Path -LiteralPath "$build\Makefile")) {
        Invoke-QtBuildStep 'configure' ('call ..\src\configure.bat -opensource -confirm-license ' +
            '-release -static -static-runtime -platform win32-msvc -prefix "%CD%" ' +
            '-no-gui -no-widgets -no-opengl -no-openssl -no-icu -no-dbus ' +
            '-qt-zlib -qt-pcre -nomake tests -nomake examples -make-tool jom')
    }
    Invoke-QtBuildStep 'src-qmake' 'bin\qmake.exe ..\src\src\src.pro -o src\Makefile'
    Set-Location -LiteralPath "$build\src"
    Invoke-QtBuildStep 'build' "jom.exe -j$Jobs sub-corelib"
    foreach ($file in 'Qt5Core.lib', 'qtpcre2.lib') {
        if (!(Test-Path -LiteralPath "$build\lib\$file")) { throw "Missing $file" }
    }
    if (!(Select-String -LiteralPath "$build\lib\Qt5Core.prl" -Pattern '^QMAKE_PRL_CONFIG = .* static_runtime ' -Quiet)) {
        throw 'QtCore was not built with the static runtime.'
    }
    Write-Host "Static Qt5Core ready in $build\lib"
} finally {
    Pop-Location
}
