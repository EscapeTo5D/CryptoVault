@echo off
setlocal
rem Rebuild CryptoVault.exe (Rust version; requires Rust toolchain from https://rustup.rs)
cd /d "%~dp0"
pushd rust-app
set "SODIUM_DIST_DIR=%CD%\target\sodium-dist-1.0.23"
powershell.exe -NoProfile -NonInteractive -File prepare-sodium.ps1
if errorlevel 1 (popd & exit /b 1)
powershell.exe -NoProfile -NonInteractive -File native\prepare-native.ps1
if errorlevel 1 (popd & exit /b 1)
cargo build --release --locked
if errorlevel 1 (popd & exit /b 1)
target\release\cryptovault.exe --sodium-info >nul
if errorlevel 1 (popd & exit /b 1)
popd
copy /y rust-app\target\release\cryptovault.exe CryptoVault.exe >nul
if errorlevel 1 exit /b 1
echo Done: %~dp0CryptoVault.exe
