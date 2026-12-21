@echo off
rem Rebuild CryptoVault.exe (Rust version; requires Rust toolchain from https://rustup.rs)
cd /d "%~dp0"
pushd rust-app
cargo build --release
if errorlevel 1 (popd & exit /b 1)
popd
copy /y rust-app\target\release\cryptovault.exe CryptoVault.exe >nul
if errorlevel 1 exit /b 1
echo Done: %~dp0CryptoVault.exe
