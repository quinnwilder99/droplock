@echo off
rem Builds dist\Droplock.exe, the program to give to others.
rem
rem Unlike a plain "cargo build --release", the result does not contain the paths
rem of this computer, which include the name of the Windows user, and is the same
rem file wherever it is built.
setlocal
cd /d "%~dp0.."
if not defined CARGO_HOME set "CARGO_HOME=%USERPROFILE%\.cargo"
if not defined RUSTUP_HOME set "RUSTUP_HOME=%USERPROFILE%\.rustup"
set "FLAGS=['--remap-path-prefix=%CARGO_HOME%=cargo', '--remap-path-prefix=%RUSTUP_HOME%=rustup', '--remap-path-prefix=%CD%=droplock']"
cargo build --release --locked --target x86_64-pc-windows-msvc --target-dir target\dist --config "target.x86_64-pc-windows-msvc.rustflags=%FLAGS%" %* || exit /b 1
if not exist dist mkdir dist
copy /y target\dist\x86_64-pc-windows-msvc\release\droplock.exe dist\Droplock.exe >nul || exit /b 1
findstr /m /i /c:"%USERNAME%" dist\Droplock.exe >nul && (echo The program contains the name of this Windows user. & exit /b 1)
cd dist
certutil -hashfile Droplock.exe SHA256 | findstr /v ":" > Droplock.exe.sha256
echo Built dist\Droplock.exe
type Droplock.exe.sha256
