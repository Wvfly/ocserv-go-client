@echo off
REM ============================================================
REM  govpn macOS manual one-click build (pure cmd entry, no make)
REM
REM  Output: dist\manual\macos\
REM    - govpn-desktop-macos-arm64.zip          macOS 11+ Apple Silicon
REM    - govpn-desktop-macos-amd64.zip          macOS 11+ Intel
REM    - govpn-desktop-legacy-macos-amd64.zip   macOS 10.13+ Intel
REM
REM  Each zip contains a .app bundle with BOTH the Wails GUI shell
REM  (Contents/MacOS/govpn-desktop) and the elevated ui-daemon backend
REM  (Contents/MacOS/govpn), plus the readme and icon.icns.
REM
REM  This script is additive: it does NOT modify any existing source
REM  file or build script. Legacy build reuses the existing
REM  desktop\scripts\build-macos-legacy.sh via Git Bash.
REM
REM  Usage: double-click this .bat, or run from any directory:
REM         "C:\...\ocserv-go-client\scripts\build-macos-manual.bat"
REM ============================================================
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

pushd "%~dp0.." || exit /b 1
set "ROOT=%CD%"
set "ROOT_POSIX=%ROOT:\=/%"
set "DESKTOP=%ROOT%\desktop"
set "OUT=%ROOT%\dist\manual\macos"
set "WORK=%TEMP%\govpn-macos-manual-%RANDOM%"

echo.
echo [1/6] Environment check
set "GO126=%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe"
if not exist "%GO126%" (
    set "GO126="
    for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO126 set "GO126=%%G"
)
if not defined GO126 (
    echo [ERROR] Go 1.26.x not found. Place it at:
    echo         %%USERPROFILE%%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe
    goto :fail
)
echo       GO126=%GO126%
"%GO126%" version || goto :fail

set "GO122=D:\Program Files\Go\bin\go.exe"
if not exist "%GO122%" (
    set "GO122="
    for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO122 set "GO122=%%G"
)
if not defined GO122 (
    echo [ERROR] Go 1.22.x not found - required for macOS 10.13 legacy.
    echo         Default: D:\Program Files\Go\bin\go.exe
    goto :fail
)
echo       GO122=%GO122%
"%GO122%" version || goto :fail

set "GIT_BASH=C:\Program Files\Git\bin\bash.exe"
if not exist "%GIT_BASH%" set "GIT_BASH="
if not defined GIT_BASH (
    for /f "delims=" %%B in ('where bash.exe 2^>nul') do if not defined GIT_BASH set "GIT_BASH=%%B"
)
if not defined GIT_BASH (
    echo [ERROR] Git Bash not found - required for legacy build.
    echo         Default: C:\Program Files\Git\bin\bash.exe
    goto :fail
)
echo       GIT_BASH=%GIT_BASH%

set "PY_BIN="
for /f "delims=" %%P in ('where python 2^>nul') do if not defined PY_BIN set "PY_BIN=%%P"
if not defined PY_BIN (
    echo [ERROR] python not found on PATH - required for zip assembly.
    goto :fail
)
echo       PY_BIN=%PY_BIN%

for %%F in (Info.plist Info-legacy.plist icon.icns README.md README-legacy.txt) do (
    if not exist "%DESKTOP%\%%F" (
        echo [ERROR] Missing required file: %DESKTOP%\%%F
        goto :fail
    )
)
if not exist "%DESKTOP%\scripts\build-macos-legacy.sh" (
    echo [ERROR] Missing legacy build script: %DESKTOP%\scripts\build-macos-legacy.sh
    goto :fail
)
echo.
echo [2/6] Prepare output directory
if not exist "%OUT%" mkdir "%OUT%" || goto :fail
for %%F in (govpn-desktop-macos-arm64.zip govpn-desktop-macos-amd64.zip govpn-desktop-legacy-macos-amd64.zip) do (
    if exist "%OUT%\%%F" del /q "%OUT%\%%F" || goto :fail
)
mkdir "%WORK%\stage" || goto :fail

echo.
echo [3/6] Build standard macOS bundles (arm64 + amd64, Go 1.26.7, purego, no cgo)
for %%A in (arm64 amd64) do (
    echo       darwin/%%A
    set "ARCH=%%A"
    set "ZIPSTAGE=!WORK!\stage\!ARCH!"
    set "APP=!ZIPSTAGE!\govpn-desktop-!ARCH!.app"
    mkdir "!ZIPSTAGE!" "!APP!\Contents\MacOS" "!APP!\Contents\Resources" || goto :fail

    pushd "%DESKTOP%"
    set "GOOS=darwin"
    set "GOARCH=!ARCH!"
    set "CGO_ENABLED=0"
    "%GO126%" build -trimpath -tags purego -o "!APP!\Contents\MacOS\govpn-desktop" .
    set "RC=!ERRORLEVEL!"
    popd
    if not "!RC!"=="0" goto :fail

    pushd "%ROOT%"
    set "GOOS=darwin"
    set "GOARCH=!ARCH!"
    set "CGO_ENABLED=0"
    "%GO126%" build -trimpath -o "!APP!\Contents\MacOS\govpn" .
    set "RC=!ERRORLEVEL!"
    popd
    if not "!RC!"=="0" goto :fail

    copy /Y "%DESKTOP%\Info.plist" "!APP!\Contents\Info.plist" >nul || goto :fail
    copy /Y "%DESKTOP%\icon.icns" "!APP!\Contents\Resources\icon.icns" >nul || goto :fail
    copy /Y "%DESKTOP%\README.md" "!ZIPSTAGE!\README-Desktop.md" >nul || goto :fail

    "%PY_BIN%" -c "import zipfile,os,sys; z=zipfile.ZipFile(sys.argv[1],'w',zipfile.ZIP_DEFLATED,compresslevel=6); [z.write(os.path.join(r,f),os.path.relpath(os.path.join(r,f),sys.argv[2]).replace(os.sep,'/')) for r,d,fs in os.walk(sys.argv[2]) for f in fs]; z.close()" "%OUT%\govpn-desktop-macos-!ARCH!.zip" "!ZIPSTAGE!" || goto :fail
)

echo.
echo [4/6] Build macOS 10.13 legacy bundle (amd64, Go 1.22.5, legacy script)
set "CLEAN_WORKDIR=0"
set "GO_LEGACY=%GO122:\=/%"
set "PYTHON_BIN=%PY_BIN:\=/%"
set "TMPDIR=%TEMP:\=/%"
"%GIT_BASH%" -c "cd '%ROOT_POSIX%' && TMPDIR='%TMPDIR%' PYTHON_BIN='%PYTHON_BIN%' bash desktop/scripts/build-macos-legacy.sh"
if not "!ERRORLEVEL!"=="0" goto :fail

set "LEGACY_ZIP=%ROOT%\dist\govpn-desktop-legacy-macos-amd64.zip"
if not exist "%LEGACY_ZIP%" set "LEGACY_ZIP=%DESKTOP%\dist\govpn-desktop-legacy-macos-amd64.zip"
if not exist "%LEGACY_ZIP%" (
    echo [ERROR] Legacy build did not produce zip.
    goto :fail
)
copy /Y "%LEGACY_ZIP%" "%OUT%\govpn-desktop-legacy-macos-amd64.zip" >nul || goto :fail

echo.
echo [5/6] Verify Mach-O binaries inside each zip
"%PY_BIN%" -c "exec('import zipfile,struct,sys\nfor p in sys.argv[1:]:\n    z=zipfile.ZipFile(p)\n    for n in sorted(z.namelist()):\n        if n.endswith(\'/MacOS/govpn\') or n.endswith(\'/MacOS/govpn-desktop\'):\n            d=z.read(n)\n            minos=\'?\'\n            off=32\n            for _ in range(struct.unpack_from(\'<I\',d,16)[0]):\n                cmd,size=struct.unpack_from(\'<II\',d,off)\n                if cmd==0x32:\n                    v=struct.unpack_from(\'<I\',d,off+12)[0]\n                    minos=str(v>>16)+\'.\'+str((v>>8)&255)+\'.\'+str(v&255)\n                    break\n                off+=size\n            print(\'      \'+p.split(chr(92))[-1]+\' :: \'+n.split(\'/\')[-1]+\' minos=\'+minos+\' SecTrust=\'+str(d.count(b\'SecTrustCopyCertificateChain\'))+\' trapHUP=\'+str(d.count(b\'trap \'+bytes([39,39])+b\' HUP; \'))+\' nohup=\'+str(d.count(b\'nohup \')))')" "%OUT%\govpn-desktop-macos-arm64.zip" "%OUT%\govpn-desktop-macos-amd64.zip" "%OUT%\govpn-desktop-legacy-macos-amd64.zip" || goto :fail

echo.
echo [6/6] SHA256
for %%F in (govpn-desktop-macos-arm64.zip govpn-desktop-macos-amd64.zip govpn-desktop-legacy-macos-amd64.zip) do (
    if not exist "%OUT%\%%F" (
        echo [ERROR] Missing artifact: %OUT%\%%F
        goto :fail
    )
    echo       %%F
    certutil -hashfile "%OUT%\%%F" SHA256 | findstr /r /c:"^[0-9A-Fa-f][0-9A-Fa-f]*$"
)

echo.
echo [DONE] Output directory: %OUT%
popd
endlocal
exit /b 0

:fail
echo [FAILED] Build aborted.
popd
endlocal
exit /b 1
