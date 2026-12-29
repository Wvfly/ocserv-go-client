@echo off
REM ============================================================
REM  govpn Linux manual one-click build (pure cmd, no bash/make)
REM
REM  CLI only: no desktop GUI, no Wails, no driver.
REM
REM  Output: dist\manual\linux\
REM    - govpn-linux-amd64.zip distribution archive (govpn 0755 + README-Linux.txt)
REM  Intermediate files (govpn, README-Linux.txt) are removed after packaging.
REM
REM  This script is additive: it does NOT modify any existing source
REM  file or build script.
REM
REM  Usage: double-click this .bat, or run from any directory:
REM         "C:\...\ocserv-go-client\scripts\build-linux-manual.bat"
REM ============================================================
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

pushd "%~dp0.." || exit /b 1
set "ROOT=%CD%"
set "OUT=%ROOT%\dist\manual\linux"

echo.
echo [1/5] Environment check
set "GO_BIN=%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe"
if not exist "%GO_BIN%" (
    set "GO_BIN="
    for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO_BIN set "GO_BIN=%%G"
)
if not defined GO_BIN (
    echo [ERROR] Go 1.26.x not found. Place it at:
    echo         %%USERPROFILE%%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe
    goto :fail
)
echo       GO_BIN=%GO_BIN%
"%GO_BIN%" version || goto :fail

set "PY_BIN="
for /f "delims=" %%P in ('where python 2^>nul') do if not defined PY_BIN set "PY_BIN=%%P"
if not defined PY_BIN (
    echo [ERROR] python not found on PATH - required for zip assembly.
    goto :fail
)
echo       PY_BIN=%PY_BIN%

if not exist "%ROOT%\README-Linux.txt" (
    echo [ERROR] Missing README-Linux.txt: %ROOT%\README-Linux.txt
    goto :fail
)

echo.
echo [2/5] Prepare output directory
if not exist "%OUT%" mkdir "%OUT%" || goto :fail
for %%F in (govpn README-Linux.txt govpn-linux-amd64.zip) do (
    if exist "%OUT%\%%F" del /q "%OUT%\%%F" || goto :fail
)

echo.
echo [3/5] Build Linux CLI (GOOS=linux GOARCH=amd64 CGO_ENABLED=0, static)
pushd "%ROOT%" || goto :fail
set "GOOS=linux"
set "GOARCH=amd64"
set "CGO_ENABLED=0"
"%GO_BIN%" build -trimpath -ldflags "-s -w" -o "%OUT%\govpn" .
set "BUILD_RC=!ERRORLEVEL!"
popd
if not "!BUILD_RC!"=="0" goto :fail
if not exist "%OUT%\govpn" (
    echo [ERROR] Build did not produce govpn
    goto :fail
)
copy /Y "%ROOT%\README-Linux.txt" "%OUT%\README-Linux.txt" >nul || goto :fail

echo.
echo [4/5] Package govpn-linux-amd64.zip (preserve executable bit 0755)
"%PY_BIN%" -c "import zipfile,sys; a=zipfile.ZipFile(sys.argv[3],'w',zipfile.ZIP_DEFLATED,compresslevel=6); i=zipfile.ZipInfo('govpn'); i.external_attr=0o755<<16; a.writestr(i,open(sys.argv[1],'rb').read()); a.write(sys.argv[2],'README-Linux.txt'); a.close()" "%OUT%\govpn" "%OUT%\README-Linux.txt" "%OUT%\govpn-linux-amd64.zip" || goto :fail

echo.
echo [5/5] Verify ELF header and SHA256, then clean intermediates
for %%F in (govpn README-Linux.txt govpn-linux-amd64.zip) do (
    if not exist "%OUT%\%%F" (
        echo [ERROR] Missing artifact: %OUT%\%%F
        goto :fail
    )
)
"%PY_BIN%" -c "import struct,sys; d=open(sys.argv[1],'rb').read(20); ok=d[:4]==bytes([127,69,76,70]) and d[4]==2 and struct.unpack_from('<H',d,18)[0]==62; print('      ELF64 x86-64:',ok); sys.exit(0 if ok else 1)" "%OUT%\govpn" || goto :fail
echo       govpn-linux-amd64.zip
certutil -hashfile "%OUT%\govpn-linux-amd64.zip" SHA256 | findstr /r /c:"^[0-9A-Fa-f][0-9A-Fa-f]*$" || goto :fail

REM Remove intermediate files used for packaging; keep only the zip deliverable.
for %%F in (govpn README-Linux.txt) do (
    del /q "%OUT%\%%F" || goto :fail
)
if not exist "%OUT%\govpn-linux-amd64.zip" (
    echo [ERROR] Missing final archive: %OUT%\govpn-linux-amd64.zip
    goto :fail
)

echo.
echo [DONE] Output directory: %OUT% (govpn-linux-amd64.zip only)
popd
endlocal
exit /b 0

:fail
echo [FAILED] Build aborted.
popd
endlocal
exit /b 1
