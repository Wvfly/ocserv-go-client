@echo off
REM ============================================================
REM  govpn Windows manual one-click build (pure cmd, no bash/make)
REM
REM  Output: dist\manual\windows\
REM    - govpn-windows-amd64.zip  distribution archive containing:
REM        govpn-desktop.exe   GUI shell (Wails v3), with HD icon
REM        govpn-ui.exe        elevated backend, GUI subsystem (-H windowsgui)
REM        govpn.exe           CUI CLI entry / fallback backend
REM        wintun.dll          official signed Wintun driver
REM        README-Windows.txt, README-Desktop.md
REM  Intermediate files are removed after packaging.
REM
REM  This script is additive: it does NOT modify any existing source
REM  file or build script. desktop\resource_windows_amd64.syso is
REM  temporarily generated for icon embedding and restored on exit.
REM
REM  Usage: double-click this .bat, or run: scripts\build-windows-manual.bat
REM ============================================================
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

pushd "%~dp0.." || exit /b 1
set "ROOT=%CD%"
set "DESKTOP=%ROOT%\desktop"
set "OUT=%ROOT%\dist\manual\windows"
set "SYSO=%DESKTOP%\resource_windows_amd64.syso"
set "SYSO_BAK=%TEMP%\govpn_syso_backup_%RANDOM%.tmp"
set "SYSO_EXISTED=0"
set "SYSO_RESTORED=1"

echo.
echo [1/8] Environment check
set "CGO_ENABLED=0"
set "GOOS=windows"
set "GOARCH=amd64"

REM Prefer cached Go 1.26.7 (desktop module requires go 1.26.0+)
set "GO_BIN=%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe"
if not exist "%GO_BIN%" (
    set "GO_BIN="
    for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO_BIN set "GO_BIN=%%G"
)
if not defined GO_BIN (
    echo [ERROR] Go 1.26.0+ not found. Install Go or place it at:
    echo         %%USERPROFILE%%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe
    goto :fail
)
echo       GO_BIN=%GO_BIN%
"%GO_BIN%" version || goto :fail

set "GVI_BIN=%USERPROFILE%\go\bin\goversioninfo.exe"
if not exist "%GVI_BIN%" (
    set "GVI_BIN="
    for /f "delims=" %%G in ('where goversioninfo 2^>nul') do if not defined GVI_BIN set "GVI_BIN=%%G"
)
if not defined GVI_BIN (
    echo [ERROR] goversioninfo.exe not found. Install with:
    echo         go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0
    goto :fail
)
echo       GVI_BIN=%GVI_BIN%

if not exist "%DESKTOP%\icon.ico" (
    echo [ERROR] Missing icon: %DESKTOP%\icon.ico
    goto :fail
)
if not exist "%DESKTOP%\scripts\versioninfo.json" (
    echo [ERROR] Missing version info: %DESKTOP%\scripts\versioninfo.json
    goto :fail
)
set "WINTUN_SRC="
if exist "%ROOT%\wintun.dll" set "WINTUN_SRC=%ROOT%\wintun.dll"
if not defined WINTUN_SRC if exist "%ROOT%\dist\wintun.dll" set "WINTUN_SRC=%ROOT%\dist\wintun.dll"
if not defined WINTUN_SRC (
    echo [ERROR] Missing wintun.dll in repo root or dist\
    goto :fail
)
echo       WINTUN_SRC=%WINTUN_SRC%

set "PY_BIN="
for /f "delims=" %%P in ('where python 2^>nul') do if not defined PY_BIN set "PY_BIN=%%P"
if not defined PY_BIN (
    echo [ERROR] python not found on PATH - required for zip assembly.
    goto :fail
)
echo       PY_BIN=%PY_BIN%

echo.
echo [2/8] Prepare output directory
if not exist "%OUT%" mkdir "%OUT%" || goto :fail
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md govpn-windows-amd64.zip) do (
    if exist "%OUT%\%%F" del /q "%OUT%\%%F" || goto :fail
)

echo.
echo [3/8] Generate Windows icon resource (temporary; original syso will be restored)
if exist "%SYSO%" (
    set "SYSO_EXISTED=1"
    copy /Y "%SYSO%" "%SYSO_BAK%" >nul || goto :fail
    set "SYSO_RESTORED=0"
) else (
    set "SYSO_EXISTED=0"
)
pushd "%DESKTOP%" || goto :restore_and_fail
"%GVI_BIN%" -64 -icon "%DESKTOP%\icon.ico" -o "resource_windows_amd64.syso" "%DESKTOP%\scripts\versioninfo.json"
set "GVI_RC=!ERRORLEVEL!"
popd
if not "!GVI_RC!"=="0" goto :restore_and_fail
if not exist "%SYSO%" (
    echo [ERROR] goversioninfo did not produce %SYSO%
    goto :restore_and_fail
)

echo.
echo [4/8] Build govpn-desktop.exe (GUI shell, PE Subsystem=2, with HD icon)
pushd "%DESKTOP%" || goto :restore_and_fail
"%GO_BIN%" build -trimpath -ldflags "-H windowsgui" -o "%OUT%\govpn-desktop.exe" .
set "BUILD_RC=!ERRORLEVEL!"
popd
call :restore_syso
if not "!BUILD_RC!"=="0" goto :fail
if not exist "%OUT%\govpn-desktop.exe" (
    echo [ERROR] Build did not produce govpn-desktop.exe
    goto :fail
)

echo.
echo [5/8] Build govpn-ui.exe (elevated backend, PE Subsystem=2)
pushd "%ROOT%" || goto :fail
"%GO_BIN%" build -trimpath -ldflags "-s -w -H windowsgui" -o "%OUT%\govpn-ui.exe" .
set "BUILD_RC=!ERRORLEVEL!"
popd
if not "!BUILD_RC!"=="0" goto :fail

echo.
echo [6/8] Build govpn.exe (CLI / fallback backend, PE Subsystem=3)
pushd "%ROOT%" || goto :fail
"%GO_BIN%" build -trimpath -ldflags "-s -w" -o "%OUT%\govpn.exe" .
set "BUILD_RC=!ERRORLEVEL!"
popd
if not "!BUILD_RC!"=="0" goto :fail

copy /Y "%WINTUN_SRC%" "%OUT%\wintun.dll" >nul || goto :fail
copy /Y "%ROOT%\README-Windows.txt" "%OUT%\README-Windows.txt" >nul || goto :fail
copy /Y "%ROOT%\dist\README-Desktop.md" "%OUT%\README-Desktop.md" >nul || goto :fail

echo.
echo [7/8] Package govpn-windows-amd64.zip
"%PY_BIN%" -c "import zipfile,sys,os; z=zipfile.ZipFile(sys.argv[1],'w',zipfile.ZIP_DEFLATED,compresslevel=6); [z.write(os.path.join(sys.argv[2],n),n) for n in sys.argv[3:] if os.path.isfile(os.path.join(sys.argv[2],n))]; z.close()" "%OUT%\govpn-windows-amd64.zip" "%OUT%" govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md || goto :fail

echo.
echo [8/8] Verify artifacts and SHA256, then clean intermediates
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md govpn-windows-amd64.zip) do (
    if not exist "%OUT%\%%F" (
        echo [ERROR] Missing artifact: %OUT%\%%F
        goto :fail
    )
)
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll) do (
    echo       %%F
    certutil -hashfile "%OUT%\%%F" SHA256 | findstr /r /c:"^[0-9A-Fa-f][0-9A-Fa-f]*$" || goto :fail
)
echo       govpn-windows-amd64.zip
certutil -hashfile "%OUT%\govpn-windows-amd64.zip" SHA256 | findstr /r /c:"^[0-9A-Fa-f][0-9A-Fa-f]*$" || goto :fail

REM Remove intermediate files used for packaging; keep only the zip deliverable.
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md) do (
    del /q "%OUT%\%%F" || goto :fail
)
if not exist "%OUT%\govpn-windows-amd64.zip" (
    echo [ERROR] Missing final archive: %OUT%\govpn-windows-amd64.zip
    goto :fail
)

echo.
echo [DONE] Output directory: %OUT% (govpn-windows-amd64.zip only)
popd
endlocal
exit /b 0

:restore_syso
if "%SYSO_RESTORED%"=="1" goto :eof
if "%SYSO_EXISTED%"=="1" (
    if exist "%SYSO_BAK%" copy /Y "%SYSO_BAK%" "%SYSO%" >nul
) else (
    if exist "%SYSO%" del /q "%SYSO%" >nul
)
if exist "%SYSO_BAK%" del /q "%SYSO_BAK%" >nul
set "SYSO_RESTORED=1"
goto :eof

:restore_and_fail
call :restore_syso
goto :fail

:fail
echo [FAILED] Build aborted.
call :restore_syso
popd
endlocal
exit /b 1
