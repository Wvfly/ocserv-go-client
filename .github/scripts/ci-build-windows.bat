@echo off
REM ============================================================
REM  CI-only Windows build for GitHub Actions (NOT a local manual script)
REM
REM  Isolated from scripts/build-windows-manual.bat:
REM    - output goes to dist\ci\windows\ (never dist\manual\windows\)
REM    - downloads & verifies the official signed Wintun 0.14.1 DLL itself
REM      (wintun.dll is gitignored and absent on a fresh CI checkout)
REM    - verifies PE subsystem / icon / archive entries via ci_win_tools.py
REM
REM  Output: dist\ci\windows\govpn-windows-amd64.zip only
REM ============================================================
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

pushd "%~dp0\..\.." || exit /b 1
set "ROOT=%CD%"
set "DESKTOP=%ROOT%\desktop"
set "OUT=%ROOT%\dist\ci\windows"
set "TOOLS=%ROOT%\.github\scripts\ci_win_tools.py"
set "SYSO=%DESKTOP%\resource_windows_amd64.syso"
set "SYSO_BAK=%TEMP%\govpn_ci_syso_backup_%RANDOM%.tmp"
set "SYSO_EXISTED=0"
set "SYSO_RESTORED=1"
set "IN_DESKTOP=0"

if defined RUNNER_TEMP (
    set "WINTUN_DIR=%RUNNER_TEMP%\govpn-ci-wintun"
) else (
    set "WINTUN_DIR=%TEMP%\govpn-ci-wintun"
)

echo.
echo [CI-WIN 1/7] Environment check
set "GO_BIN="
for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO_BIN set "GO_BIN=%%G"
if defined GO_BIN (
    "%GO_BIN%" version | findstr /r /c:"go1\.26\." /c:"go1\.2[789]\." /c:"go1\.3[0-9]\." >nul
    if errorlevel 1 set "GO_BIN="
)
if not defined GO_BIN if exist "%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe" (
    set "GO_BIN=%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe"
)
if not defined GO_BIN (
    echo [ERROR] Go 1.26.x not found on PATH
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
    echo [ERROR] goversioninfo.exe not found
    goto :fail
)
echo       GVI_BIN=%GVI_BIN%

set "PY_BIN="
for /f "delims=" %%P in ('where python 2^>nul') do if not defined PY_BIN set "PY_BIN=%%P"
if not defined PY_BIN (
    echo [ERROR] python not found on PATH
    goto :fail
)
echo       PY_BIN=%PY_BIN%

for %%F in ("%DESKTOP%\icon.ico" "%DESKTOP%\scripts\versioninfo.json" "%ROOT%\README-Windows.txt" "%ROOT%\dist\README-Desktop.md" "%TOOLS%") do (
    if not exist %%~F (
        echo [ERROR] Missing required file: %%~F
        goto :fail
    )
)

echo.
echo [CI-WIN 2/7] Fetch and verify official signed Wintun 0.14.1 DLL
"%PY_BIN%" "%TOOLS%" fetch-wintun "%WINTUN_DIR%" || goto :fail
if not exist "%WINTUN_DIR%\wintun.dll" (
    echo [ERROR] Wintun DLL was not extracted
    goto :fail
)

echo.
echo [CI-WIN 3/7] Prepare CI output directory
if not exist "%OUT%" mkdir "%OUT%" || goto :fail
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md govpn-windows-amd64.zip) do (
    if exist "%OUT%\%%F" del /q "%OUT%\%%F" || goto :fail
)
copy /Y "%WINTUN_DIR%\wintun.dll" "%OUT%\wintun.dll" >nul || goto :fail
copy /Y "%ROOT%\README-Windows.txt" "%OUT%\README-Windows.txt" >nul || goto :fail
copy /Y "%ROOT%\dist\README-Desktop.md" "%OUT%\README-Desktop.md" >nul || goto :fail

echo.
echo [CI-WIN 4/7] Generate icon resource and build govpn-desktop.exe
if exist "%SYSO%" (
    set "SYSO_EXISTED=1"
    copy /Y "%SYSO%" "%SYSO_BAK%" >nul || goto :fail
    set "SYSO_RESTORED=0"
) else (
    set "SYSO_EXISTED=0"
)
pushd "%DESKTOP%" || goto :restore_and_fail
set "IN_DESKTOP=1"
"%GVI_BIN%" -64 -icon "%DESKTOP%\icon.ico" -o "resource_windows_amd64.syso" "%DESKTOP%\scripts\versioninfo.json"
set "GVI_RC=!ERRORLEVEL!"
if not "!GVI_RC!"=="0" goto :restore_and_fail
set "CGO_ENABLED=0"
set "GOOS=windows"
set "GOARCH=amd64"
"%GO_BIN%" build -trimpath -ldflags "-H windowsgui" -o "%OUT%\govpn-desktop.exe" .
set "BUILD_RC=!ERRORLEVEL!"
popd
set "IN_DESKTOP=0"
call :restore_syso
if not "!BUILD_RC!"=="0" goto :fail
if not exist "%OUT%\govpn-desktop.exe" (
    echo [ERROR] govpn-desktop.exe not produced
    goto :fail
)

echo.
echo [CI-WIN 5/7] Build govpn-ui.exe and govpn.exe
pushd "%ROOT%" || goto :fail
"%GO_BIN%" build -trimpath -ldflags "-s -w -H windowsgui" -o "%OUT%\govpn-ui.exe" . || goto :pop_and_fail
"%GO_BIN%" build -trimpath -ldflags "-s -w" -o "%OUT%\govpn.exe" . || goto :pop_and_fail
popd

echo.
echo [CI-WIN 6/7] Package govpn-windows-amd64.zip
"%PY_BIN%" -c "import zipfile,sys,os; z=zipfile.ZipFile(sys.argv[1],'w',zipfile.ZIP_DEFLATED,compresslevel=6); [z.write(os.path.join(sys.argv[2],n),n) for n in sys.argv[3:]]; z.close()" "%OUT%\govpn-windows-amd64.zip" "%OUT%" govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md || goto :fail

echo.
echo [CI-WIN 7/7] Verify archive and clean intermediates
"%PY_BIN%" "%TOOLS%" verify "%OUT%\govpn-windows-amd64.zip" "%OUT%" || goto :fail
for %%F in (govpn-desktop.exe govpn-ui.exe govpn.exe wintun.dll README-Windows.txt README-Desktop.md) do (
    del /q "%OUT%\%%F" || goto :fail
)
if not exist "%OUT%\govpn-windows-amd64.zip" (
    echo [ERROR] Missing final archive
    goto :fail
)
echo.
echo [CI-WIN DONE] %OUT%\govpn-windows-amd64.zip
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

:pop_and_fail
popd
goto :fail

:restore_and_fail
if "%IN_DESKTOP%"=="1" popd
set "IN_DESKTOP=0"
call :restore_syso
goto :fail

:fail
echo [CI-WIN FAILED] Build aborted.
call :restore_syso
popd
endlocal
exit /b 1
