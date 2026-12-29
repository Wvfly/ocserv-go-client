@echo off
REM ============================================================
REM  govpn macOS manual one-click build (100% pure cmd, NO Git Bash)
REM
REM  Output: dist\manual\macos\
REM    - govpn-desktop-macos-arm64.zip          macOS 11+ Apple Silicon
REM    - govpn-desktop-macos-amd64.zip          macOS 11+ Intel
REM    - govpn-desktop-legacy-macos-amd64.zip   macOS 10.13+ Intel
REM
REM  Standard builds: Go 1.26.7 + purego + CGO_ENABLED=0.
REM  Legacy build: Go 1.22.5 + 3 source patches + go.mod downgrade,
REM  reproduced entirely with cmd + python + go (no bash, no make,
REM  no desktop\scripts\build-macos-legacy.sh).
REM
REM  This script is additive: it does NOT modify any existing source
REM  file or build script.
REM
REM  Usage: double-click this .bat, or run from any directory:
REM         "C:\...\ocserv-go-client\scripts\build-macos-purecmd.bat"
REM ============================================================
chcp 65001 >nul
setlocal EnableExtensions EnableDelayedExpansion

pushd "%~dp0.." || exit /b 1
set "ROOT=%CD%"
set "DESKTOP=%ROOT%\desktop"
set "OUT=%ROOT%\dist\manual\macos"
set "WORK=%TEMP%\govpn-macos-purecmd-%RANDOM%"
set "WAILS_VERSION=v3.1.0"
set "PUREGO_VERSION=v0.10.1"

echo.
echo [1/8] Environment check
set "GO126=%USERPROFILE%\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.7.windows-amd64\bin\go.exe"
if not exist "%GO126%" (
    set "GO126="
    for /f "delims=" %%G in ('where go 2^>nul') do if not defined GO126 set "GO126=%%G"
)
if not defined GO126 (
    echo [ERROR] Go 1.26.x not found.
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
    goto :fail
)
echo       GO122=%GO122%
"%GO122%" version || goto :fail

set "PY_BIN="
for /f "delims=" %%P in ('where python 2^>nul') do if not defined PY_BIN set "PY_BIN=%%P"
if not defined PY_BIN (
    echo [ERROR] python not found on PATH - required for copy/patch/zip/verify.
    goto :fail
)
echo       PY_BIN=%PY_BIN%

for %%F in (Info.plist Info-legacy.plist icon.icns README.md README-legacy.txt) do (
    if not exist "%DESKTOP%\%%F" (
        echo [ERROR] Missing required file: %DESKTOP%\%%F
        goto :fail
    )
)
for %%F in (request_tracker.go assetserver.go objc_block_darwin.go) do (
    if not exist "%DESKTOP%\patches\%%F" (
        echo [ERROR] Missing patch file: %DESKTOP%\patches\%%F
        goto :fail
    )
)

for /f "delims=" %%M in ('"%GO122%" env GOMODCACHE') do set "GOMODCACHE=%%M"
set "WAILS_SRC=%GOMODCACHE%\github.com\wailsapp\wails\v3@%WAILS_VERSION%"
set "PUREGO_SRC=%GOMODCACHE%\github.com\ebitengine\purego@%PUREGO_VERSION%"
if not exist "%WAILS_SRC%\go.mod" (
    echo [ERROR] Missing Wails source in module cache: %WAILS_SRC%
    goto :fail
)
if not exist "%PUREGO_SRC%\go.mod" (
    echo [ERROR] Missing purego source in module cache: %PUREGO_SRC%
    goto :fail
)
echo       WAILS_SRC=%WAILS_SRC%
echo       PUREGO_SRC=%PUREGO_SRC%

echo.
echo [2/8] Prepare output and temporary workspace
if not exist "%OUT%" mkdir "%OUT%" || goto :fail
for %%F in (govpn-desktop-macos-arm64.zip govpn-desktop-macos-amd64.zip govpn-desktop-legacy-macos-amd64.zip) do (
    if exist "%OUT%\%%F" del /q "%OUT%\%%F" || goto :fail
)
mkdir "%WORK%\stage" "%WORK%\legacy\desktop" "%WORK%\legacy\main" "%WORK%\legacy\wails" "%WORK%\legacy\purego" || goto :fail

echo.
echo [3/8] Build standard macOS bundles (arm64 + amd64, Go 1.26.7, purego, no cgo)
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
echo [4/8] Legacy: copy sources and apply 3 patches (Go 1.22.5, no bash)
set "LEG=%WORK%\legacy"
set "BUILD_DIR=%LEG%\desktop"
set "MAIN_DIR=%LEG%\main"
set "WAILS_DIR=%LEG%\wails"
set "PUREGO_DIR=%LEG%\purego"

REM Python helpers are hex-encoded so cmd never mangles quotes or newlines.
set "PY_LEG_FILTER=696D706F7274206F732C2073687574696C2C207379730A7372632C20647374203D207379732E617267765B313A335D0A4558434C203D207B272E676974272C202764697374272C20276275696C64272C20276465736B746F70272C202762696E272C202764656C6976657261626C6573272C20275F7665726966795F746D70272C20276E6F64655F6D6F64756C6573272C20272E776F726B6275646479277D0A6465662069676E6F726528642C206E616D6573293A0A202020206966206F732E706174682E6E6F726D63617365286F732E706174682E6E6F726D706174682864292920213D206F732E706174682E6E6F726D63617365286F732E706174682E6E6F726D706174682873726329293A0A202020202020202072657475726E205B5D0A2020202072657475726E205B7820666F72207820696E206E616D6573206966207820696E204558434C206F7220782E656E64737769746828272E6578652729206F7220782E656E64737769746828272E7379736F2729206F722078203D3D2027676F76706E27206F7220782E737461727473776974682827676F76706E2D6465736B746F702D64617277696E2D27295D0A73687574696C2E636F707974726565287372632C206473742C2069676E6F72653D69676E6F72652C20646972735F65786973745F6F6B3D54727565290A"
set "PY_COPY_SRC=696D706F7274206F732C2073687574696C2C207379730A73687574696C2E636F707974726565287379732E617267765B315D2C207379732E617267765B325D2C20646972735F65786973745F6F6B3D547275652C20636F70795F66756E6374696F6E3D73687574696C2E636F707966696C65290A666F7220726F6F742C20646972732C2066696C657320696E206F732E77616C6B287379732E617267765B325D293A0A20202020666F72206620696E2066696C65733A0A20202020202020206F732E63686D6F64286F732E706174682E6A6F696E28726F6F742C2066292C20306F363636290A"
set "PY_CHECK_MACHO=696D706F7274207374727563742C207379730A64617461203D206F70656E287379732E617267765B315D2C2027726227292E7265616428290A6F6B203D20646174615B3A345D203D3D206279746573285B3230372C203235302C203233372C203235345D290A6D696E6F73203D20273F270A6F6666203D2033320A666F72205F20696E2072616E6765287374727563742E756E7061636B5F66726F6D28273C49272C20646174612C203136295B305D293A0A20202020636D642C2073697A65203D207374727563742E756E7061636B5F66726F6D28273C4949272C20646174612C206F6666290A20202020696620636D64203D3D2035303A0A202020202020202076203D207374727563742E756E7061636B5F66726F6D28273C49272C20646174612C206F6666202B203132295B305D0A20202020202020206D696E6F73203D202725642E25642E2564272025202876203E3E2031362C202876203E3E2038292026203235352C2076202620323535290A2020202020202020627265616B0A202020206F6666202B3D2073697A650A73796D203D20646174612E636F756E742862275365635472757374436F70794365727469666963617465436861696E27290A7072696E74282720202020202027202B207379732E617267765B325D202B2027206D696E6F733D27202B206D696E6F73202B20272053656354727573743D27202B207374722873796D29290A7379732E657869742830206966206F6B20616E64206D696E6F73203D3D202731302E31332E302720616E642073796D203D3D203020656C73652031290A"
set "PY_VERIFY_ZIP=696D706F7274207A697066696C652C207374727563742C207379730A666F72207020696E207379732E617267765B313A5D3A0A202020207A203D207A697066696C652E5A697046696C652870290A20202020666F72206E20696E20736F72746564287A2E6E616D656C6973742829293A0A20202020202020206966206E2E656E64737769746828272F4D61634F532F676F76706E2729206F72206E2E656E64737769746828272F4D61634F532F676F76706E2D6465736B746F7027293A0A20202020202020202020202064203D207A2E72656164286E290A2020202020202020202020206D696E6F73203D20273F270A2020202020202020202020206F6666203D2033320A202020202020202020202020666F72205F20696E2072616E6765287374727563742E756E7061636B5F66726F6D28273C49272C20642C203136295B305D293A0A20202020202020202020202020202020636D642C2073697A65203D207374727563742E756E7061636B5F66726F6D28273C4949272C20642C206F6666290A20202020202020202020202020202020696620636D64203D3D2035303A0A202020202020202020202020202020202020202076203D207374727563742E756E7061636B5F66726F6D28273C49272C20642C206F6666202B203132295B305D0A20202020202020202020202020202020202020206D696E6F73203D202725642E25642E2564272025202876203E3E2031362C202876203E3E2038292026203235352C2076202620323535290A2020202020202020202020202020202020202020627265616B0A202020202020202020202020202020206F6666202B3D2073697A650A2020202020202020202020207072696E74282720202020202027202B20702E73706C69742863687228393229295B2D315D202B2027203A3A2027202B206E2E73706C697428272F27295B2D315D202B2027206D696E6F733D27202B206D696E6F73202B20272053656354727573743D27202B2073747228642E636F756E742862275365635472757374436F70794365727469666963617465436861696E272929202B202720747261704855503D27202B2073747228642E636F756E74286227747261702027202B206279746573285B33392C2033395D29202B206227204855503B20272929202B2027206E6F6875703D27202B2073747228642E636F756E742862276E6F68757020272929290A"

"%PY_BIN%" -c "exec(bytes.fromhex('%PY_LEG_FILTER%').decode('utf-8'))" "%DESKTOP%" "%BUILD_DIR%" || goto :fail
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_LEG_FILTER%').decode('utf-8'))" "%ROOT%" "%MAIN_DIR%" || goto :fail
if not exist "%BUILD_DIR%\go.mod" goto :fail
if not exist "%MAIN_DIR%\go.mod" goto :fail

"%PY_BIN%" -c "exec(bytes.fromhex('%PY_COPY_SRC%').decode('utf-8'))" "%WAILS_SRC%" "%WAILS_DIR%" || goto :fail
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_COPY_SRC%').decode('utf-8'))" "%PUREGO_SRC%" "%PUREGO_DIR%" || goto :fail

copy /Y "%DESKTOP%\patches\request_tracker.go" "%WAILS_DIR%\internal\assetserver\webview\request_tracker.go" >nul || goto :fail
copy /Y "%DESKTOP%\patches\assetserver.go" "%WAILS_DIR%\internal\assetserver\assetserver.go" >nul || goto :fail
copy /Y "%DESKTOP%\patches\objc_block_darwin.go" "%PUREGO_DIR%\objc\objc_block_darwin.go" >nul || goto :fail

"%PY_BIN%" -c "import hashlib,sys; a=hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest(); b=hashlib.sha256(open(sys.argv[2],'rb').read()).hexdigest(); print('      patch sha256='+b); sys.exit(0 if a==b else 1)" "%DESKTOP%\patches\objc_block_darwin.go" "%PUREGO_DIR%\objc\objc_block_darwin.go" || goto :fail

set "WAILS_DIR_GO=%WAILS_DIR:\=/%"
set "PUREGO_DIR_GO=%PUREGO_DIR:\=/%"
set "MAIN_DIR_GO=%MAIN_DIR:\=/%"

echo       Legacy: downgrade go.mod and apply local replaces
set "GOTOOLCHAIN=local"
pushd "%WAILS_DIR%" || goto :fail
"%GO122%" mod edit -go=1.22.0 -toolchain=none -require=github.com/ebitengine/purego@%PUREGO_VERSION% -require=golang.org/x/sys@v0.30.0 -require=golang.org/x/term@v0.27.0 -require=golang.org/x/tools@v0.26.0 -require=golang.org/x/mod@v0.19.0 -require=golang.org/x/net@v0.30.0 -require=golang.org/x/text@v0.16.0 -require=github.com/coder/websocket@v1.8.12 -replace=github.com/ebitengine/purego=%PUREGO_DIR_GO%
set "RC=!ERRORLEVEL!"
popd
if not "!RC!"=="0" goto :fail

pushd "%BUILD_DIR%" || goto :fail
"%GO122%" mod edit -go=1.22.0 -toolchain=none -require=github.com/ebitengine/purego@%PUREGO_VERSION% -require=golang.org/x/sys@v0.30.0 -require=golang.org/x/term@v0.27.0 -require=github.com/coder/websocket@v1.8.12 -replace=github.com/wailsapp/wails/v3=%WAILS_DIR_GO% -replace=github.com/ebitengine/purego=%PUREGO_DIR_GO% -replace=github.com/govpn/ocserv-go-client=%MAIN_DIR_GO%
set "RC=!ERRORLEVEL!"
popd
if not "!RC!"=="0" goto :fail

"%PY_BIN%" -c "import sys; rep='replace github.com/ebitengine/purego => '+sys.argv[3]; bad=[p for p in sys.argv[1:3] if rep not in open(p,encoding='utf-8').read()]; print('      replace check:', 'OK' if not bad else 'FAILED'); sys.exit(1 if bad else 0)" "%WAILS_DIR%\go.mod" "%BUILD_DIR%\go.mod" "%PUREGO_DIR_GO%" || goto :fail

echo.
echo [5/8] Legacy: compile govpn-desktop and govpn (darwin/amd64, Go 1.22.5, no cgo)
set "GOFLAGS=-mod=mod"
set "GOOS=darwin"
set "GOARCH=amd64"
set "CGO_ENABLED=0"
pushd "%BUILD_DIR%" || goto :fail
"%GO122%" build -tags purego -o "%LEG%\govpn-desktop-legacy" .
set "RC=!ERRORLEVEL!"
popd
if not "!RC!"=="0" goto :fail
if not exist "%LEG%\govpn-desktop-legacy" goto :fail

pushd "%MAIN_DIR%" || goto :fail
"%GO122%" build -trimpath -o "%LEG%\govpn-legacy" .
set "RC=!ERRORLEVEL!"
popd
if not "!RC!"=="0" goto :fail
if not exist "%LEG%\govpn-legacy" goto :fail

"%PY_BIN%" -c "import subprocess,sys; info=subprocess.check_output([sys.argv[1],'version','-m',sys.argv[2]],text=True,errors='replace'); lines=info.splitlines(); ok=any('=>' in lines[i] and 'purego' in lines[i-1] for i in range(1,len(lines))); print('      purego patch in buildinfo:',ok); sys.exit(0 if ok else 1)" "%GO122%" "%LEG%\govpn-desktop-legacy" || goto :fail

echo.
echo [6/8] Legacy: verify Mach-O minos=10.13.0 and SecTrustCopyCertificateChain=0
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_CHECK_MACHO%').decode('utf-8'))" "%LEG%\govpn-desktop-legacy" "govpn-desktop" || goto :fail
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_CHECK_MACHO%').decode('utf-8'))" "%LEG%\govpn-legacy" "govpn" || goto :fail

echo.
echo [7/8] Legacy: assemble .app and package zip
set "APPLEG=%LEG%\zipstage\govpn-desktop-legacy.app"
mkdir "%APPLEG%\Contents\MacOS" "%APPLEG%\Contents\Resources" || goto :fail
copy /Y "%LEG%\govpn-desktop-legacy" "%APPLEG%\Contents\MacOS\govpn-desktop" >nul || goto :fail
copy /Y "%LEG%\govpn-legacy" "%APPLEG%\Contents\MacOS\govpn" >nul || goto :fail
copy /Y "%DESKTOP%\Info-legacy.plist" "%APPLEG%\Contents\Info.plist" >nul || goto :fail
copy /Y "%DESKTOP%\icon.icns" "%APPLEG%\Contents\Resources\icon.icns" >nul || goto :fail
copy /Y "%DESKTOP%\README-legacy.txt" "%LEG%\zipstage\README-legacy.txt" >nul || goto :fail
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_CHECK_MACHO%').decode('utf-8'))" "%APPLEG%\Contents\MacOS\govpn" "app/Contents/MacOS/govpn" || goto :fail
"%PY_BIN%" -c "import zipfile,os,sys; z=zipfile.ZipFile(sys.argv[1],'w',zipfile.ZIP_DEFLATED,compresslevel=6); [z.write(os.path.join(r,f),os.path.relpath(os.path.join(r,f),sys.argv[2]).replace(os.sep,'/')) for r,d,fs in os.walk(sys.argv[2]) for f in fs]; z.close()" "%OUT%\govpn-desktop-legacy-macos-amd64.zip" "%LEG%\zipstage" || goto :fail

echo.
echo [8/8] Verify all zips and SHA256
"%PY_BIN%" -c "exec(bytes.fromhex('%PY_VERIFY_ZIP%').decode('utf-8'))" "%OUT%\govpn-desktop-macos-arm64.zip" "%OUT%\govpn-desktop-macos-amd64.zip" "%OUT%\govpn-desktop-legacy-macos-amd64.zip" || goto :fail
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
