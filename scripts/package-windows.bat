@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion
rem ============================================================
rem govpn Windows 打包脚本
rem 交付形态：govpn.exe + govpn-ui.exe + 官方签名 wintun.dll + 运行说明
rem           （本脚本是主 module 的 CLI 包；免窗提权后端 govpn-ui.exe 一并收录，供桌面端部署使用）
rem 用法：
rem   1) make build-windows          （产出 govpn.exe 与 govpn-ui.exe）
rem   2) 从 https://www.wintun.net/ 下载官方 0.14.1 签名 ZIP，
rem      解压取 bin\amd64\wintun.dll 放到项目根目录
rem   3) make package-windows        （产出 dist\govpn-windows-amd64.zip）
rem ============================================================

cd /d "%~dp0.."

if not exist "govpn.exe" (
  echo [错误] 未找到 govpn.exe，请先执行: make build-windows
  exit /b 1
)
if not exist "govpn-ui.exe" (
  echo [错误] 未找到 govpn-ui.exe，请先执行: make build-windows
  exit /b 1
)
if not exist "wintun.dll" (
  echo [错误] 未找到 wintun.dll。
  echo         请从 https://www.wintun.net/ 下载官方 0.14.1 签名 ZIP，
  echo         解压后把 bin\amd64\wintun.dll 放到项目根目录。
  exit /b 1
)
if not exist "README-Windows.txt" (
  echo [错误] 未找到 README-Windows.txt，交付包必须包含运行说明。
  exit /b 1
)

echo [信息] wintun.dll 的 SHA256（请与官网公布值核对）：
certutil -hashfile "wintun.dll" SHA256

if not exist "dist" mkdir "dist"
copy /Y "govpn.exe" "dist\" >nul
copy /Y "govpn-ui.exe" "dist\" >nul
copy /Y "wintun.dll" "dist\" >nul
copy /Y "README-Windows.txt" "dist\" >nul

powershell -NoProfile -ExecutionPolicy Bypass -Command "Compress-Archive -Path 'dist\govpn.exe','dist\govpn-ui.exe','dist\wintun.dll','dist\README-Windows.txt' -DestinationPath 'dist\govpn-windows-amd64.zip' -Force"
if errorlevel 1 (
  echo [错误] 打包 zip 失败，请确认 PowerShell 可用。
  exit /b 1
)

echo [完成] 已生成 dist\govpn-windows-amd64.zip
exit /b 0
