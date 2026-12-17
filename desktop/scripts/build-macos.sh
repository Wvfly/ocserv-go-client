#!/usr/bin/env bash
# govpn 桌面端 macOS 打包脚本：构建壳二进制 -> 组装 .app bundle -> 可选生成 .dmg。
#
# 用法（在任意目录执行均可）：
#   bash desktop/scripts/build-macos.sh
#   GOARCHS="arm64" bash desktop/scripts/build-macos.sh        # 只构建一个架构
#   MAKE_DMG=0 bash desktop/scripts/build-macos.sh             # 不生成 dmg
#   DAEMON_BIN=/path/to/govpn bash desktop/scripts/build-macos.sh
#
# 可调环境变量：
#   GOARCHS    : 要构建的架构列表，默认 "amd64 arm64"（两个架构时用 lipo 合成 universal）
#   GO         : go 可执行文件，默认 "go"
#   BUILD_TAGS : 附加 go build 标签；纯 Go 场景可传 "purego" 并配合 CGO_ENABLED=0
#   CGO_ENABLED: 透传给 go build，默认 1（macOS 原生需要 clang/Cocoa）
#   DAEMON_BIN : 已构建好的提权后端 govpn（darwin）路径；留空则在仓库 build/ 下按架构查找
#   ICON       : icon.icns 路径；默认依次尝试 desktop/icon.icns、desktop/assets/icon.icns
#   MAKE_DMG   : 1 生成 dmg（默认），0 不生成
#
# 幂等：重复执行会先清理旧的 .app / .dmg；本期不签名、不公证，脚本不含任何 codesign / notarize 命令。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"

GO_BIN="${GO:-go}"
GOARCHS="${GOARCHS:-amd64 arm64}"
BUILD_TAGS="${BUILD_TAGS:-}"
CGO_MODE="${CGO_ENABLED:-1}"
MAKE_DMG="${MAKE_DMG:-1}"
APP_NAME="govpn-desktop"
APP_DIR="${DESKTOP_DIR}/dist/govpn-desktop.app"
DMG_PATH="${DESKTOP_DIR}/dist/govpn-desktop.dmg"
PLIST_SRC="${DESKTOP_DIR}/Info.plist"
ICON_SRC="${ICON:-}"

echo "[1/6] 环境检查"
if ! command -v "${GO_BIN}" >/dev/null 2>&1; then
  echo "[错误] 未找到 go（${GO_BIN}）。请先安装 Go 1.26.0+。" >&2
  exit 1
fi
if [ ! -f "${PLIST_SRC}" ]; then
  echo "[错误] 未找到 Info.plist：${PLIST_SRC}" >&2
  exit 1
fi
GO_VERSION_OUTPUT="$(${GO_BIN} version)"
echo "      ${GO_VERSION_OUTPUT}"
echo "      架构列表: ${GOARCHS}"

# 图标缺失不是致命错误：给出友好提示后继续，系统会自动使用默认图标。
if [ -z "${ICON_SRC}" ]; then
  for candidate in "${DESKTOP_DIR}/icon.icns" "${DESKTOP_DIR}/assets/icon.icns"; do
    if [ -f "${candidate}" ]; then
      ICON_SRC="${candidate}"
      break
    fi
  done
fi
if [ -n "${ICON_SRC}" ] && [ -f "${ICON_SRC}" ]; then
  echo "      图标: ${ICON_SRC}"
else
  echo "[提示] 未找到 icon.icns（已尝试 desktop/icon.icns 与 desktop/assets/icon.icns）；" >&2
  echo "       本次构建将继续，但 .app 会使用系统默认图标。若需自定义图标，请用 ICON=/path/to/icon.icns 指定。" >&2
  ICON_SRC=""
fi

echo "[2/6] 构建壳二进制（CGO_ENABLED=${CGO_MODE}，tags='${BUILD_TAGS}'）"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/govpn-macos-build.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

BUILT_BINS=""
for arch in ${GOARCHS}; do
  bin="${WORK_DIR}/${APP_NAME}-${arch}"
  echo "      -> ${APP_NAME} (darwin/${arch})"
  build_env=("CGO_ENABLED=${CGO_MODE}" "GOOS=darwin" "GOARCH=${arch}")
  build_args=("build" "-o" "${bin}")
  if [ -n "${BUILD_TAGS}" ]; then
    build_args+=("-tags" "${BUILD_TAGS}")
  fi
  build_args+=(".")
  (cd "${DESKTOP_DIR}" && env "${build_env[@]}" "${GO_BIN}" "${build_args[@]}")
  BUILT_BINS="${BUILT_BINS} ${bin}"
done

# 组装最终可执行文件：单架构直接拷贝，多架构用 lipo 合成 universal。
FINAL_BIN="${WORK_DIR}/${APP_NAME}"
arch_count=$(echo "${GOARCHS}" | wc -w | tr -d ' ')
if [ "${arch_count}" -gt 1 ]; then
  if ! command -v lipo >/dev/null 2>&1; then
    echo "[错误] 多架构合并需要 lipo（Xcode Command Line Tools）。可改用 GOARCHS=arm64 单架构构建。" >&2
    exit 1
  fi
  lipo_args=(-create -output "${FINAL_BIN}")
  for bin in ${BUILT_BINS}; do
    lipo_args+=("${bin}")
  done
  echo "      合并 universal 二进制: ${GOARCHS}"
  lipo "${lipo_args[@]}"
else
  cp ${BUILT_BINS} "${FINAL_BIN}"
fi
chmod +x "${FINAL_BIN}"

echo "[3/6] 创建 .app bundle 目录结构（幂等清理旧产物）"
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
cp "${FINAL_BIN}" "${APP_DIR}/Contents/MacOS/${APP_NAME}"
cp "${PLIST_SRC}" "${APP_DIR}/Contents/Info.plist"

echo "[4/6] 拷贝图标"
if [ -n "${ICON_SRC}" ]; then
  cp "${ICON_SRC}" "${APP_DIR}/Contents/Resources/icon.icns"
  echo "      已拷贝 icon.icns"
else
  echo "      跳过（本期允许无自定义图标）"
fi

echo "[5/6] 拷贝提权后端 govpn（壳默认从同目录查找，须与壳同放 Contents/MacOS）"
daemon_copied=0
for arch in ${GOARCHS}; do
  candidate="${DAEMON_BIN:-${REPO_DIR}/build/govpn-darwin-${arch}}"
  if [ -f "${candidate}" ]; then
    cp "${candidate}" "${APP_DIR}/Contents/MacOS/govpn"
    chmod +x "${APP_DIR}/Contents/MacOS/govpn"
    echo "      已拷贝后端: ${candidate}"
    daemon_copied=1
    break
  fi
done
if [ "${daemon_copied}" -eq 0 ]; then
  echo "[提示] 未在 build/ 下找到 govpn-darwin-*；.app 内暂不含提权后端。" >&2
  echo "       运行时可用 GOVPN_DAEMON_EXE 指定，或用 DAEMON_BIN=/path/to/govpn 重新执行本脚本。" >&2
fi

echo "[6/6] 完成"
echo "      .app: ${APP_DIR}"
if [ "${MAKE_DMG}" = "1" ]; then
  if command -v hdiutil >/dev/null 2>&1; then
    mkdir -p "${DESKTOP_DIR}/dist"
    rm -f "${DMG_PATH}"
    hdiutil create -volname "govpn 桌面端" -srcfolder "${APP_DIR}" -ov -format UDZO "${DMG_PATH}" >/dev/null
    echo "      dmg : ${DMG_PATH}"
  else
    echo "[提示] 未找到 hdiutil，跳过 dmg 生成；.app 已就绪。" >&2
  fi
else
  echo "      dmg : 已按 MAKE_DMG=0 跳过"
fi
echo "[完成] 本期未签名：首次运行请用 xattr -d com.apple.quarantine <app> 或右键打开。"
