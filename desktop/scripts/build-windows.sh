#!/usr/bin/env bash
# govpn Windows 构建脚本：高清图标资源 + 桌面壳 + 无控制台提权后端。
# 交付包需同时包含 govpn-desktop.exe、govpn-ui.exe、govpn.exe（CLI 回退）与 wintun.dll。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

GO_BIN="${GO:-go}"
GOARCH_VAL="${GOARCH:-amd64}"
TAGS_VAL="${TAGS:-}"
OUT_PATH="${OUT:-${DESKTOP_DIR}/bin/govpn-desktop.exe}"
DAEMON_OUT="${DAEMON_OUT:-$(dirname "${OUT_PATH}")/govpn-ui.exe}"
EXTRA_LDFLAGS="${EXTRA_LDFLAGS:-}"
ICON_ICO="${ICON_ICO:-${DESKTOP_DIR}/icon.ico}"

# 用户偏好（2026-12-23 确认）：只有桌面启动程序 govpn-desktop.exe 带高清程序图标；
# 主 module 的 CLI/提权后端 exe（govpn.exe、govpn-ui.exe）一律不带程序图标。
# 因此 .syso 只放在 desktop/ 目录，绝不复制到仓库根。
# Windows Git Bash 下把 POSIX 路径转成 goversioninfo.exe（原生 PE）可识别的形式。
to_native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$1"
  else
    printf '%s' "$1"
  fi
}

echo "[1/5] 环境检查"
if ! command -v "${GO_BIN}" >/dev/null 2>&1; then
  echo "[错误] 未找到 go（${GO_BIN}）。请安装 Go 1.26.0+ 或用 GO=/path/to/go 指定。" >&2
  exit 1
fi
"${GO_BIN}" version

GVI_BIN="${GOVERSIONINFO:-goversioninfo}"
if ! command -v "${GVI_BIN}" >/dev/null 2>&1; then
  for candidate in "/c/Users/wuweigang/go/bin/goversioninfo.exe" \
                   "C:/Users/wuweigang/go/bin/goversioninfo.exe" \
                   "${HOME}/go/bin/goversioninfo.exe"; do
    if [ -f "${candidate}" ]; then
      GVI_BIN="${candidate}"
      break
    fi
  done
fi
if ! command -v "${GVI_BIN}" >/dev/null 2>&1 && [ ! -f "${GVI_BIN}" ]; then
  echo "[错误] 未找到 goversioninfo。请用 GOVERSIONINFO=/path/to/goversioninfo[.exe] 指定，" >&2
  echo "       或先用 Go 1.26.7 执行 go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0。" >&2
  exit 1
fi

if [ ! -f "${ICON_ICO}" ]; then
  echo "[错误] 缺少高清启动图标：${ICON_ICO}" >&2
  echo "       请先在 desktop/ 目录执行：GOTOOLCHAIN=go1.26.7 go run ./cmd/genicons" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT_PATH}")" "$(dirname "${DAEMON_OUT}")"

echo "[2/5] 生成 Windows 图标资源（goversioninfo -> .syso，仅桌面壳使用）"
# Go 链接器会自动链接 main 包目录下匹配 GOOS/GOARCH 后缀的 .syso：
#   - desktop/resource_windows_<arch>.syso  -> govpn-desktop.exe（带高清图标）
#   - 仓库根不放置 .syso                     -> govpn.exe / govpn-ui.exe 不带程序图标
# 带架构后缀可避免 darwin/linux 构建误链 Windows COFF 资源。
SYSO_NAME="resource_windows_${GOARCH_VAL}.syso"
gvi_arch_flags=()
case "${GOARCH_VAL}" in
  386)   gvi_arch_flags=() ;;
  amd64) gvi_arch_flags=(-64) ;;
  arm64) gvi_arch_flags=(-64 -arm) ;;
  *)
    echo "[错误] 暂不支持的 GOARCH=${GOARCH_VAL}（可用 386/amd64/arm64）" >&2
    exit 1
    ;;
esac
# 精确清理旧的 .syso（仓库根残留会导致 CLI exe 误链图标），单文件删除避免批量保护。
if [ -f "${DESKTOP_DIR}/${SYSO_NAME}" ]; then
  rm -f "${DESKTOP_DIR}/${SYSO_NAME}"
fi
if [ -f "${ROOT_DIR}/${SYSO_NAME}" ]; then
  rm -f "${ROOT_DIR}/${SYSO_NAME}"
fi
(
  cd "${DESKTOP_DIR}"
  "${GVI_BIN}" "${gvi_arch_flags[@]}" \
    -icon "$(to_native_path "${ICON_ICO}")" \
    -o "${SYSO_NAME}" \
    "$(to_native_path "${SCRIPT_DIR}/versioninfo.json")"
)
if [ ! -f "${DESKTOP_DIR}/${SYSO_NAME}" ]; then
  echo "[错误] goversioninfo 未生成 ${DESKTOP_DIR}/${SYSO_NAME}" >&2
  exit 1
fi
echo "      图标: ${ICON_ICO}"
echo "      资源: desktop/${SYSO_NAME}（仅桌面壳；CLI/提权后端 exe 不带图标）"

echo "[3/5] 构建 Windows GUI 子系统桌面壳"
build_args=("build" "-trimpath")
if [ -n "${TAGS_VAL}" ]; then
  build_args+=("-tags" "${TAGS_VAL}")
fi
linker_flags="-H windowsgui"
if [ -n "${EXTRA_LDFLAGS}" ]; then
  linker_flags="${linker_flags} ${EXTRA_LDFLAGS}"
fi
build_args+=("-ldflags" "${linker_flags}")
build_args+=("-o" "${OUT_PATH}" ".")

(cd "${DESKTOP_DIR}" && GOOS=windows GOARCH="${GOARCH_VAL}" CGO_ENABLED=0 "${GO_BIN}" "${build_args[@]}")

echo "[4/5] 构建 GUI 子系统提权后端 govpn-ui.exe（不带程序图标）"
# govpn-ui.exe 与主 module 的 govpn.exe 完全同源，仅链接参数多一个 -H windowsgui：
# PE Subsystem=2，ShellExecuteW(runas) 提权拉起时 Windows 不分配 conhost 窗口，
# 消除“UAC 确认后终端一闪而过”。主 module 无 cgo 依赖，无需 TAGS；
# 仓库根无 .syso，故 govpn-ui.exe 与 govpn.exe 均不带程序图标，仅桌面壳带图标。
daemon_args=("build" "-trimpath" "-ldflags" "${linker_flags}" "-o" "${DAEMON_OUT}" ".")
(cd "${ROOT_DIR}" && GOOS=windows GOARCH="${GOARCH_VAL}" CGO_ENABLED=0 "${GO_BIN}" "${daemon_args[@]}")

echo "[5/5] 完成"
echo "      shell   : ${OUT_PATH}"
echo "      daemon  : ${DAEMON_OUT}（PE Subsystem=2，-H windowsgui，提权零闪烁）"
echo "      交付包须将 govpn-ui.exe 与 govpn-desktop.exe 放在同一目录；"
echo "      govpn.exe（CUI，CLI 调试回退）与 wintun.dll 也需同目录。壳会优先选 govpn-ui.exe。"
