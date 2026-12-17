#!/usr/bin/env bash
# govpn Windows 构建脚本：桌面壳 + 无控制台提权后端。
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

echo "[1/4] 环境检查"
if ! command -v "${GO_BIN}" >/dev/null 2>&1; then
  echo "[错误] 未找到 go（${GO_BIN}）。请安装 Go 1.26.0+ 或用 GO=/path/to/go 指定。" >&2
  exit 1
fi
"${GO_BIN}" version

mkdir -p "$(dirname "${OUT_PATH}")" "$(dirname "${DAEMON_OUT}")"

echo "[2/4] 构建 Windows GUI 子系统桌面壳"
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

echo "[3/4] 构建 GUI 子系统提权后端 govpn-ui.exe"
# govpn-ui.exe 与主 module 的 govpn.exe 完全同源，仅链接参数多一个 -H windowsgui：
# PE Subsystem=2，ShellExecuteW(runas) 提权拉起时 Windows 不分配 conhost 窗口，
# 消除“UAC 确认后终端一闪而过”。主 module 无 cgo 依赖，无需 TAGS。
daemon_args=("build" "-trimpath" "-ldflags" "${linker_flags}" "-o" "${DAEMON_OUT}" ".")
(cd "${ROOT_DIR}" && GOOS=windows GOARCH="${GOARCH_VAL}" CGO_ENABLED=0 "${GO_BIN}" "${daemon_args[@]}")

echo "[4/4] 完成"
echo "      shell   : ${OUT_PATH}"
echo "      daemon  : ${DAEMON_OUT}（PE Subsystem=2，-H windowsgui，提权零闪烁）"
echo "      交付包须将 govpn-ui.exe 与 govpn-desktop.exe 放在同一目录；"
echo "      govpn.exe（CUI，CLI 调试回退）与 wintun.dll 也需同目录。壳会优先选 govpn-ui.exe。"
