#!/usr/bin/env bash
# govpn 桌面端 macOS 10.13 老系统兼容构建脚本（Intel/amd64，单架构）。
#
# 为什么单独构建：
#   1) Go 1.25+ / 1.26 的链接器把 Mach-O 的 LC_BUILD_VERSION minos 硬编码为 12.0，
#      macOS 10.13 直接报 "built for Mac OS X 12.0" 而拒绝启动；
#   2) Go 1.25+ 标准库 crypto/x509 引用了 10.15 才有的
#      _SecTrustCopyCertificateChain，10.13 上报 dyld: Symbol not found。
#   实测配方：Go 1.22.5（minos=amd64 10.13.0，且不含该符号）+ purego 无 cgo
#   交叉编译 Wails v3 桌面壳；在 Windows 上即可完成，无需 macOS 主机。
#
#   注意：.app 内除了桌面壳 govpn-desktop，还有一份同目录的提权后端 govpn
#   （ui-daemon 子命令）。两者都必须用 Go 1.22.5 编译：若后端误用 Go 1.26
#   标准版，10.13 上点登录会报 `dyld: Symbol not found:
#   _SecTrustCopyCertificateChain`，桌面壳日志则表现为「管理后端尚未就绪」。
#   因此本脚本第 5 步同时用 GO_LEGACY 编译桌面壳与提权后端，第 6/7 步对两者
#   都做 Mach-O 自检；绝不再静默回落到 build/govpn-darwin-amd64 标准后端。
#
#   Wails v3.1.0 是为 Go 1.26 编写的，仅 patch 两个 .go 文件不够：其 go.mod
#   声明 `go 1.26.0` + `toolchain go1.26.10`，并要求 purego v0.11.1 /
#   x/sys v0.48.0 / x/term v0.46.0 / x/tools v0.49.0（均为 go>=1.25），
#   Go 1.22.5 会直接报 "module ... requires go >= 1.26.0"。
#   因此脚本还会把临时 Wails 副本的 go.mod 降到 go 1.22.0、删掉 toolchain 行，
#   并对以下依赖做 Go 1.22 兼容版本的等价降级：
#     purego v0.10.1、x/sys v0.30.0、x/term v0.27.0（链接进产物的运行期依赖）
#     x/tools v0.26.0、x/mod v0.19.0、x/net v0.30.0、x/text v0.16.0
#       （仅构建期/CLI 代码生成与传递依赖，不链入 govpn-desktop；
#         版本取本机 module cache 已有的 1.22 兼容版，便于离线复现）
#     coder/websocket v1.8.12（Wails pkg/application 的传递依赖；v1.8.14 要求
#       go>=1.23，Go 1.22.5 会拒绝，故降到 go 1.19 兼容的 v1.8.12）
#   这 4 个构建期依赖的版本号与另一份验证配方（x/tools v0.28.0 / x/mod v0.22.0 /
#   x/net v0.33.0 / x/text v0.21.0）不同，但同为 Go 1.22 兼容的等价降级集，
#   不影响交付二进制。如果照抄只改两个 .go 文件的“精简配方”，会在这一步失败。
#   第三处 patch（运行时 SIGSEGV 修复）：purego v0.10.1 的
#   objc/objc_block_darwin.go 把 blockDescriptor 的 copy helper 槽（offset 16）
#   留空为 0，却用 blockHasCopyDispose flag 声明了 copy/dispose 存在。
#   macOS <=10.14 的 libclosure 在 _Block_copy 里无条件调用
#   (*desc->copy)(dst, src) 且无 NULL 检查 → 10.13 上跳 0x0 SIGSEGV；
#   10.15+（libclosure-79）才有 NULL 检查，所以新系统不复现。
#   补丁给该槽注册 no-op callback；绝不只清 blockHasCopyDispose flag
#   （会让 signature 槽错位并造成 block 缓存泄漏）。
#
#   另外 desktop 自身临时 go.mod 也做 go/toolchain 与 purego/x/sys/x/term 降级，
#   并 replace 到本地 patched Wails 与 patched purego；仓库原始 go.mod / go.sum
#   与所有业务 .go 源码始终不动。
#
# 用法（在任意目录执行均可，Windows Git Bash / macOS / Linux 均可）：
#   bash desktop/scripts/build-macos-legacy.sh
#   GO_LEGACY=/path/to/go1.22.5/bin/go bash desktop/scripts/build-macos-legacy.sh
#   DAEMON_BIN=/path/to/govpn bash desktop/scripts/build-macos-legacy.sh
#   MAKE_ZIP=0 bash desktop/scripts/build-macos-legacy.sh     # 不生成 zip
#   VERIFY=0 bash desktop/scripts/build-macos-legacy.sh       # 跳过 Mach-O 自检
#
# 可调环境变量：
#   GO_LEGACY   : Go 1.22.x 可执行文件，默认 "D:/Program Files/Go/bin/go.exe"，
#                 不存在时回退 PATH 中的 go 并校验版本必须是 1.22.x。
#   WAILS_VERSION : 被 patch 的 Wails 版本，默认 v3.1.0。
#   purego 版本固定 v0.10.1（第三处 patch 针对该版本，不提供覆盖变量）。
#   DAEMON_BIN  : 已构建好的 darwin/amd64 legacy 兼容提权后端 govpn 路径；
#                 留空则使用本脚本第 5 步用 GO_LEGACY 编译的后端。
#                 无论来源，VERIFY=1 时都会校验其 minos 与 dyld 符号。
#   MAKE_ZIP    : 1 生成 zip（默认），0 不生成。
#   VERIFY      : 1 做 Mach-O minos / 符号自检（默认），0 跳过。
#   CLEAN_WORKDIR : 1 结束时删除临时源码副本（默认）；0 保留以便排查构建失败。
#   PYTHON_BIN  : python3/python 路径；用于 zip 打包与 Mach-O 自检。
#
# 幂等：每次执行先清理旧的 .app / zip；不改动 desktop/go.mod、go.sum 与任何 .go 业务源码；
# 不含 codesign / notarize 命令（本期未签名）。不提交 git。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_DIR="$(cd "${DESKTOP_DIR}/.." && pwd)"

GO_LEGACY="${GO_LEGACY:-D:/Program Files/Go/bin/go.exe}"
WAILS_VERSION="${WAILS_VERSION:-v3.1.0}"
PUREGO_VERSION="v0.10.1"
DAEMON_BIN="${DAEMON_BIN:-}"
MAKE_ZIP="${MAKE_ZIP:-1}"
VERIFY="${VERIFY:-1}"
CLEAN_WORKDIR="${CLEAN_WORKDIR:-1}"
PYTHON_BIN="${PYTHON_BIN:-}"

PATCH_DIR="${DESKTOP_DIR}/patches"
PLIST_SRC="${DESKTOP_DIR}/Info-legacy.plist"
LEGACY_README="${DESKTOP_DIR}/README-legacy.txt"
APP_DIR="${DESKTOP_DIR}/dist/govpn-desktop-legacy.app"
ZIP_PATH="${DESKTOP_DIR}/dist/govpn-desktop-legacy-macos-amd64.zip"
RELEASE_ZIP="${REPO_DIR}/dist/govpn-desktop-legacy-macos-amd64.zip"

log() { printf '%s\n' "$*"; }
fail() { printf '[错误] %s\n' "$*" >&2; exit 1; }
warn() { printf '[提示] %s\n' "$*" >&2; }

# 跨 Windows Git Bash / macOS / Linux 计算文件 SHA256，用于证明 patch 确实
# 覆盖了临时源码副本（而不是仅在脚本里写了 replace）。
file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif [ -n "${PYTHON_BIN}" ]; then
    "${PYTHON_BIN}" - "$1" <<'PY'
import hashlib
import sys
with open(sys.argv[1], "rb") as fh:
    print(hashlib.sha256(fh.read()).hexdigest())
PY
  else
    printf 'unavailable\n'
  fi
}

# Windows Git Bash 下把 POSIX 路径转成 Python 能识别的原生路径；
# 真 macOS / Linux 上没有 cygpath，保持原路径即可。
to_native() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$1"
  else
    printf '%s' "$1"
  fi
}

# ---------------------------------------------------------------- 1/9 环境检查
log "[1/9] 环境检查"
if [ ! -f "${GO_LEGACY}" ]; then
  if command -v go >/dev/null 2>&1; then
    warn "未找到默认 Go（${GO_LEGACY}），回退 PATH 中的 go"
    GO_LEGACY="$(command -v go)"
  else
    fail "未找到 Go 1.22.x（默认 ${GO_LEGACY}）。可用 GO_LEGACY=/path/to/go 指定。"
  fi
fi
GO_VER_OUT="$("${GO_LEGACY}" version 2>/dev/null || true)"
case "${GO_VER_OUT}" in
  *"go1.22."*) : ;;
  *) fail "老系统兼容构建必须用 Go 1.22.x（实测 1.22.5）；当前为：${GO_VER_OUT:-<无法执行>}。Go 1.25+ 会把 minos 设为 12.0 并引入 SecTrustCopyCertificateChain。" ;;
esac
log "      Go: ${GO_VER_OUT}"
log "      GOTOOLCHAIN=local, tags=purego, CGO_ENABLED=0, GOOS=darwin, GOARCH=amd64"

for required in "${PLIST_SRC}" \
                "${PATCH_DIR}/request_tracker.go" \
                "${PATCH_DIR}/assetserver.go" \
                "${PATCH_DIR}/objc_block_darwin.go"; do
  [ -f "${required}" ] || fail "缺少必需文件：${required}"
done

if [ -z "${PYTHON_BIN}" ]; then
  for candidate in python3 python; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      PYTHON_BIN="${candidate}"
      break
    fi
  done
fi
if [ "${MAKE_ZIP}" = "1" ] && [ -z "${PYTHON_BIN}" ] && ! command -v zip >/dev/null 2>&1; then
  fail "生成 zip 需要 python3/python 或 zip 命令；可用 PYTHON_BIN=/path/to/python 指定。"
fi

GOMODCACHE_RAW="$("${GO_LEGACY}" env GOMODCACHE)"
GOMODCACHE_POSIX="$(printf '%s' "${GOMODCACHE_RAW}" | tr '\\' '/')"
WAILS_SRC="${GOMODCACHE_POSIX}/github.com/wailsapp/wails/v3@${WAILS_VERSION}"
[ -d "${WAILS_SRC}" ] || fail "未找到 Wails ${WAILS_VERSION} 源码：${WAILS_SRC}。请先执行 go mod download github.com/wailsapp/wails/v3@${WAILS_VERSION}（用 Go 1.26 下载即可）。"
log "      Wails 源码: ${WAILS_SRC}"
PUREGO_SRC="${GOMODCACHE_POSIX}/github.com/ebitengine/purego@${PUREGO_VERSION}"
[ -d "${PUREGO_SRC}" ] || fail "未找到 purego ${PUREGO_VERSION} 源码：${PUREGO_SRC}。请先执行 go mod download github.com/ebitengine/purego@${PUREGO_VERSION}（第三处 patch 只针对该版本）。"
log "      purego 源码: ${PUREGO_SRC}"

ICON_SRC=""
for candidate in "${DESKTOP_DIR}/icon.icns" "${DESKTOP_DIR}/assets/icon.icns"; do
  if [ -f "${candidate}" ]; then ICON_SRC="${candidate}"; break; fi
done
if [ -n "${ICON_SRC}" ]; then log "      图标: ${ICON_SRC}"; else warn "未找到 icon.icns，.app 将使用系统默认图标"; fi

# ------------------------------------------------------------ 2/9 临时工作区
log "[2/9] 准备临时工作区（不改动仓库 go.mod / go.sum / .go 源码）"
TMP_ROOT="${TMPDIR:-/tmp}"
TMP_ROOT="$(printf '%s' "${TMP_ROOT}" | tr '\\' '/')"
WORK_DIR="$(mktemp -d "${TMP_ROOT%/}/govpn-macos-legacy.XXXXXX")"
if [ "${CLEAN_WORKDIR}" = "1" ]; then
  trap 'rm -rf "${WORK_DIR}"' EXIT
else
  log "      临时工作区按 CLEAN_WORKDIR=0 保留: ${WORK_DIR}"
fi
BUILD_DIR="${WORK_DIR}/desktop"
WAILS_DIR="${WORK_DIR}/wails"
# WS 分支起 desktop/credential/dialog.go import 了主 module 的 config 包；
# desktop go.mod 的 `replace => ../` 在临时目录里指向 WORK_DIR 根，故须把主
# module 源码也复制进 WORK_DIR/main，并在步骤 4 把 replace 重定向到它。
MAIN_DIR="${WORK_DIR}/main"

# 精确复制两份源码，直接排除 .git / dist / build 等大体积产物；
# 避免「全量复制再批量 rm -rf」触发环境的批量删除保护，同时加快构建。
"${PYTHON_BIN}" - \
  "$(to_native "${DESKTOP_DIR}")" "$(to_native "${BUILD_DIR}")" \
  "$(to_native "${REPO_DIR}")" "$(to_native "${MAIN_DIR}")" <<'PY'
import os
import shutil
import sys

src_desktop, dst_desktop, src_repo, dst_main = sys.argv[1:5]
EXCLUDE_DIRS = {
    ".git", "dist", "build", "desktop", "bin", "deliverables",
    "_verify_tmp", "node_modules", ".workbuddy",
}

def copy_filtered(src, dst):
    src_norm = os.path.normcase(os.path.normpath(src))

    def ignore(directory, names):
        if os.path.normcase(os.path.normpath(directory)) != src_norm:
            return []
        return [
            name for name in names
            if name in EXCLUDE_DIRS
            or name.endswith(".exe")
            or name.endswith(".syso")
            or name == "govpn"
            or name.startswith("govpn-desktop-darwin-")
        ]

    shutil.copytree(src, dst, ignore=ignore, dirs_exist_ok=True)

copy_filtered(src_desktop, dst_desktop)
copy_filtered(src_repo, dst_main)
PY
[ -f "${MAIN_DIR}/go.mod" ] || fail "主 module 源码未正确复制到临时工作区：${MAIN_DIR}/go.mod"

# ------------------------------------ 3/9 patched Wails + purego 源码
log "[3/9] 复制并 patch Wails ${WAILS_VERSION} + purego ${PUREGO_VERSION}（共 3 处补丁）"
PUREGO_DIR="${WORK_DIR}/purego"

# Windows 下把本地 replace 路径转成 Go 能识别的形式（cygpath -m 产出正斜杠盘符路径）。
WAILS_DIR_FOR_GO="${WAILS_DIR}"
PUREGO_DIR_FOR_GO="${PUREGO_DIR}"
MAIN_DIR_FOR_GO="${MAIN_DIR}"
if command -v cygpath >/dev/null 2>&1; then
  WAILS_DIR_FOR_GO="$(cygpath -m "${WAILS_DIR}")"
  PUREGO_DIR_FOR_GO="$(cygpath -m "${PUREGO_DIR}")"
  MAIN_DIR_FOR_GO="$(cygpath -m "${MAIN_DIR}")"
fi

mkdir -p "${WAILS_DIR}"
cp -R "${WAILS_SRC}/." "${WAILS_DIR}/"
chmod -R u+w "${WAILS_DIR}"
(
  cd "${WAILS_DIR}"
  GOTOOLCHAIN=local "${GO_LEGACY}" mod edit \
    -go=1.22.0 -toolchain=none \
    -require=github.com/ebitengine/purego@${PUREGO_VERSION} \
    -require=golang.org/x/sys@v0.30.0 \
    -require=golang.org/x/term@v0.27.0 \
    -require=golang.org/x/tools@v0.26.0 \
    -require=golang.org/x/mod@v0.19.0 \
    -require=golang.org/x/net@v0.30.0 \
    -require=golang.org/x/text@v0.16.0 \
    -require=github.com/coder/websocket@v1.8.12 \
    -replace="github.com/ebitengine/purego=${PUREGO_DIR_FOR_GO}"
)
cp "${PATCH_DIR}/request_tracker.go" "${WAILS_DIR}/internal/assetserver/webview/request_tracker.go"
cp "${PATCH_DIR}/assetserver.go" "${WAILS_DIR}/internal/assetserver/assetserver.go"

# 第三处补丁：purego objc block copy helper（修复 <=10.14 libclosure 空指针）。
mkdir -p "${PUREGO_DIR}"
cp -R "${PUREGO_SRC}/." "${PUREGO_DIR}/"
chmod -R u+w "${PUREGO_DIR}"
cp "${PATCH_DIR}/objc_block_darwin.go" "${PUREGO_DIR}/objc/objc_block_darwin.go"

# patch 生效证据 1：逐字节比对补丁源文件与临时 purego 目录里的实际编译输入。
PATCH_SHA="$(file_sha256 "${PATCH_DIR}/objc_block_darwin.go")"
INPLACE_SHA="$(file_sha256 "${PUREGO_DIR}/objc/objc_block_darwin.go")"
if [ "${PATCH_SHA}" != "${INPLACE_SHA}" ]; then
  fail "objc_block_darwin.go 补丁未正确覆盖临时 purego 目录（源 ${PATCH_SHA} / 实际 ${INPLACE_SHA}）"
fi
log "      [patch 证据] objc_block_darwin.go sha256=${INPLACE_SHA}（补丁源=临时编译输入，逐字节一致）"
log "      已应用 3 处源码补丁：Wails rand.Text/slog.DiscardHandler 降级 + purego objc block copy no-op；"
log "      go.mod 降级（go 1.22.0 / toolchain none / purego+x/sys+x/term+x/tools+x/mod+x/net+x/text）并 replace 到本地 patched Wails 与 patched purego"

# --------------------------------------------------------- 4/9 go.mod 降级
log "[4/9] 临时副本 go.mod 降级并 replace 到本地 patched Wails + patched purego"
(
  cd "${BUILD_DIR}"
  GOTOOLCHAIN=local "${GO_LEGACY}" mod edit \
    -go=1.22.0 -toolchain=none \
    -require=github.com/ebitengine/purego@${PUREGO_VERSION} \
    -require=golang.org/x/sys@v0.30.0 \
    -require=golang.org/x/term@v0.27.0 \
    -require=github.com/coder/websocket@v1.8.12 \
    -replace="github.com/wailsapp/wails/v3=${WAILS_DIR_FOR_GO}" \
    -replace="github.com/ebitengine/purego=${PUREGO_DIR_FOR_GO}" \
    -replace="github.com/govpn/ocserv-go-client=${MAIN_DIR_FOR_GO}"
)

# patch 生效证据 2：两个临时 go.mod 都必须含有指向同一份 patched purego 的 replace。
for modfile in "${WAILS_DIR}/go.mod" "${BUILD_DIR}/go.mod"; do
  grep -q "replace github.com/ebitengine/purego => ${PUREGO_DIR_FOR_GO}" "${modfile}" \
    || fail "${modfile} 未找到 patched purego replace，patch 不会进入编译"
  log "      [patch 证据] $(basename "$(dirname "${modfile}")")/go.mod: $(grep 'replace github.com/ebitengine/purego' "${modfile}")"
done

# ------------------------------------------------------------- 5/9 编译
log "[5/9] 交叉编译 govpn-desktop 与提权后端 govpn（darwin/amd64, Go 1.22.5, 无 cgo）"
FINAL_BIN="${WORK_DIR}/govpn-desktop-legacy"
LEGACY_DAEMON_BIN="${WORK_DIR}/govpn-legacy"
BUILD_GOFLAGS="${GOFLAGS:-} -mod=mod"
(
  cd "${BUILD_DIR}"
  GOTOOLCHAIN=local GOFLAGS="${BUILD_GOFLAGS}" CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
    "${GO_LEGACY}" build -tags purego -o "${FINAL_BIN}" .
)
[ -f "${FINAL_BIN}" ] || fail "编译未产出桌面壳二进制：${FINAL_BIN}"
chmod +x "${FINAL_BIN}"
log "      桌面壳: ${FINAL_BIN} ($(wc -c < "${FINAL_BIN}") bytes)"

# 提权后端来自主 module（go 1.21），必须用同一个 GO_LEGACY 编译：
# 若误用 Go 1.26 标准版，minos=12.0 且引用 10.15+ 的 SecTrustCopyCertificateChain，
# 10.13 上 osascript 提权拉起 ui-daemon 会 dyld 失败（表现为主界面「管理后端尚未就绪」）。
(
  cd "${MAIN_DIR}"
  GOTOOLCHAIN=local GOFLAGS="${BUILD_GOFLAGS}" CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
    "${GO_LEGACY}" build -trimpath -o "${LEGACY_DAEMON_BIN}" .
)
[ -f "${LEGACY_DAEMON_BIN}" ] || fail "编译未产出提权后端二进制：${LEGACY_DAEMON_BIN}"
chmod +x "${LEGACY_DAEMON_BIN}"
log "      提权后端: ${LEGACY_DAEMON_BIN} ($(wc -c < "${LEGACY_DAEMON_BIN}") bytes)"

# patch 生效证据 3（最强）：读取产物 buildinfo，确认 purego 模块确实来自本地 patched 目录。
# go version -m 对 replace 的模块会输出两行："dep ... purego v0.10.1" 与 "=> <本地路径>"。
BUILDINFO="$("${GO_LEGACY}" version -m "${FINAL_BIN}" 2>/dev/null || true)"
PUREGO_REPLACE_LINE="$(printf '%s\n' "${BUILDINFO}" \
  | grep -A1 -E '^[[:space:]]+dep[[:space:]]+github\.com/ebitengine/purego[[:space:]]' \
  | grep -E '=>' | head -1 || true)"
if [ -z "${PUREGO_REPLACE_LINE}" ]; then
  printf '%s\n' "${BUILDINFO}" | grep -i purego >&2 || true
  fail "产物 buildinfo 未显示 purego 被本地 replace，patch 可能未生效"
fi
log "      [patch 证据] 产物 buildinfo: ${PUREGO_REPLACE_LINE}"

# ------------------------------------------------------------- 6/9 自检
verify_macho() {
  local target="$1"
  local label="$2"
  [ -n "${PYTHON_BIN}" ] || fail "自检需要 python3/python；可用 PYTHON_BIN=... 指定或 VERIFY=0 跳过。"
  "${PYTHON_BIN}" - "$(to_native "${target}")" "${label}" <<'PY'
import struct
import sys

path, label = sys.argv[1], sys.argv[2]
with open(path, "rb") as fh:
    data = fh.read()
if data[:4] != b"\xcf\xfa\xed\xfe":
    print("[错误] %s 不是 64 位 Mach-O（magic=%s）" % (label, data[:4].hex()), file=sys.stderr)
    sys.exit(1)
ncmds = struct.unpack_from("<I", data, 16)[0]
off = 32
minos = None
sdk = None
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd == 0x32:  # LC_BUILD_VERSION
        _, minos_v, sdk_v = struct.unpack_from("<III", data, off + 8)
        minos = "%d.%d.%d" % ((minos_v >> 16) & 0xFFFF, (minos_v >> 8) & 0xFF, minos_v & 0xFF)
        sdk = "%d.%d.%d" % ((sdk_v >> 16) & 0xFFFF, (sdk_v >> 8) & 0xFF, sdk_v & 0xFF)
        break
    off += cmdsize
symbols = data.count(b"SecTrustCopyCertificateChain")
print("      %s: minos=%s sdk=%s SecTrustCopyCertificateChain=%d" % (label, minos, sdk, symbols))
if minos != "10.13.0":
    print("[错误] %s 的 minos 必须为 10.13.0，实际为 %s" % (label, minos), file=sys.stderr)
    sys.exit(1)
if symbols != 0:
    print("[错误] %s 含有 SecTrustCopyCertificateChain（%d 次），10.13 会 dyld 失败" % (label, symbols), file=sys.stderr)
    sys.exit(1)
PY
}

if [ "${VERIFY}" = "1" ]; then
  log "[6/9] 自检桌面壳与提权后端的 Mach-O LC_BUILD_VERSION.minos 与 SecTrustCopyCertificateChain"
  verify_macho "${FINAL_BIN}" "govpn-desktop"
  verify_macho "${LEGACY_DAEMON_BIN}" "govpn"
else
  log "[6/9] 自检已按 VERIFY=0 跳过"
fi

# --------------------------------------------------------- 7/9 组装 .app
log "[7/9] 组装 .app bundle（使用 Info-legacy.plist: LSMinimumSystemVersion=10.13）"
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
cp "${FINAL_BIN}" "${APP_DIR}/Contents/MacOS/govpn-desktop"
chmod +x "${APP_DIR}/Contents/MacOS/govpn-desktop"
cp "${PLIST_SRC}" "${APP_DIR}/Contents/Info.plist"
if [ -n "${ICON_SRC}" ]; then
  cp "${ICON_SRC}" "${APP_DIR}/Contents/Resources/icon.icns"
  log "      已拷贝 icon.icns"
fi

DAEMON_DST="${APP_DIR}/Contents/MacOS/govpn"
DAEMON_SRC="${LEGACY_DAEMON_BIN}"
DAEMON_FROM="built-with-GO_LEGACY"
if [ -n "${DAEMON_BIN}" ]; then
  [ -f "${DAEMON_BIN}" ] || fail "DAEMON_BIN 指定的提权后端不存在：${DAEMON_BIN}"
  DAEMON_SRC="${DAEMON_BIN}"
  DAEMON_FROM="${DAEMON_BIN}"
fi
cp "${DAEMON_SRC}" "${DAEMON_DST}"
chmod +x "${DAEMON_DST}"
if [ "${VERIFY}" = "1" ]; then
  verify_macho "${DAEMON_DST}" "app/Contents/MacOS/govpn"
fi
log "      已拷贝提权后端: ${DAEMON_FROM}"
log "      .app: ${APP_DIR}"

# ------------------------------------------------------------- 8/9 打包
if [ "${MAKE_ZIP}" = "1" ]; then
  log "[8/9] 打包 zip（.app + README-legacy.txt）"
  [ -f "${LEGACY_README}" ] || fail "缺少 ${LEGACY_README}"
  STAGE_DIR="${WORK_DIR}/zipstage"
  mkdir -p "${STAGE_DIR}"
  cp -R "${APP_DIR}" "${STAGE_DIR}/"
  cp "${LEGACY_README}" "${STAGE_DIR}/README-legacy.txt"
  mkdir -p "${DESKTOP_DIR}/dist" "${REPO_DIR}/dist"
  rm -f "${ZIP_PATH}" "${RELEASE_ZIP}"
  if [ -n "${PYTHON_BIN}" ]; then
    "${PYTHON_BIN}" - "$(to_native "${STAGE_DIR}")" "$(to_native "${ZIP_PATH}")" <<'PY'
import os
import sys
import zipfile

stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
    for root, dirs, files in os.walk(stage):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            arc = os.path.relpath(full, stage).replace(os.sep, "/")
            archive.write(full, arc)
PY
  else
    (cd "${STAGE_DIR}" && zip -q -r "${ZIP_PATH}" .)
  fi
  cp "${ZIP_PATH}" "${RELEASE_ZIP}"
  log "      zip : ${ZIP_PATH}"
  log "      zip : ${RELEASE_ZIP} (发布目录副本)"
else
  log "[8/9] 打包已按 MAKE_ZIP=0 跳过"
fi

# ------------------------------------------------------------- 9/9 完成
log "[9/9] 完成"
log "      .app: ${APP_DIR}"
if [ -f "${APP_DIR}/Contents/MacOS/govpn" ]; then
  log "      后端: ${APP_DIR}/Contents/MacOS/govpn（来源 ${DAEMON_FROM}）"
else
  fail "后端缺失：${APP_DIR}/Contents/MacOS/govpn 未生成"
fi
log "      本期未签名：首次运行请用 xattr -d com.apple.quarantine <app> 或右键打开。"
log "      仅 Intel/amd64；Apple Silicon 不支持 macOS 10.13。"
