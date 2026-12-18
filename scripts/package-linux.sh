#!/usr/bin/env bash
# govpn Linux 打包脚本
# 交付形态：1 个静态 govpn 二进制（amd64）+ 1 份运行说明（README-Linux.txt）
# 用法：
#   1) make cross-build          （产出 build/govpn-linux-amd64）
#   2) make package-linux        （产出 dist/govpn-linux-amd64.zip）
# 说明： Linux 单二进制（CGO_ENABLED=0 静态），TUN 由内核提供，无需额外驱动。
set -euo pipefail

cd "$(dirname "$0")/.."

bin="build/govpn-linux-amd64"
if [ ! -f "$bin" ]; then
  echo "[错误] 未找到 $bin，请先执行: make cross-build" >&2
  exit 1
fi

if [ ! -f "README-Linux.txt" ]; then
  echo "[错误] 未找到 README-Linux.txt，交付包必须包含运行说明。" >&2
  exit 1
fi

mkdir -p dist
out="$PWD/dist/govpn-linux-amd64.zip"

# 优先用 Python 打包（跨平台、无需 zip 命令）；否则回退到 zip 工具。
if command -v python3 >/dev/null 2>&1 || command -v python >/dev/null 2>&1; then
  PY="$(command -v python3 || command -v python)"
  "$PY" - "$bin" "README-Linux.txt" "$out" <<'PYEOF'
import os
import sys
import zipfile

bin_path, readme, out = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
    info = zipfile.ZipInfo("govpn")
    info.external_attr = 0o755 << 16  # 保留可执行位
    with open(bin_path, "rb") as fh:
        archive.writestr(info, fh.read())
    archive.write(readme, "README-Linux.txt")
PYEOF
else
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  cp "$bin" "$tmpdir/govpn"
  chmod +x "$tmpdir/govpn"
  cp "README-Linux.txt" "$tmpdir/README-Linux.txt"
  rm -f "$out"
  (cd "$tmpdir" && zip -q "$out" govpn README-Linux.txt)
fi
echo "[完成] 已生成 dist/govpn-linux-amd64.zip"
