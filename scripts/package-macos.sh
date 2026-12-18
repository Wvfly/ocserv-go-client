#!/usr/bin/env bash
# govpn macOS 打包脚本
# 交付形态：每个架构 1 个 govpn 二进制 + 1 份运行说明（README-macOS.txt）
# 用法：
#   1) make cross-build          （产出 build/govpn-darwin-amd64 与 build/govpn-darwin-arm64）
#   2) make package-macos        （产出 dist/govpn-macos-amd64.zip 与 dist/govpn-macos-arm64.zip）
# 说明：macOS 单二进制（utun 由系统内核提供，无需额外驱动）。
set -euo pipefail

cd "$(dirname "$0")/.."

for arch in amd64 arm64; do
  bin="build/govpn-darwin-${arch}"
  if [ ! -f "$bin" ]; then
    echo "[错误] 未找到 $bin，请先执行: make cross-build" >&2
    exit 1
  fi
done

if [ ! -f "README-macOS.txt" ]; then
  echo "[错误] 未找到 README-macOS.txt，交付包必须包含运行说明。" >&2
  exit 1
fi

mkdir -p dist
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

for arch in amd64 arm64; do
  cp "build/govpn-darwin-${arch}" "$tmpdir/govpn"
  chmod +x "$tmpdir/govpn"
  cp "README-macOS.txt" "$tmpdir/README-macOS.txt"
  out="$PWD/dist/govpn-macos-${arch}.zip"
  rm -f "$out"
  # 打包目录内容，不含临时目录名
  (cd "$tmpdir" && zip -q "$out" govpn README-macOS.txt)
  echo "[完成] 已生成 dist/govpn-macos-${arch}.zip"
done
